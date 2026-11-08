#![no_std]
#![no_main]

use core::net::{Ipv4Addr, Ipv6Addr};

use aya_ebpf::{EbpfContext, helpers::bpf_skb_load_bytes, macros::map, maps::HashMap};
use aya_log_ebpf::{debug, warn};

/// Sentinel `cgroup_id` used for rules that aren't scoped to any particular
/// container — currently only the XDP program, which runs before a packet
/// has any association with a socket/cgroup and so has no real cgroup id to
/// key on. `0` is never a real cgroup id (cgroupfs inode numbers start above
/// zero), so it can't collide with an actual container's rules.
pub const GLOBAL_CGROUP_ID: u64 = 0;

/// Map key: a rule scoped to a specific cgroup (container/session) plus an
/// IPv4 address. `cgroup_id` is the cgroup's inode number — the same value
/// `bpf_skb_cgroup_id()` returns in-kernel, and what `stat()`-ing the
/// cgroup's path returns from userspace.
///
/// The kernel hashes and compares every byte of a key, so a key must have no
/// padding: the padding bytes of a struct are not guaranteed to be the same in
/// the program and in userspace. The padding is a field, and always zero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ipv4Key {
    pub cgroup_id: u64,
    pub address: u32,
    padding: u32,
}

impl Ipv4Key {
    #[inline(always)]
    pub fn new(cgroup_id: u64, address: Ipv4Addr) -> Self {
        Self {
            cgroup_id,
            address: address.to_bits(),
            padding: 0,
        }
    }
}

/// Same as [`Ipv4Key`], for IPv6. The address is bytes, not a `u128`: the
/// alignment of a `u128` differs between targets, and so would the layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ipv6Key {
    pub cgroup_id: u64,
    pub address: [u8; 16],
}

impl Ipv6Key {
    #[inline(always)]
    pub fn new(cgroup_id: u64, address: Ipv6Addr) -> Self {
        Self {
            cgroup_id,
            address: address.octets(),
        }
    }
}

/// How many port ranges one rule (a cgroup and an address) can hold.
pub const MAX_RANGES: usize = 8;

/// The port ranges of one rule, inclusive. An unused slot is [`NO_RANGE`].
pub type PortRanges = [[u16; 2]; MAX_RANGES];

/// A range no port is in (start after end).
pub const NO_RANGE: [u16; 2] = [1, 0];

#[cfg(feature = "user")]
unsafe impl aya::Pod for Ipv4Key {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Ipv6Key {}

/// `NET_MODE` value of a cgroup whose default is to drop. Absent, or any other
/// value, means the default is to pass.
pub const MODE_WHITELIST: u8 = 1;

/// Per cgroup: whether traffic that no rule names is dropped (whitelist) or
/// passed (blacklist, the default). A deny rule always wins over an allow
/// rule. Set by userspace before any process joins the cgroup.
#[map]
static NET_MODE: HashMap<u64, u8> = HashMap::with_max_entries(4096, 0);

#[map]
static ALLOWED_OUT_IPV4: HashMap<Ipv4Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static ALLOWED_IN_IPV4: HashMap<Ipv4Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static ALLOWED_OUT_IPV6: HashMap<Ipv6Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static ALLOWED_IN_IPV6: HashMap<Ipv6Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static BLOCKED_OUT_IPV4: HashMap<Ipv4Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static BLOCKED_IN_IPV4: HashMap<Ipv4Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static BLOCKED_OUT_IPV6: HashMap<Ipv6Key, PortRanges> = HashMap::with_max_entries(4096, 0);

#[map]
static BLOCKED_IN_IPV6: HashMap<Ipv6Key, PortRanges> = HashMap::with_max_entries(4096, 0);

/// Reads exactly `N` bytes of the packet at `offset`, or fails.
///
/// `SkBuffContext::load_bytes` clamps the length to what the packet has, so
/// the verifier sees a length that may be 0 and rejects the program
/// ("invalid zero-sized read"). A constant length passes, and a packet that is
/// too short makes the helper fail instead of leaving the rest zeroed.
#[inline(always)]
pub fn load_exact<C: EbpfContext, const N: usize>(ctx: &C, offset: u32) -> Result<[u8; N], i64> {
    let mut buffer = [0u8; N];
    let ret =
        unsafe { bpf_skb_load_bytes(ctx.as_ptr(), offset, buffer.as_mut_ptr().cast(), N as u32) };
    if ret == 0 { Ok(buffer) } else { Err(ret) }
}

/// Whether `cgroup_id` drops what no rule allows.
#[inline(always)]
pub fn default_denies(cgroup_id: u64) -> bool {
    match unsafe { NET_MODE.get(cgroup_id) } {
        Some(mode) => *mode == MODE_WHITELIST,
        None => false,
    }
}

#[inline(always)]
fn in_ranges(ranges: Option<&PortRanges>, port: u16) -> bool {
    let Some(ranges) = ranges else {
        return false;
    };
    for range in ranges {
        if port >= range[0] && port <= range[1] {
            return true;
        }
    }
    false
}

pub fn firewall_should_block_ipv4<C>(
    ctx: &C,
    cgroup_id: u64,
    source_address: Ipv4Addr,
    source_port: u16,
    destination_address: Ipv4Addr,
    destination_port: u16,
) -> bool
where
    C: EbpfContext,
{
    debug!(
        ctx,
        "IPv4 SRC ({}:{}), DST ({}:{}), cgroup {}",
        source_address,
        source_port,
        destination_address,
        destination_port,
        cgroup_id
    );

    let in_key = Ipv4Key::new(cgroup_id, source_address);
    if in_ranges(unsafe { BLOCKED_IN_IPV4.get(in_key) }, source_port) {
        warn!(
            ctx,
            "blocking IPv4 packet from {}:{} (cgroup {})", source_address, source_port, cgroup_id
        );
        return true;
    }

    let out_key = Ipv4Key::new(cgroup_id, destination_address);
    if in_ranges(unsafe { BLOCKED_OUT_IPV4.get(out_key) }, destination_port) {
        warn!(
            ctx,
            "blocking IPv4 packet to {}:{} (cgroup {})",
            destination_address,
            destination_port,
            cgroup_id
        );
        return true;
    }

    // Nothing denied it. A whitelisted cgroup also needs a rule that allows
    // it, in one direction (each hook only has rules for its own).
    if default_denies(cgroup_id) {
        let allowed = in_ranges(unsafe { ALLOWED_IN_IPV4.get(in_key) }, source_port)
            || in_ranges(unsafe { ALLOWED_OUT_IPV4.get(out_key) }, destination_port);
        return !allowed;
    }

    false
}

pub fn firewall_should_block_ipv6<C>(
    ctx: &C,
    cgroup_id: u64,
    source_address: Ipv6Addr,
    source_port: u16,
    destination_address: Ipv6Addr,
    destination_port: u16,
) -> bool
where
    C: EbpfContext,
{
    debug!(
        ctx,
        "IPv6 SRC ({}:{}), DST ({}:{}), cgroup {}",
        source_address,
        source_port,
        destination_address,
        destination_port,
        cgroup_id
    );

    let in_key = Ipv6Key::new(cgroup_id, source_address);
    if in_ranges(unsafe { BLOCKED_IN_IPV6.get(in_key) }, source_port) {
        warn!(
            ctx,
            "blocking IPv6 packet from {}:{} (cgroup {})", source_address, source_port, cgroup_id
        );
        return true;
    }

    let out_key = Ipv6Key::new(cgroup_id, destination_address);
    if in_ranges(unsafe { BLOCKED_OUT_IPV6.get(out_key) }, destination_port) {
        warn!(
            ctx,
            "blocking IPv6 packet to {}:{} (cgroup {})",
            destination_address,
            destination_port,
            cgroup_id
        );
        return true;
    }

    if default_denies(cgroup_id) {
        let allowed = in_ranges(unsafe { ALLOWED_IN_IPV6.get(in_key) }, source_port)
            || in_ranges(unsafe { ALLOWED_OUT_IPV6.get(out_key) }, destination_port);
        return !allowed;
    }

    false
}
