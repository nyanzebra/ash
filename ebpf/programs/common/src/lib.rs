#![no_std]
#![no_main]

use core::net::{Ipv4Addr, Ipv6Addr};

use aya_ebpf::{EbpfContext, macros::map, maps::HashMap};
use aya_log_ebpf::{debug, warn};

#[map]
static BLOCKED_OUT_IPV4: HashMap<u32, [u16; 2]> = HashMap::with_max_entries(1024, 0);

#[map]
static BLOCKED_IN_IPV4: HashMap<u32, [u16; 2]> = HashMap::with_max_entries(1024, 0);

#[map]
static BLOCKED_OUT_IPV6: HashMap<u128, [u16; 2]> = HashMap::with_max_entries(1024, 0);

#[map]
static BLOCKED_IN_IPV6: HashMap<u128, [u16; 2]> = HashMap::with_max_entries(1024, 0);

pub fn firewall_should_block_ipv4<C>(
    ctx: &C,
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
        "IPv4 SRC ({}:{}), DST ({}:{})",
        source_address,
        source_port,
        destination_address,
        destination_port
    );

    if let Some(port_range) = unsafe { BLOCKED_IN_IPV4.get(&source_address.to_bits()) } {
        if source_port >= port_range[0] && source_port <= port_range[1] {
            warn!(
                ctx,
                "blocking IPv4 packet from {}:{}", source_address, source_port
            );
            return true;
        }
    }
    if let Some(port_range) = unsafe { BLOCKED_OUT_IPV4.get(&destination_address.to_bits()) } {
        if destination_port >= port_range[0] && destination_port <= port_range[1] {
            warn!(
                ctx,
                "blocking IPv4 packet to {}:{}", destination_address, destination_port
            );
            return true;
        }
    }

    false
}

pub fn firewall_should_block_ipv6<C>(
    ctx: &C,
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
        "IPv6 SRC ({}:{}), DST ({}:{})",
        source_address,
        source_port,
        destination_address,
        destination_port
    );

    if let Some(port_range) = unsafe { BLOCKED_IN_IPV6.get(&source_address.to_bits()) } {
        if source_port >= port_range[0] && source_port <= port_range[1] {
            warn!(
                ctx,
                "blocking IPv6 packet from {}:{}", source_address, source_port
            );
            return true;
        }
    }
    if let Some(port_range) = unsafe { BLOCKED_OUT_IPV6.get(&destination_address.to_bits()) } {
        if destination_port >= port_range[0] && destination_port <= port_range[1] {
            warn!(
                ctx,
                "blocking IPv6 packet to {}:{}", destination_address, destination_port
            );
            return true;
        }
    }

    false
}

#[cfg(not(test))]
#[panic_handler]
pub fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
