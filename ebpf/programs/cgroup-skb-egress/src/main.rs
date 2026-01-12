#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{cgroup_skb, map},
    maps::RingBuf,
    programs::SkBuffContext,
};

#[map]
static RING_BUFFER: RingBuf = RingBuf::with_byte_size(1024, 0);

#[cgroup_skb(egress)]
pub fn cgroup_network_filter_egress(_ctx: SkBuffContext) -> i32 {
    // Allow all egress traffic for now
    // TODO: Implement actual filtering logic based on configuration
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
