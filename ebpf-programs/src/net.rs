#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{cgroup_device, cgroup_skb, kprobe, map},
    maps::{PerCpuArray, RingBuf},
    programs::{self, ProbeContext, SkBuffContext},
};

#[map]
static RING_BUFFER: RingBuf = RingBuf::with_byte_size(1024, 0);

#[cgroup_skb(ingress)]
fn cgroup_network_filter(ctx: SkBuffContext) -> i32 {
    0
}

#[cgroup_skb(egress)]
fn cgroup_network_filter(ctx: SkBuffContext) -> i32 {
    0
}

#[cgroup_device]
fn cgroup_device_filter(ctx: ()) -> u32 {
    0
}
