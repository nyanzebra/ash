#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{cgroup_device, cgroup_skb, kprobe, map},
    maps::{PerCpuArray, RingBuf},
    programs::{self, ProbeContext},
};

#[map]
static RING_BUFFER: RingBuf = RingBuf::with_byte_size(1024, 0);


#[map]
static REGISTERS: PerCpuArray<Register>

#[cgroup_skb]
fn cgroup_network_filter(ctx: ()) -> u32 {
    0
}

#[cgroup_device]
fn cgroup_device_filter(ctx: ()) -> u32 {
    0
}
