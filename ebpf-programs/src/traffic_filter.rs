#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::__sk_buff,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use aya_log_ebpf::info;

mod vmlinux;
use vmlinux::{ethhdr, iphdr, tcphdr, udphdr};

const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetworkKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlockAction {
    pub block: u8, // 1 = block, 0 = allow
}

// Map to store IP/port pairs that should be blocked
#[map]
static BLOCKED_CONNECTIONS: HashMap<NetworkKey, BlockAction> = HashMap::with_max_entries(1024, 0);

// Helper function to convert network byte order to host byte order for u16
#[inline(always)]
fn ntohs(netshort: u16) -> u16 {
    ((netshort & 0xFF) << 8) | ((netshort >> 8) & 0xFF)
}

// Helper function to convert network byte order to host byte order for u32
#[inline(always)]
fn ntohl(netlong: u32) -> u32 {
    ((netlong & 0xFF) << 24)
        | (((netlong >> 8) & 0xFF) << 16)
        | (((netlong >> 16) & 0xFF) << 8)
        | ((netlong >> 24) & 0xFF)
}

#[xdp]
pub fn traffic_filter(ctx: XdpContext) -> u32 {
    match try_traffic_filter(ctx) {
        Ok(ret) => ret,
        Err(_) => 2, // XDP_PASS - allow traffic on error
    }
}

fn try_traffic_filter(ctx: XdpContext) -> Result<u32, u32> {
    // Get pointers to the start and end of the packet data
    let data = ctx.data();
    let data_end = ctx.data_end();

    // Check if we have enough space for ethernet header
    if data + core::mem::size_of::<ethhdr>() > data_end {
        return Ok(2); // XDP_PASS
    }

    // Parse ethernet header
    let eth_hdr = unsafe { &*(data as *const ethhdr) };

    // Check if it's an IPv4 packet
    if eth_hdr.h_proto != (ETH_P_IP as u16).to_be() {
        return Ok(2); // XDP_PASS - not IPv4
    }

    let ip_hdr_offset = data + core::mem::size_of::<ethhdr>();

    // Check if we have enough space for IP header
    if ip_hdr_offset + core::mem::size_of::<iphdr>() > data_end {
        return Ok(2); // XDP_PASS
    }

    // Parse IP header
    let ip_hdr = unsafe { &*(ip_hdr_offset as *const iphdr) };

    // Extract IP addresses
    let src_ip = ntohl(ip_hdr.saddr);
    let dst_ip = ntohl(ip_hdr.daddr);

    let (src_port, dst_port) = match ip_hdr.protocol {
        IPPROTO_TCP => {
            let tcp_hdr_offset = ip_hdr_offset + (ip_hdr.ihl() as usize * 4);

            // Check if we have enough space for TCP header
            if tcp_hdr_offset + core::mem::size_of::<tcphdr>() > data_end {
                return Ok(2); // XDP_PASS
            }

            let tcp_hdr = unsafe { &*(tcp_hdr_offset as *const tcphdr) };
            (ntohs(tcp_hdr.source), ntohs(tcp_hdr.dest))
        }
        IPPROTO_UDP => {
            let udp_hdr_offset = ip_hdr_offset + (ip_hdr.ihl() as usize * 4);

            // Check if we have enough space for UDP header
            if udp_hdr_offset + core::mem::size_of::<udphdr>() > data_end {
                return Ok(2); // XDP_PASS
            }

            let udp_hdr = unsafe { &*(udp_hdr_offset as *const udphdr) };
            (ntohs(udp_hdr.source), ntohs(udp_hdr.dest))
        }
        _ => {
            // Not TCP or UDP, allow it
            return Ok(2); // XDP_PASS
        }
    };

    // Create key for lookup
    let key = NetworkKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol: ip_hdr.protocol,
    };

    // Check if this connection should be blocked
    if let Some(action) = unsafe { BLOCKED_CONNECTIONS.get(&key) } {
        if action.block == 1 {
            info!(
                &ctx,
                "BLOCKED: {}:{} -> {}:{} (proto: {})",
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                ip_hdr.protocol
            );
            return Ok(1); // XDP_DROP
        }
    }

    // Also check reverse direction (dst -> src)
    let reverse_key = NetworkKey {
        src_ip: dst_ip,
        dst_ip: src_ip,
        src_port: dst_port,
        dst_port: src_port,
        protocol: ip_hdr.protocol,
    };

    if let Some(action) = unsafe { BLOCKED_CONNECTIONS.get(&reverse_key) } {
        if action.block == 1 {
            info!(
                &ctx,
                "BLOCKED (reverse): {}:{} -> {}:{} (proto: {})",
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                ip_hdr.protocol
            );
            return Ok(1); // XDP_DROP
        }
    }

    // Allow the packet
    Ok(2) // XDP_PASS
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
