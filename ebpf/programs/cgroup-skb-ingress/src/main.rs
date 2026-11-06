#![no_std]
#![no_main]

use core::mem::transmute;

use aya_ebpf::{
    EbpfContext,
    bindings::sk_action::{SK_DROP, SK_PASS},
    helpers::bpf_skb_cgroup_id,
    macros::cgroup_skb,
    programs::SkBuffContext,
};
use aya_log_ebpf::error;
use common::{firewall_should_block_ipv4, firewall_should_block_ipv6};
use network_types::ip::{IpProto, Ipv4Hdr, Ipv6Hdr};
use network_types::tcp::TcpHdr;
use network_types::udp::UdpHdr;

#[cgroup_skb(ingress)]
pub fn cgroup_network_filter_ingress(ctx: SkBuffContext) -> i32 {
    match try_firewall(&ctx) {
        Ok(ret) => ret as i32,
        Err(err) => {
            error!(&ctx, "error occurred {}", err);
            err as i32
        }
    }
}

fn try_firewall(ctx: &SkBuffContext) -> Result<u32, i64> {
    // NOTE: cgroup_skb hooks see the packet starting at the IP header —
    // there is no Ethernet header here (unlike XDP, which sees the full
    // frame). Reading an EthHdr at offset 0 here would misparse the start
    // of the real IP header as a fake ethertype and never match.
    let mut version_byte = [0u8; 1];
    ctx.load_bytes(0, &mut version_byte)?;
    let ip_version = version_byte[0] >> 4;

    // See TODO in module docs: verify the exact way to reach the raw
    // *mut __sk_buff from `SkBuffContext` against the installed aya-ebpf
    // version — this assumes `EbpfContext::as_ptr()` returns it.
    let cgroup_id = unsafe { bpf_skb_cgroup_id(ctx.as_ptr() as *mut _) };

    match ip_version {
        4 => {
            let mut buffer = [0; Ipv4Hdr::LEN];
            ctx.load_bytes(0, &mut buffer)?;
            let ipv4_header: *const Ipv4Hdr = buffer.as_ptr() as *const Ipv4Hdr;
            let source_address = unsafe { (*ipv4_header).src_addr() };
            let destination_address = unsafe { (*ipv4_header).dst_addr() };

            let (source_port, destination_port) =
                match unsafe { transmute::<u8, IpProto>((*ipv4_header).proto) } {
                    IpProto::Tcp => {
                        let mut buffer = [0; TcpHdr::LEN];
                        ctx.load_bytes(Ipv4Hdr::LEN, &mut buffer)?;
                        let tcp_header: *const TcpHdr = buffer.as_ptr() as *const TcpHdr;
                        (
                            u16::from_be_bytes(unsafe { (*tcp_header).source }),
                            u16::from_be_bytes(unsafe { (*tcp_header).dest }),
                        )
                    }
                    IpProto::Udp => {
                        let mut buffer = [0; UdpHdr::LEN];
                        ctx.load_bytes(Ipv4Hdr::LEN, &mut buffer)?;
                        let udp_header: *const UdpHdr = buffer.as_ptr() as *const UdpHdr;
                        unsafe { ((*udp_header).src_port(), (*udp_header).dst_port()) }
                    }
                    _ => return Ok(SK_PASS),
                };

            if firewall_should_block_ipv4(
                ctx,
                cgroup_id,
                source_address,
                source_port,
                destination_address,
                destination_port,
            ) {
                return Ok(SK_DROP);
            }
        }
        6 => {
            let mut buffer = [0; Ipv6Hdr::LEN];
            ctx.load_bytes(0, &mut buffer)?;
            let ipv6_header: *const Ipv6Hdr = buffer.as_ptr() as *const Ipv6Hdr;
            let source_address = unsafe { (*ipv6_header).src_addr() };
            let destination_address = unsafe { (*ipv6_header).dst_addr() };

            let (source_port, destination_port) =
                match unsafe { transmute::<u8, IpProto>((*ipv6_header).next_hdr) } {
                    IpProto::Tcp => {
                        let mut buffer = [0; TcpHdr::LEN];
                        ctx.load_bytes(Ipv6Hdr::LEN, &mut buffer)?;
                        let tcp_header: *const TcpHdr = buffer.as_ptr() as *const TcpHdr;
                        (
                            u16::from_be_bytes(unsafe { (*tcp_header).source }),
                            u16::from_be_bytes(unsafe { (*tcp_header).dest }),
                        )
                    }
                    IpProto::Udp => {
                        let mut buffer = [0; UdpHdr::LEN];
                        ctx.load_bytes(Ipv6Hdr::LEN, &mut buffer)?;
                        let udp_header: *const UdpHdr = buffer.as_ptr() as *const UdpHdr;
                        unsafe { ((*udp_header).src_port(), (*udp_header).dst_port()) }
                    }
                    _ => return Ok(SK_PASS),
                };

            if firewall_should_block_ipv6(
                ctx,
                cgroup_id,
                source_address,
                source_port,
                destination_address,
                destination_port,
            ) {
                return Ok(SK_DROP);
            }
        }
        _ => return Ok(SK_PASS),
    }

    Ok(SK_PASS)
}

#[cfg(not(test))]
#[panic_handler]
pub fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
