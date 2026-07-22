#![no_std]
#![no_main]

use core::mem::transmute;

use aya_ebpf::{
    bindings::sk_action::{SK_DROP, SK_PASS},
    macros::cgroup_skb,
    programs::SkBuffContext,
};
use aya_log_ebpf::error;
use common::{firewall_should_block_ipv4, firewall_should_block_ipv6};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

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
    let mut buffer = [0; EthHdr::LEN];
    ctx.load_bytes(0, &mut buffer)?;
    let header: *const EthHdr = buffer.as_ptr() as *const EthHdr;
    match unsafe { (*header).ether_type() } {
        Ok(EtherType::Ipv4) => {
            let mut buffer = [0; Ipv4Hdr::LEN];
            ctx.load_bytes(EthHdr::LEN, &mut buffer)?;
            let ipv4_header: *const Ipv4Hdr = buffer.as_ptr() as *const Ipv4Hdr;
            let source_address = unsafe { (*ipv4_header).src_addr() };
            let destination_address = unsafe { (*ipv4_header).dst_addr() };

            let (source_port, destination_port) =
                match unsafe { transmute::<u8, IpProto>((*ipv4_header).proto) } {
                    IpProto::Tcp => {
                        let mut buffer = [0; TcpHdr::LEN];
                        ctx.load_bytes(EthHdr::LEN + Ipv4Hdr::LEN, &mut buffer)?;
                        let tcp_header: *const TcpHdr = buffer.as_ptr() as *const TcpHdr;
                        (
                            u16::from_be_bytes(unsafe { (*tcp_header).source }),
                            u16::from_be_bytes(unsafe { (*tcp_header).dest }),
                        )
                    }
                    IpProto::Udp => {
                        let mut buffer = [0; UdpHdr::LEN];
                        ctx.load_bytes(EthHdr::LEN + Ipv4Hdr::LEN, &mut buffer)?;
                        let udp_header: *const UdpHdr = buffer.as_ptr() as *const UdpHdr;
                        unsafe { ((*udp_header).src_port(), (*udp_header).dst_port()) }
                    }
                    _ => return Ok(SK_PASS),
                };

            if firewall_should_block_ipv4(
                ctx,
                source_address,
                source_port,
                destination_address,
                destination_port,
            ) {
                return Ok(SK_DROP);
            }
        }
        Ok(EtherType::Ipv6) => {
            let mut buffer = [0; Ipv6Hdr::LEN];
            ctx.load_bytes(EthHdr::LEN, &mut buffer)?;
            let ipv6_header: *const Ipv6Hdr = buffer.as_ptr() as *const Ipv6Hdr;
            let source_address = unsafe { (*ipv6_header).src_addr() };
            let destination_address = unsafe { (*ipv6_header).dst_addr() };

            let (source_port, destination_port) =
                match unsafe { transmute::<u8, IpProto>((*ipv6_header).next_hdr) } {
                    IpProto::Tcp => {
                        let mut buffer = [0; TcpHdr::LEN];
                        ctx.load_bytes(EthHdr::LEN + Ipv6Hdr::LEN, &mut buffer)?;
                        let tcp_header: *const TcpHdr = buffer.as_ptr() as *const TcpHdr;
                        (
                            u16::from_be_bytes(unsafe { (*tcp_header).source }),
                            u16::from_be_bytes(unsafe { (*tcp_header).dest }),
                        )
                    }
                    IpProto::Udp => {
                        let mut buffer = [0; UdpHdr::LEN];
                        ctx.load_bytes(EthHdr::LEN + Ipv6Hdr::LEN, &mut buffer)?;
                        let udp_header: *const UdpHdr = buffer.as_ptr() as *const UdpHdr;
                        unsafe { ((*udp_header).src_port(), (*udp_header).dst_port()) }
                    }
                    _ => return Ok(SK_PASS),
                };

            if firewall_should_block_ipv6(
                ctx,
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
