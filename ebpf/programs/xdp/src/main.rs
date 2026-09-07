#![no_std]
#![no_main]

use core::mem::transmute;

use aya_ebpf::{
    bindings::xdp_action::{XDP_DROP, XDP_PASS},
    macros::xdp,
    programs::XdpContext,
};
use aya_log_ebpf::debug;
use common::{GLOBAL_CGROUP_ID, firewall_should_block_ipv4, firewall_should_block_ipv6};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    match try_firewall(ctx) {
        Ok(ret) => ret,
        Err(_) => XDP_DROP,
    }
}

fn try_firewall(ctx: XdpContext) -> Result<u32, ()> {
    debug!(&ctx, "received a packet");

    let header: *const EthHdr = unsafe { ptr_at(&ctx, 0)? };

    match unsafe { (*header).ether_type() } {
        Ok(EtherType::Ipv4) => {
            let ipv4_header: *const Ipv4Hdr = unsafe { ptr_at(&ctx, EthHdr::LEN)? };
            let source_address = unsafe { (*ipv4_header).src_addr() };
            let destination_address = unsafe { (*ipv4_header).dst_addr() };

            let (source_port, destination_port) =
                match unsafe { transmute::<u8, IpProto>((*ipv4_header).proto) } {
                    IpProto::Tcp => {
                        let tcp_header: *const TcpHdr =
                            unsafe { ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN) }?;
                        (
                            u16::from_be_bytes(unsafe { (*tcp_header).source }),
                            u16::from_be_bytes(unsafe { (*tcp_header).dest }),
                        )
                    }
                    IpProto::Udp => {
                        let udp_header: *const UdpHdr =
                            unsafe { ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN) }?;
                        unsafe { ((*udp_header).src_port(), (*udp_header).dst_port()) }
                    }
                    _ => return Ok(XDP_PASS),
                };

            if firewall_should_block_ipv4(
                &ctx,
                GLOBAL_CGROUP_ID,
                source_address,
                source_port,
                destination_address,
                destination_port,
            ) {
                return Ok(XDP_DROP);
            }
        }
        Ok(EtherType::Ipv6) => {
            let ipv6_header: *const Ipv6Hdr = unsafe { ptr_at(&ctx, EthHdr::LEN)? };

            let source_address = unsafe { (*ipv6_header).src_addr() };
            let destination_address = unsafe { (*ipv6_header).dst_addr() };

            let (source_port, destination_port) =
                match unsafe { transmute::<u8, IpProto>((*ipv6_header).next_hdr) } {
                    IpProto::Tcp => {
                        let tcp_header: *const TcpHdr =
                            unsafe { ptr_at(&ctx, EthHdr::LEN + Ipv6Hdr::LEN) }?;
                        (
                            u16::from_be_bytes(unsafe { (*tcp_header).source }),
                            u16::from_be_bytes(unsafe { (*tcp_header).dest }),
                        )
                    }
                    IpProto::Udp => {
                        let udp_header: *const UdpHdr =
                            unsafe { ptr_at(&ctx, EthHdr::LEN + Ipv6Hdr::LEN) }?;
                        unsafe { ((*udp_header).src_port(), (*udp_header).dst_port()) }
                    }
                    _ => return Ok(XDP_PASS),
                };

            if firewall_should_block_ipv6(
                &ctx,
                GLOBAL_CGROUP_ID,
                source_address,
                source_port,
                destination_address,
                destination_port,
            ) {
                return Ok(XDP_DROP);
            }
        }
        _ => return Ok(XDP_PASS),
    }

    Ok(XDP_PASS)
}

#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

#[cfg(not(test))]
#[panic_handler]
pub fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
