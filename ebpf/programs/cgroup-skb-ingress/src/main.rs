#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::sk_action::{SK_DROP, SK_PASS},
    helpers::bpf_skb_cgroup_id,
    macros::cgroup_skb,
    programs::SkBuffContext,
};
use aya_log_ebpf::error;
use common::{default_denies, firewall_should_block_ipv4, firewall_should_block_ipv6};
use network_types::ip::{Ipv4Hdr, Ipv6Hdr};

const TCP: u8 = 6;
const UDP: u8 = 17;

#[cgroup_skb(ingress)]
pub fn cgroup_network_filter_ingress(ctx: SkBuffContext) -> i32 {
    match try_firewall(&ctx) {
        Ok(ret) => ret as i32,
        Err(err) => {
            error!(&ctx, "error occurred {}", err);
            // Fail closed. The kernel reads any non-zero return as "allow",
            // so the error code itself must never be returned.
            SK_DROP as i32
        }
    }
}

/// The ports of a TCP or UDP header at `offset`. Other protocols have none,
/// and are judged as port 0: they match rules for a whole address (`*`) and
/// nothing narrower.
fn ports(ctx: &SkBuffContext, protocol: u8, offset: usize) -> Result<(u16, u16), i64> {
    if protocol != TCP && protocol != UDP {
        return Ok((0, 0));
    }
    // Source and destination port come first in both headers.
    let mut buffer = [0u8; 4];
    ctx.load_bytes(offset, &mut buffer)?;
    Ok((
        u16::from_be_bytes([buffer[0], buffer[1]]),
        u16::from_be_bytes([buffer[2], buffer[3]]),
    ))
}

fn try_firewall(ctx: &SkBuffContext) -> Result<u32, i64> {
    // NOTE: cgroup_skb hooks see the packet starting at the IP header, there
    // is no Ethernet header here (unlike XDP, which sees the full frame).
    let mut version_byte = [0u8; 1];
    ctx.load_bytes(0, &mut version_byte)?;
    let ip_version = version_byte[0] >> 4;

    let cgroup_id = unsafe { bpf_skb_cgroup_id(ctx.as_ptr() as *mut _) };

    match ip_version {
        4 => {
            let mut buffer = [0; Ipv4Hdr::LEN];
            ctx.load_bytes(0, &mut buffer)?;
            let ipv4_header: *const Ipv4Hdr = buffer.as_ptr() as *const Ipv4Hdr;
            let source_address = unsafe { (*ipv4_header).src_addr() };
            let destination_address = unsafe { (*ipv4_header).dst_addr() };

            // The header is longer than 20 bytes when it has options, which
            // an unprivileged socket can set. The ports follow the options.
            let header_len = ((version_byte[0] & 0x0f) as usize) * 4;
            if header_len < Ipv4Hdr::LEN {
                return Ok(SK_DROP);
            }
            let (source_port, destination_port) =
                ports(ctx, unsafe { (*ipv4_header).proto }, header_len)?;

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

            // Behind an extension header the ports are not where the fixed
            // header ends, `ports` then answers 0 for them.
            let (source_port, destination_port) =
                ports(ctx, unsafe { (*ipv6_header).next_hdr }, Ipv6Hdr::LEN)?;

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
        _ => {
            return Ok(if default_denies(cgroup_id) {
                SK_DROP
            } else {
                SK_PASS
            });
        }
    }

    Ok(SK_PASS)
}

#[cfg(not(test))]
#[panic_handler]
pub fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
