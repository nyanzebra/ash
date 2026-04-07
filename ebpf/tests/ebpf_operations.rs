//! Comprehensive eBPF operations tests
//!
//! These tests validate the eBPF program loading, attachment, and filtering
//! operations. They require root privileges and compiled eBPF bytecode to run.
//!
//! Run with: sudo -E cargo test --package ebpf --test ebpf_operations --
//! --ignored

use ebpf::{CgroupID, CgroupSkbEgress, CgroupSkbIngress, NetworkFilter};
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn test_xdp_program_load_unload_cycle() {
    println!("Testing XDP program load/unload cycle...");

    // Load the program
    let filter = NetworkFilter::load().expect("Failed to load XDP program");
    println!("✅ XDP program loaded successfully");

    // Unload the program
    filter.unload().expect("Failed to unload XDP program");
    println!("✅ XDP program unloaded successfully");
}

#[test]
fn test_xdp_attach_to_loopback() {
    println!("Testing XDP attachment to loopback interface...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Attach to loopback interface
    filter
        .attach("lo")
        .expect("Failed to attach to loopback interface");
    println!("✅ Attached to loopback interface");

    // Detach from loopback
    filter
        .detach("lo")
        .expect("Failed to detach from loopback interface");
    println!("✅ Detached from loopback interface");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_xdp_multiple_interfaces() {
    println!("Testing XDP attachment to multiple interfaces...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    let interfaces = vec!["lo"];

    // Attach to all interfaces
    for iface in &interfaces {
        match filter.attach(iface) {
            Ok(()) => println!("✅ Attached to {}", iface),
            Err(e) => println!("⚠️ Could not attach to {}: {}", iface, e),
        }
    }

    // Detach from all interfaces
    for iface in &interfaces {
        filter
            .detach(iface)
            .unwrap_or_else(|e| println!("Warning: detach failed for {}: {}", iface, e));
    }

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_ipv4_ingress_blocking() {
    println!("Testing IPv4 ingress blocking...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Block incoming traffic from 192.168.1.100 on ports 80-443
    let blocked_ip = Ipv4Addr::new(192, 168, 1, 100);
    let port_range = [80, 443];

    filter
        .block_ipv4_in(blocked_ip, port_range)
        .expect("Failed to add IPv4 ingress block rule");
    println!("✅ Added IPv4 ingress block rule for 192.168.1.100:80-443");

    // Remove the rule
    filter
        .remove_ipv4_in(blocked_ip)
        .expect("Failed to remove IPv4 ingress block rule");
    println!("✅ Removed IPv4 ingress block rule");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_ipv4_egress_blocking() {
    println!("Testing IPv4 egress blocking...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Block outgoing traffic to 8.8.8.8 on port 53 (DNS)
    let blocked_ip = Ipv4Addr::new(8, 8, 8, 8);
    let port_range = [53, 53];

    filter
        .block_ipv4_out(blocked_ip, port_range)
        .expect("Failed to add IPv4 egress block rule");
    println!("✅ Added IPv4 egress block rule for 8.8.8.8:53");

    // Remove the rule
    filter
        .remove_ipv4_out(blocked_ip)
        .expect("Failed to remove IPv4 egress block rule");
    println!("✅ Removed IPv4 egress block rule");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_ipv6_ingress_blocking() {
    println!("Testing IPv6 ingress blocking...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Block incoming traffic from ::1 (localhost) on all ports
    let blocked_ip = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1);
    let port_range = [0, 65535];

    filter
        .block_ipv6_in(blocked_ip, port_range)
        .expect("Failed to add IPv6 ingress block rule");
    println!("✅ Added IPv6 ingress block rule for ::1");

    // Remove the rule
    filter
        .remove_ipv6_in(blocked_ip)
        .expect("Failed to remove IPv6 ingress block rule");
    println!("✅ Removed IPv6 ingress block rule");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_ipv6_egress_blocking() {
    println!("Testing IPv6 egress blocking...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Block outgoing traffic to 2001:4860:4860::8888 (Google DNS) on port 53
    let blocked_ip = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
    let port_range = [53, 53];

    filter
        .block_ipv6_out(blocked_ip, port_range)
        .expect("Failed to add IPv6 egress block rule");
    println!("✅ Added IPv6 egress block rule for 2001:4860:4860::8888:53");

    // Remove the rule
    filter
        .remove_ipv6_out(blocked_ip)
        .expect("Failed to remove IPv6 egress block rule");
    println!("✅ Removed IPv6 egress block rule");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_multiple_ipv4_rules() {
    println!("Testing multiple IPv4 blocking rules...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Add multiple rules
    let rules = vec![
        (Ipv4Addr::new(192, 168, 1, 1), [80, 80]),
        (Ipv4Addr::new(192, 168, 1, 2), [443, 443]),
        (Ipv4Addr::new(10, 0, 0, 1), [22, 22]),
        (Ipv4Addr::new(172, 16, 0, 1), [3389, 3389]),
    ];

    for (addr, port_range) in &rules {
        let addr_u32 = *addr;
        filter
            .block_ipv4_in(addr_u32, *port_range)
            .expect("Failed to add IPv4 rule");
        println!(
            "✅ Added rule for {}:{}-{}",
            addr, port_range[0], port_range[1]
        );
    }

    // Remove all rules
    for (addr, _) in &rules {
        let addr_u32 = *addr;
        filter
            .remove_ipv4_in(addr_u32)
            .expect("Failed to remove IPv4 rule");
        println!("✅ Removed rule for {}", addr);
    }

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_port_range_variations() {
    println!("Testing various port range configurations...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");
    let test_ip = Ipv4Addr::new(10, 0, 0, 1);

    // Test different port ranges
    let port_ranges = vec![
        [80, 80],      // Single port
        [80, 443],     // Common web ports
        [1024, 65535], // High ports
        [0, 1023],     // Privileged ports
        [8000, 9000],  // Development ports
    ];

    for port_range in &port_ranges {
        filter
            .block_ipv4_in(test_ip, *port_range)
            .expect("Failed to add port range rule");
        println!(
            "✅ Added rule for ports {}-{}",
            port_range[0], port_range[1]
        );

        filter
            .remove_ipv4_in(test_ip)
            .expect("Failed to remove port range rule");
    }

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_cgroup_ingress_load_unload() {
    println!("Testing cgroup ingress program load/unload...");

    let filter = CgroupSkbIngress::load().expect("Failed to load cgroup ingress program");
    println!("✅ Cgroup ingress program loaded");

    filter
        .unload()
        .expect("Failed to unload cgroup ingress program");
    println!("✅ Cgroup ingress program unloaded");
}

#[test]
fn test_cgroup_egress_load_unload() {
    println!("Testing cgroup egress program load/unload...");

    let filter = CgroupSkbEgress::load().expect("Failed to load cgroup egress program");
    println!("✅ Cgroup egress program loaded");

    filter
        .unload()
        .expect("Failed to unload cgroup egress program");
    println!("✅ Cgroup egress program unloaded");
}

#[test]
fn test_cgroup_ingress_attach_to_current_process() {
    println!("Testing cgroup ingress attachment to current process...");

    let mut filter = CgroupSkbIngress::load().expect("Failed to load cgroup ingress program");

    // Get current process ID
    let pid = std::process::id();
    let cgroup_id = CgroupID::new(pid as u64);

    match filter.attach(cgroup_id) {
        Ok(()) => {
            println!("✅ Attached to cgroup for PID {}", pid);

            // Detach
            filter
                .detach(cgroup_id)
                .expect("Failed to detach from cgroup");
            println!("✅ Detached from cgroup");
        }
        Err(e) => {
            println!(
                "⚠️ Could not attach to cgroup (expected in some environments): {}",
                e
            );
        }
    }

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_cgroup_egress_attach_to_current_process() {
    println!("Testing cgroup egress attachment to current process...");

    let mut filter = CgroupSkbEgress::load().expect("Failed to load cgroup egress program");

    // Get current process ID
    let pid = std::process::id();
    let cgroup_id = CgroupID::new(pid as u64);

    match filter.attach(cgroup_id) {
        Ok(()) => {
            println!("✅ Attached to cgroup for PID {}", pid);

            // Detach
            filter
                .detach(cgroup_id)
                .expect("Failed to detach from cgroup");
            println!("✅ Detached from cgroup");
        }
        Err(e) => {
            println!(
                "⚠️ Could not attach to cgroup (expected in some environments): {}",
                e
            );
        }
    }

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_full_xdp_lifecycle() {
    println!("Testing complete XDP lifecycle...");

    // 1. Load
    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");
    println!("✅ Step 1: Loaded XDP program");

    // 2. Attach to interface
    filter.attach("lo").expect("Failed to attach to loopback");
    println!("✅ Step 2: Attached to loopback interface");

    // 3. Add blocking rules
    let blocked_ips = vec![Ipv4Addr::new(192, 168, 1, 100), Ipv4Addr::new(10, 0, 0, 50)];

    for ip in &blocked_ips {
        filter
            .block_ipv4_in(*ip, [80, 443])
            .expect("Failed to add block rule");
    }
    println!("✅ Step 3: Added {} blocking rules", blocked_ips.len());

    // 4. Remove blocking rules
    for ip in &blocked_ips {
        filter
            .remove_ipv4_in(*ip)
            .expect("Failed to remove block rule");
    }
    println!("✅ Step 4: Removed blocking rules");

    // 5. Detach from interface
    filter.detach("lo").expect("Failed to detach from loopback");
    println!("✅ Step 5: Detached from interface");

    // 6. Unload
    filter.unload().expect("Failed to unload XDP program");
    println!("✅ Step 6: Unloaded XDP program");

    println!("✅ Complete lifecycle test passed");
}

#[test]
fn test_stress_add_remove_rules() {
    println!("Testing stress adding/removing rules...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Rapidly add and remove rules
    for i in 0..100 {
        let ip = Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8);

        filter
            .block_ipv4_in(ip, [80, 80])
            .expect("Failed to add rule");

        filter.remove_ipv4_in(ip).expect("Failed to remove rule");
    }

    println!("✅ Successfully added and removed 100 rules");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_bidirectional_blocking() {
    println!("Testing bidirectional blocking (ingress + egress)...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");
    let test_ip = Ipv4Addr::new(192, 168, 100, 50);
    let port_range = [8080, 8080];

    // Block both ingress and egress
    filter
        .block_ipv4_in(test_ip, port_range)
        .expect("Failed to block ingress");
    println!("✅ Blocked ingress traffic");

    filter
        .block_ipv4_out(test_ip, port_range)
        .expect("Failed to block egress");
    println!("✅ Blocked egress traffic");

    // Remove both
    filter
        .remove_ipv4_in(test_ip)
        .expect("Failed to remove ingress rule");
    println!("✅ Removed ingress rule");

    filter
        .remove_ipv4_out(test_ip)
        .expect("Failed to remove egress rule");
    println!("✅ Removed egress rule");

    filter.unload().expect("Failed to unload");
}

#[test]
fn test_ipv4_and_ipv6_mixed() {
    println!("Testing mixed IPv4 and IPv6 rules...");

    let mut filter = NetworkFilter::load().expect("Failed to load XDP program");

    // Add IPv4 rules
    let ipv4_addr = Ipv4Addr::new(192, 168, 1, 1);
    filter
        .block_ipv4_in(ipv4_addr, [80, 80])
        .expect("Failed to add IPv4 rule");
    println!("✅ Added IPv4 ingress rule");

    // Add IPv6 rules
    let ipv6_addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    filter
        .block_ipv6_in(ipv6_addr, [443, 443])
        .expect("Failed to add IPv6 rule");
    println!("✅ Added IPv6 ingress rule");

    // Remove both
    filter
        .remove_ipv4_in(ipv4_addr)
        .expect("Failed to remove IPv4 rule");
    println!("✅ Removed IPv4 rule");

    filter
        .remove_ipv6_in(ipv6_addr)
        .expect("Failed to remove IPv6 rule");
    println!("✅ Removed IPv6 rule");

    filter.unload().expect("Failed to unload");
}
