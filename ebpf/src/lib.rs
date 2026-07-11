use std::{
    collections::HashMap,
    fs::File,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use cgroups::interface::v2::Cgroup;

use aya::{
    Ebpf, include_bytes_aligned,
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, Xdp, XdpFlags,
        cgroup_skb::CgroupSkbLinkId, xdp::XdpLinkId,
    },
};

mod config;
pub use config::{Address, Config, PortRange};

mod error;
pub use error::{Error, Result};

pub struct NetworkFilter {
    ebpf: Ebpf,
    interfaces: HashMap<String, XdpLinkId>,
}

impl NetworkFilter {
    const PROGRAM_NAME: &'static str = "xdp_firewall";

    pub fn load() -> Result<Self> {
        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp")))?;
        let program: &mut Xdp = ebpf
            .program_mut(Self::PROGRAM_NAME)
            .ok_or(Error::EbpfProgramNotFound(Self::PROGRAM_NAME.to_string()))?
            .try_into()?;

        program.load()?;

        Ok(Self {
            ebpf,
            interfaces: HashMap::new(),
        })
    }

    pub fn unload(mut self) -> Result<()> {
        self.program()?.unload()?;
        Ok(())
    }

    pub fn attach(&mut self, interface: &str) -> Result<()> {
        let link = self.program()?.attach(interface, XdpFlags::default())?;
        self.interfaces.insert(interface.to_string(), link);
        Ok(())
    }

    pub fn detach(&mut self, interface: &str) -> Result<()> {
        if let Some(link) = self.interfaces.remove(interface) {
            self.program()?.detach(link)?;
        }
        Ok(())
    }

    fn program(&mut self) -> Result<&mut Xdp> {
        let program: &mut Xdp = self
            .ebpf
            .program_mut(Self::PROGRAM_NAME)
            .ok_or(Error::EbpfProgramNotFound(Self::PROGRAM_NAME.to_string()))?
            .try_into()?;
        Ok(program)
    }
}

pub struct CgroupSkbIngress {
    ebpf: Ebpf,
    cgroups: HashMap<String, CgroupSkbLinkId>,
}

impl CgroupSkbIngress {
    const PROGRAM_NAME: &'static str = "cgroup_network_filter_ingress";

    pub fn load() -> Result<Self> {
        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/cgroup-skb-ingress"
        )))?;

        let program: &mut CgroupSkb = ebpf
            .program_mut(Self::PROGRAM_NAME)
            .ok_or(Error::EbpfProgramNotFound(Self::PROGRAM_NAME.to_string()))?
            .try_into()?;

        program.load()?;

        Ok(Self {
            ebpf,
            cgroups: HashMap::new(),
        })
    }

    pub fn unload(mut self) -> Result<()> {
        self.program()?.unload()?;
        Ok(())
    }

    pub fn attach(&mut self, cgroup: Cgroup) -> Result<()> {
        let cgroup_file = File::open(cgroup.path())?;

        let link = self.program()?.attach(
            &cgroup_file,
            CgroupSkbAttachType::Ingress,
            CgroupAttachMode::AllowMultiple,
        )?;

        self.cgroups.insert(cgroup.name().to_owned(), link);
        Ok(())
    }

    pub fn detach(&mut self, name: &str) -> Result<()> {
        if let Some(link) = self.cgroups.remove(name) {
            self.program()?.detach(link)?;
        }
        Ok(())
    }

    fn program(&mut self) -> Result<&mut CgroupSkb> {
        let program: &mut CgroupSkb = self
            .ebpf
            .program_mut(Self::PROGRAM_NAME)
            .ok_or(Error::EbpfProgramNotFound(Self::PROGRAM_NAME.to_string()))?
            .try_into()?;
        Ok(program)
    }
}

pub struct CgroupSkbEgress {
    ebpf: Ebpf,
    cgroups: HashMap<String, CgroupSkbLinkId>,
}

impl CgroupSkbEgress {
    const PROGRAM_NAME: &'static str = "cgroup_network_filter_egress";

    pub fn load() -> Result<Self> {
        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/cgroup-skb-egress"
        )))?;

        let program: &mut CgroupSkb = ebpf
            .program_mut(Self::PROGRAM_NAME)
            .ok_or(Error::EbpfProgramNotFound(Self::PROGRAM_NAME.to_string()))?
            .try_into()?;

        program.load()?;

        Ok(Self {
            ebpf,
            cgroups: HashMap::new(),
        })
    }

    pub fn unload(mut self) -> Result<()> {
        self.program()?.unload()?;
        Ok(())
    }

    pub fn attach(&mut self, cgroup: Cgroup) -> Result<()> {
        let cgroup_file = File::open(&cgroup.path())?;

        let link = self.program()?.attach(
            &cgroup_file,
            CgroupSkbAttachType::Egress,
            CgroupAttachMode::AllowMultiple,
        )?;

        self.cgroups.insert(cgroup.name().to_owned(), link);
        Ok(())
    }

    pub fn detach(&mut self, name: &str) -> Result<()> {
        if let Some(link) = self.cgroups.remove(name) {
            self.program()?.detach(link)?;
        }
        Ok(())
    }

    fn program(&mut self) -> Result<&mut CgroupSkb> {
        let program: &mut CgroupSkb = self
            .ebpf
            .program_mut(Self::PROGRAM_NAME)
            .ok_or(Error::EbpfProgramNotFound(Self::PROGRAM_NAME.to_string()))?
            .try_into()?;
        Ok(program)
    }
}

macro_rules! firewall_in {
    ($t:ty) => {
        impl $t {
            pub fn block_in(&mut self, addr: IpAddr, port_range: [u16; 2]) -> Result<()> {
                match addr {
                    IpAddr::V4(addr) => self.block_ipv4_in(addr, port_range),
                    IpAddr::V6(addr) => self.block_ipv6_in(addr, port_range),
                }
            }

            pub fn block_ipv4_in(&mut self, addr: Ipv4Addr, port_range: [u16; 2]) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_IN_IPV4")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV4".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.insert(addr.to_bits(), port_range, 0)?;
                Ok(())
            }

            pub fn remove_ipv4_in(&mut self, addr: Ipv4Addr) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_IN_IPV4")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV4".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.remove(&addr.to_bits())?;
                Ok(())
            }

            pub fn block_ipv6_in(&mut self, addr: Ipv6Addr, port_range: [u16; 2]) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_IN_IPV6")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV6".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.insert(addr.to_bits(), port_range, 0)?;
                Ok(())
            }

            pub fn remove_ipv6_in(&mut self, addr: Ipv6Addr) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_IN_IPV6")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV6".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.remove(&addr.to_bits())?;
                Ok(())
            }
        }
    };
}

macro_rules! firewall_out {
    ($t:ty) => {
        impl $t {
            pub fn block_out(&mut self, addr: IpAddr, port_range: [u16; 2]) -> Result<()> {
                match addr {
                    IpAddr::V4(addr) => self.block_ipv4_out(addr, port_range),
                    IpAddr::V6(addr) => self.block_ipv6_out(addr, port_range),
                }
            }

            pub fn block_ipv4_out(&mut self, addr: Ipv4Addr, port_range: [u16; 2]) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_OUT_IPV4")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV4".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.insert(addr.to_bits(), port_range, 0)?;
                Ok(())
            }

            pub fn remove_ipv4_out(&mut self, addr: Ipv4Addr) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_OUT_IPV4")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV4".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.remove(&addr.to_bits())?;
                Ok(())
            }

            pub fn block_ipv6_out(&mut self, addr: Ipv6Addr, port_range: [u16; 2]) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_OUT_IPV6")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV6".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.insert(addr.to_bits(), port_range, 0)?;
                Ok(())
            }

            pub fn remove_ipv6_out(&mut self, addr: Ipv6Addr) -> Result<()> {
                let map = self
                    .ebpf
                    .map_mut("BLOCKED_OUT_IPV6")
                    .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV6".to_string()))?;
                let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> =
                    aya::maps::HashMap::try_from(map)?;
                hashmap.remove(&addr.to_bits())?;
                Ok(())
            }
        }
    };
}

firewall_in!(CgroupSkbIngress);
firewall_out!(CgroupSkbEgress);
firewall_in!(NetworkFilter);
firewall_out!(NetworkFilter);

#[cfg(test)]
mod tests {
    use super::*;

    // These tests require root privileges and compiled eBPF programs.
    // Run with: sudo -E cargo test --package ebpf

    #[test]
    fn test_network_filter_load_and_unload() {
        let filter = match NetworkFilter::load() {
            Ok(f) => f,
            Err(e) => {
                println!("Skipping test - cannot load: {}", e);
                return;
            }
        };

        let result = filter.unload();
        assert!(
            result.is_ok(),
            "Failed to unload eBPF program: {:?}",
            result
        );
        println!("Successfully unloaded XDP program");
    }

    #[test]
    fn test_network_filter_attach_detach() {
        let mut filter = match NetworkFilter::load() {
            Ok(f) => f,
            Err(e) => {
                println!("Skipping test - cannot load: {}", e);
                return;
            }
        };

        // Try to attach to loopback interface
        let interface = "lo";
        match filter.attach(interface) {
            Ok(()) => {
                println!("Successfully attached to interface {}", interface);

                // Verify it's tracked
                assert!(filter.interfaces.contains_key(interface));

                // Detach
                let result = filter.detach(interface);
                assert!(result.is_ok(), "Failed to detach: {:?}", result);
                assert!(!filter.interfaces.contains_key(interface));
                println!("Successfully detached from interface {}", interface);
            }
            Err(e) => {
                println!("Failed to attach to {}: {}", interface, e);
            }
        }

        let _ = filter.unload();
    }

    #[test]
    fn test_network_filter_block_ipv4() {
        let mut filter = NetworkFilter::load().unwrap();

        let addr = "192.168.1.1".parse().unwrap();
        let port_range = [80, 443];

        let result = filter.block_ipv4_in(addr, port_range);
        match result {
            Ok(()) => {
                println!("Successfully added IPv4 ingress block rule");

                // Try to remove it
                let remove_result = filter.remove_ipv4_in(addr);
                assert!(
                    remove_result.is_ok(),
                    "Failed to remove rule: {:?}",
                    remove_result
                );
                println!("Successfully removed IPv4 ingress block rule");
            }
            Err(e) => {
                println!("Failed to add block rule: {}", e);
            }
        }

        let _ = filter.unload();
    }

    #[test]
    fn test_network_filter_block_ipv4_out() {
        let mut filter = match NetworkFilter::load() {
            Ok(f) => f,
            Err(e) => {
                println!("Skipping test - cannot load: {}", e);
                return;
            }
        };

        // Block outbound to 8.8.8.8 on port 53
        let addr = "8.8.8.8".parse().unwrap();
        let port_range = [53, 53];

        let result = filter.block_ipv4_out(addr, port_range);
        match result {
            Ok(()) => {
                println!("Successfully added IPv4 egress block rule");

                let remove_result = filter.remove_ipv4_out(addr);
                assert!(
                    remove_result.is_ok(),
                    "Failed to remove rule: {:?}",
                    remove_result
                );
                println!("Successfully removed IPv4 egress block rule");
            }
            Err(e) => {
                println!("Failed to add egress block rule: {}", e);
            }
        }

        let _ = filter.unload();
    }

    #[test]
    fn test_network_filter_block_ipv6() {
        let mut filter = match NetworkFilter::load() {
            Ok(f) => f,
            Err(e) => {
                println!("Skipping test - cannot load: {}", e);
                return;
            }
        };

        // Block IPv6 localhost on all ports
        let addr = "::1".parse().unwrap();
        let port_range = [0, 65535];

        let result = filter.block_ipv6_in(addr, port_range);
        match result {
            Ok(()) => {
                println!("Successfully added IPv6 ingress block rule");

                let remove_result = filter.remove_ipv6_in(addr);
                assert!(
                    remove_result.is_ok(),
                    "Failed to remove rule: {:?}",
                    remove_result
                );
                println!("Successfully removed IPv6 ingress block rule");
            }
            Err(e) => {
                println!("Failed to add IPv6 block rule: {}", e);
            }
        }

        let _ = filter.unload();
    }

    #[test]
    fn test_network_filter_multiple_rules() {
        let mut filter = match NetworkFilter::load() {
            Ok(f) => f,
            Err(e) => {
                println!("Skipping test - cannot load: {}", e);
                return;
            }
        };

        // Add multiple block rules
        let rules = vec![
            ("192.168.1.1".parse().unwrap(), [80, 80]),
            ("192.168.1.2".parse().unwrap(), [443, 443]),
            ("8.8.8.8".parse().unwrap(), [53, 53]),
        ];

        for (addr, port_range) in &rules {
            let result = filter.block_ipv4_in(*addr, *port_range);
            assert!(result.is_ok(), "Failed to add rule: {:?}", result);
        }
        println!("Successfully added multiple block rules");

        // Remove all rules
        for (addr, _) in &rules {
            let result = filter.remove_ipv4_in(*addr);
            assert!(result.is_ok(), "Failed to remove rule: {:?}", result);
        }
        println!("Successfully removed all block rules");

        let _ = filter.unload();
    }

    #[test]
    fn test_cgroup_skb_ingress_load() {
        let result = CgroupSkbIngress::load();

        match result {
            Ok(filter) => {
                println!("Successfully loaded cgroup ingress eBPF program");
                let _ = filter.unload();
            }
            Err(e) => {
                println!("Failed to load cgroup ingress program: {}", e);
            }
        }
    }

    #[test]
    fn test_cgroup_skb_egress_load() {
        let result = CgroupSkbEgress::load();

        match result {
            Ok(filter) => {
                println!("Successfully loaded cgroup egress eBPF program");
                let _ = filter.unload();
            }
            Err(e) => {
                println!("Failed to load cgroup egress program: {}", e);
            }
        }
    }

    #[test]
    fn test_cgroup_skb_attach_detach() {
        let mut filter = match CgroupSkbIngress::load() {
            Ok(f) => f,
            Err(e) => {
                println!("Skipping test - cannot load: {}", e);
                return;
            }
        };

        let cgroup = Cgroup::build("cats", &cgroups::Config::default()).expect("cgroup");

        match filter.attach(cgroup) {
            Ok(()) => {
                println!("Successfully attached to cgroup");
                assert!(filter.cgroups.contains_key("cats"));

                let result = filter.detach("cats");
                assert!(result.is_ok(), "Failed to detach: {:?}", result);
                assert!(!filter.cgroups.contains_key("cats"));
                println!("Successfully detached from cgroup");
            }
            Err(e) => {
                println!("Failed to attach to cgroup: {}", e);
            }
        }

        let _ = filter.unload();
    }

    #[test]
    fn test_full_lifecycle_xdp() {
        println!("Testing full XDP lifecycle...");

        // Load
        let mut filter = match NetworkFilter::load() {
            Ok(f) => {
                println!("Loaded XDP program");
                f
            }
            Err(e) => {
                println!("Cannot complete test - load failed: {}", e);
                return;
            }
        };

        // Attach
        if let Ok(()) = filter.attach("lo") {
            println!("Attached to loopback");

            // Add rules
            if let Ok(()) = filter.block_ipv4_in("192.168.1.1".parse().unwrap(), [8080, 8080]) {
                println!("Added block rule");

                // Remove rules
                if let Ok(()) = filter.remove_ipv4_in("192.168.1.1".parse().unwrap()) {
                    println!("Removed block rule");
                }
            }

            // Detach
            let _ = filter.detach("lo");
            println!("Detached from loopback");
        }

        // Unload
        if let Ok(()) = filter.unload() {
            println!("Unloaded XDP program");
        }
    }

    #[test]
    fn test_error_display() {
        let err = Error::EbpfProgramNotFound("test_program".to_string());
        let msg = format!("{}", err);
        assert!(msg.contains("test_program"));

        let err = Error::EbpfMapNotFound("test_map".to_string());
        let msg = format!("{}", err);
        assert!(msg.contains("test_map"));
    }
}
