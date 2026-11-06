use std::{
    collections::HashMap,
    fs::File,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt as _,
};

use cgroups::interface::v2::Cgroup;
use common::{GLOBAL_CGROUP_ID, Ipv4Key, Ipv6Key};

use aya::{
    Ebpf, include_bytes_aligned,
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, Xdp, XdpMode,
        cgroup_skb::CgroupSkbLinkId, xdp::XdpLinkId,
    },
};

mod config;
pub use config::{Address, AllowList, Config, NetworkConfig, NetworkMode, PortRange};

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
        let link = self.program()?.attach(interface, XdpMode::Default)?;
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

/// A cgroup attached to a scoped filter, along with the cgroup id needed to
/// key rules for it (the same id the eBPF side gets from
/// `bpf_skb_cgroup_id()`).
struct AttachedCgroup {
    link: CgroupSkbLinkId,
    cgroup_id: u64,
}

/// Rules currently scoped to one cgroup id, tracked purely so `detach` can
/// remove them from the shared maps — BPF hashmaps have no "delete every
/// entry matching this cgroup_id" operation, so this side-table is what
/// makes that possible without leaking entries across sessions.
#[derive(Default)]
struct CgroupRules {
    ipv4: Vec<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
    allow_ipv4: Vec<Ipv4Addr>,
    allow_ipv6: Vec<Ipv6Addr>,
    whitelist: bool,
}

/// The names of the maps one direction's rules live in.
struct Maps {
    blocked_v4: &'static str,
    blocked_v6: &'static str,
    allowed_v4: &'static str,
    allowed_v6: &'static str,
}

const IN_MAPS: Maps = Maps {
    blocked_v4: "BLOCKED_IN_IPV4",
    blocked_v6: "BLOCKED_IN_IPV6",
    allowed_v4: "ALLOWED_IN_IPV4",
    allowed_v6: "ALLOWED_IN_IPV6",
};

const OUT_MAPS: Maps = Maps {
    blocked_v4: "BLOCKED_OUT_IPV4",
    blocked_v6: "BLOCKED_OUT_IPV6",
    allowed_v4: "ALLOWED_OUT_IPV4",
    allowed_v6: "ALLOWED_OUT_IPV6",
};

/// Removes everything recorded for `cgroup_id`. Tries every entry even if one
/// fails (a rule left behind is worse than an error), then reports the first
/// failure.
fn clear_rules(ebpf: &mut Ebpf, cgroup_id: u64, rules: CgroupRules, maps: &Maps) -> Result<()> {
    let mut first = Ok(());
    let mut note = |result: Result<()>| {
        if first.is_ok() {
            first = result;
        }
    };
    for addr in rules.ipv4 {
        note(remove_ipv4_rule(ebpf, maps.blocked_v4, cgroup_id, addr));
    }
    for addr in rules.ipv6 {
        note(remove_ipv6_rule(ebpf, maps.blocked_v6, cgroup_id, addr));
    }
    for addr in rules.allow_ipv4 {
        note(remove_ipv4_rule(ebpf, maps.allowed_v4, cgroup_id, addr));
    }
    for addr in rules.allow_ipv6 {
        note(remove_ipv6_rule(ebpf, maps.allowed_v6, cgroup_id, addr));
    }
    if rules.whitelist {
        note(set_mode(ebpf, cgroup_id, false));
    }
    first
}

/// Makes the default of `cgroup_id` "drop" (`true`) or "pass" (`false`).
fn set_mode(ebpf: &mut Ebpf, cgroup_id: u64, whitelist: bool) -> Result<()> {
    let map = ebpf
        .map_mut("NET_MODE")
        .ok_or_else(|| Error::EbpfMapNotFound("NET_MODE".to_owned()))?;
    let mut modes: aya::maps::HashMap<_, u64, u8> = aya::maps::HashMap::try_from(map)?;
    if whitelist {
        modes.insert(cgroup_id, common::MODE_WHITELIST, 0)?;
    } else {
        modes.remove(&cgroup_id)?;
    }
    Ok(())
}

pub struct CgroupSkbIngress {
    ebpf: Ebpf,
    cgroups: HashMap<String, AttachedCgroup>,
    rules: HashMap<u64, CgroupRules>,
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
            rules: HashMap::new(),
        })
    }

    pub fn unload(mut self) -> Result<()> {
        self.program()?.unload()?;
        Ok(())
    }

    /// Attaches to the given cgroup and returns its cgroup id. Pass that id
    /// to `block_ipv4_in`/`block_ipv6_in`/`block_in` to scope rules to this
    /// specific container/session rather than any other cgroup attached to
    /// this same filter.
    pub fn attach(&mut self, cgroup: &Cgroup) -> Result<u64> {
        let cgroup_file = File::open(cgroup.path())?;
        let cgroup_id = cgroup_file.metadata()?.ino();

        let link = self.program()?.attach(
            &cgroup_file,
            CgroupSkbAttachType::Ingress,
            CgroupAttachMode::AllowMultiple,
        )?;

        self.cgroups
            .insert(cgroup.name().to_owned(), AttachedCgroup { link, cgroup_id });
        Ok(cgroup_id)
    }

    /// Detaches the given cgroup and removes every rule scoped to it, so the
    /// shared maps don't accumulate dead entries once the session ends.
    pub fn detach(&mut self, name: &str) -> Result<()> {
        if let Some(AttachedCgroup { link, cgroup_id }) = self.cgroups.remove(name) {
            // Whatever happens to the rules, the program must come off.
            let cleared = match self.rules.remove(&cgroup_id) {
                Some(rules) => clear_rules(&mut self.ebpf, cgroup_id, rules, &IN_MAPS),
                None => Ok(()),
            };
            self.program()?.detach(link)?;
            cleared?;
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
    cgroups: HashMap<String, AttachedCgroup>,
    rules: HashMap<u64, CgroupRules>,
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
            rules: HashMap::new(),
        })
    }

    pub fn unload(mut self) -> Result<()> {
        self.program()?.unload()?;
        Ok(())
    }

    /// Attaches to the given cgroup and returns its cgroup id. Pass that id
    /// to `block_ipv4_out`/`block_ipv6_out`/`block_out` to scope rules to
    /// this specific container/session rather than any other cgroup
    /// attached to this same filter.
    pub fn attach(&mut self, cgroup: &Cgroup) -> Result<u64> {
        let cgroup_file = File::open(cgroup.path())?;
        let cgroup_id = cgroup_file.metadata()?.ino();

        let link = self.program()?.attach(
            &cgroup_file,
            CgroupSkbAttachType::Egress,
            CgroupAttachMode::AllowMultiple,
        )?;

        self.cgroups
            .insert(cgroup.name().to_owned(), AttachedCgroup { link, cgroup_id });
        Ok(cgroup_id)
    }

    /// Detaches the given cgroup and removes every rule scoped to it, so the
    /// shared maps don't accumulate dead entries once the session ends.
    pub fn detach(&mut self, name: &str) -> Result<()> {
        if let Some(AttachedCgroup { link, cgroup_id }) = self.cgroups.remove(name) {
            // Whatever happens to the rules, the program must come off.
            let cleared = match self.rules.remove(&cgroup_id) {
                Some(rules) => clear_rules(&mut self.ebpf, cgroup_id, rules, &OUT_MAPS),
                None => Ok(()),
            };
            self.program()?.detach(link)?;
            cleared?;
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

/// Shared map manipulation, used by both the cgroup-scoped and global
/// (XDP) rule methods below — the only difference between "a rule for this
/// specific container" and "a global rule" is which `cgroup_id` goes into
/// the key (a real one, or [`GLOBAL_CGROUP_ID`]).
fn insert_ipv4_rule(
    ebpf: &mut Ebpf,
    map_name: &str,
    cgroup_id: u64,
    addr: Ipv4Addr,
    port_range: [u16; 2],
) -> Result<()> {
    let map = ebpf
        .map_mut(map_name)
        .ok_or_else(|| Error::EbpfMapNotFound(map_name.to_string()))?;
    let mut hashmap: aya::maps::HashMap<_, Ipv4Key, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
    let key = Ipv4Key {
        cgroup_id,
        address: addr.to_bits(),
    };
    hashmap.insert(key, port_range, 0)?;
    Ok(())
}

fn remove_ipv4_rule(ebpf: &mut Ebpf, map_name: &str, cgroup_id: u64, addr: Ipv4Addr) -> Result<()> {
    let map = ebpf
        .map_mut(map_name)
        .ok_or_else(|| Error::EbpfMapNotFound(map_name.to_string()))?;
    let mut hashmap: aya::maps::HashMap<_, Ipv4Key, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
    let key = Ipv4Key {
        cgroup_id,
        address: addr.to_bits(),
    };
    hashmap.remove(&key)?;
    Ok(())
}

fn insert_ipv6_rule(
    ebpf: &mut Ebpf,
    map_name: &str,
    cgroup_id: u64,
    addr: Ipv6Addr,
    port_range: [u16; 2],
) -> Result<()> {
    let map = ebpf
        .map_mut(map_name)
        .ok_or_else(|| Error::EbpfMapNotFound(map_name.to_string()))?;
    let mut hashmap: aya::maps::HashMap<_, Ipv6Key, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
    let key = Ipv6Key {
        cgroup_id,
        address: addr.to_bits(),
    };
    hashmap.insert(key, port_range, 0)?;
    Ok(())
}

fn remove_ipv6_rule(ebpf: &mut Ebpf, map_name: &str, cgroup_id: u64, addr: Ipv6Addr) -> Result<()> {
    let map = ebpf
        .map_mut(map_name)
        .ok_or_else(|| Error::EbpfMapNotFound(map_name.to_string()))?;
    let mut hashmap: aya::maps::HashMap<_, Ipv6Key, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
    let key = Ipv6Key {
        cgroup_id,
        address: addr.to_bits(),
    };
    hashmap.remove(&key)?;
    Ok(())
}

/// Rule methods scoped to a specific cgroup id — used by `CgroupSkbIngress`
/// (`BLOCKED_IN_*`) and `CgroupSkbEgress` (`BLOCKED_OUT_*`). Every insert is
/// also recorded in `self.rules` so `detach` can clean it up later.
macro_rules! firewall_scoped {
    ($t:ty, $block_dir:ident, $block_ipv4_dir:ident, $remove_ipv4_dir:ident, $block_ipv6_dir:ident, $remove_ipv6_dir:ident, $map_v4:literal, $map_v6:literal) => {
        impl $t {
            pub fn $block_dir(
                &mut self,
                cgroup_id: u64,
                addr: IpAddr,
                port_range: [u16; 2],
            ) -> Result<()> {
                match addr {
                    IpAddr::V4(addr) => self.$block_ipv4_dir(cgroup_id, addr, port_range),
                    IpAddr::V6(addr) => self.$block_ipv6_dir(cgroup_id, addr, port_range),
                }
            }

            pub fn $block_ipv4_dir(
                &mut self,
                cgroup_id: u64,
                addr: Ipv4Addr,
                port_range: [u16; 2],
            ) -> Result<()> {
                insert_ipv4_rule(&mut self.ebpf, $map_v4, cgroup_id, addr, port_range)?;
                self.rules.entry(cgroup_id).or_default().ipv4.push(addr);
                Ok(())
            }

            pub fn $remove_ipv4_dir(&mut self, cgroup_id: u64, addr: Ipv4Addr) -> Result<()> {
                remove_ipv4_rule(&mut self.ebpf, $map_v4, cgroup_id, addr)?;
                if let Some(rules) = self.rules.get_mut(&cgroup_id) {
                    rules.ipv4.retain(|a| *a != addr);
                }
                Ok(())
            }

            pub fn $block_ipv6_dir(
                &mut self,
                cgroup_id: u64,
                addr: Ipv6Addr,
                port_range: [u16; 2],
            ) -> Result<()> {
                insert_ipv6_rule(&mut self.ebpf, $map_v6, cgroup_id, addr, port_range)?;
                self.rules.entry(cgroup_id).or_default().ipv6.push(addr);
                Ok(())
            }

            pub fn $remove_ipv6_dir(&mut self, cgroup_id: u64, addr: Ipv6Addr) -> Result<()> {
                remove_ipv6_rule(&mut self.ebpf, $map_v6, cgroup_id, addr)?;
                if let Some(rules) = self.rules.get_mut(&cgroup_id) {
                    rules.ipv6.retain(|a| *a != addr);
                }
                Ok(())
            }
        }
    };
}

/// Rule methods for global (host-wide) rules — used only by `NetworkFilter`
/// (XDP), which has no cgroup context to scope by. Always keys with
/// [`GLOBAL_CGROUP_ID`]; no per-attachment cleanup needed since these
/// aren't tied to any particular container's lifecycle.
macro_rules! firewall_global {
    ($t:ty, $block_dir:ident, $block_ipv4_dir:ident, $remove_ipv4_dir:ident, $block_ipv6_dir:ident, $remove_ipv6_dir:ident, $map_v4:literal, $map_v6:literal) => {
        impl $t {
            pub fn $block_dir(&mut self, addr: IpAddr, port_range: [u16; 2]) -> Result<()> {
                match addr {
                    IpAddr::V4(addr) => self.$block_ipv4_dir(addr, port_range),
                    IpAddr::V6(addr) => self.$block_ipv6_dir(addr, port_range),
                }
            }

            pub fn $block_ipv4_dir(&mut self, addr: Ipv4Addr, port_range: [u16; 2]) -> Result<()> {
                insert_ipv4_rule(&mut self.ebpf, $map_v4, GLOBAL_CGROUP_ID, addr, port_range)
            }

            pub fn $remove_ipv4_dir(&mut self, addr: Ipv4Addr) -> Result<()> {
                remove_ipv4_rule(&mut self.ebpf, $map_v4, GLOBAL_CGROUP_ID, addr)
            }

            pub fn $block_ipv6_dir(&mut self, addr: Ipv6Addr, port_range: [u16; 2]) -> Result<()> {
                insert_ipv6_rule(&mut self.ebpf, $map_v6, GLOBAL_CGROUP_ID, addr, port_range)
            }

            pub fn $remove_ipv6_dir(&mut self, addr: Ipv6Addr) -> Result<()> {
                remove_ipv6_rule(&mut self.ebpf, $map_v6, GLOBAL_CGROUP_ID, addr)
            }
        }
    };
}

/// Allow rules and the default mode of one cgroup, for a whitelisted role.
/// Allows are exact addresses, like denies. A deny rule always wins.
macro_rules! allowance_scoped {
    ($t:ty, $allow_dir:ident, $whitelist:ident, $map_v4:literal, $map_v6:literal) => {
        impl $t {
            /// Makes the default for `cgroup_id` "drop": only what an allow
            /// rule names gets through. Call before any process joins.
            pub fn $whitelist(&mut self, cgroup_id: u64) -> Result<()> {
                set_mode(&mut self.ebpf, cgroup_id, true)?;
                self.rules.entry(cgroup_id).or_default().whitelist = true;
                Ok(())
            }

            pub fn $allow_dir(
                &mut self,
                cgroup_id: u64,
                addr: IpAddr,
                port_range: [u16; 2],
            ) -> Result<()> {
                match addr {
                    IpAddr::V4(addr) => {
                        insert_ipv4_rule(&mut self.ebpf, $map_v4, cgroup_id, addr, port_range)?;
                        self.rules
                            .entry(cgroup_id)
                            .or_default()
                            .allow_ipv4
                            .push(addr);
                    }
                    IpAddr::V6(addr) => {
                        insert_ipv6_rule(&mut self.ebpf, $map_v6, cgroup_id, addr, port_range)?;
                        self.rules
                            .entry(cgroup_id)
                            .or_default()
                            .allow_ipv6
                            .push(addr);
                    }
                }
                Ok(())
            }
        }
    };
}

allowance_scoped!(
    CgroupSkbIngress,
    allow_in,
    whitelist_in,
    "ALLOWED_IN_IPV4",
    "ALLOWED_IN_IPV6"
);
allowance_scoped!(
    CgroupSkbEgress,
    allow_out,
    whitelist_out,
    "ALLOWED_OUT_IPV4",
    "ALLOWED_OUT_IPV6"
);

firewall_scoped!(
    CgroupSkbIngress,
    block_in,
    block_ipv4_in,
    remove_ipv4_in,
    block_ipv6_in,
    remove_ipv6_in,
    "BLOCKED_IN_IPV4",
    "BLOCKED_IN_IPV6"
);
firewall_scoped!(
    CgroupSkbEgress,
    block_out,
    block_ipv4_out,
    remove_ipv4_out,
    block_ipv6_out,
    remove_ipv6_out,
    "BLOCKED_OUT_IPV4",
    "BLOCKED_OUT_IPV6"
);
firewall_global!(
    NetworkFilter,
    block_in,
    block_ipv4_in,
    remove_ipv4_in,
    block_ipv6_in,
    remove_ipv6_in,
    "BLOCKED_IN_IPV4",
    "BLOCKED_IN_IPV6"
);
firewall_global!(
    NetworkFilter,
    block_out,
    block_ipv4_out,
    remove_ipv4_out,
    block_ipv6_out,
    remove_ipv6_out,
    "BLOCKED_OUT_IPV4",
    "BLOCKED_OUT_IPV6"
);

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
    fn test_whitelist_rules_are_stored_and_cleared() {
        // Needs root, like the rest: only checks the maps accept the rules.
        let Ok(mut egress) = CgroupSkbEgress::load() else {
            println!("skipped: can't load eBPF here");
            return;
        };
        let id = 4242;
        egress.whitelist_out(id).unwrap();
        egress
            .allow_out(id, "10.0.0.5".parse().unwrap(), [443, 443])
            .unwrap();
        egress
            .allow_out(id, "::1".parse().unwrap(), [0, u16::MAX])
            .unwrap();
        let rules = egress.rules.remove(&id).unwrap();
        assert!(rules.whitelist);
        assert_eq!((rules.allow_ipv4.len(), rules.allow_ipv6.len()), (1, 1));
        clear_rules(&mut egress.ebpf, id, rules, &OUT_MAPS).unwrap();
        // idempotent enough to not leave the mode behind
        assert!(set_mode(&mut egress.ebpf, id, false).is_err());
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

        match filter.attach(&cgroup) {
            Ok(cgroup_id) => {
                println!("Successfully attached to cgroup (id {cgroup_id})");
                assert!(filter.cgroups.contains_key("cats"));

                // Scoped rule insertion should work with the returned id...
                let addr = "192.168.1.1".parse().unwrap();
                let result = filter.block_ipv4_in(cgroup_id, addr, [22, 22]);
                assert!(result.is_ok(), "Failed to add scoped rule: {:?}", result);
                assert!(filter.rules.get(&cgroup_id).unwrap().ipv4.contains(&addr));

                // ...and detach should clean it up automatically, not just
                // remove the link.
                let result = filter.detach("cats");
                assert!(result.is_ok(), "Failed to detach: {:?}", result);
                assert!(!filter.cgroups.contains_key("cats"));
                assert!(!filter.rules.contains_key(&cgroup_id));
                println!("Successfully detached from cgroup and cleaned up its rules");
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
