use std::{collections::HashMap, fs::File};

use aya::{
    Ebpf, include_bytes_aligned,
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, Xdp, XdpFlags,
        cgroup_skb::CgroupSkbLinkId, xdp::XdpLinkId,
    },
};

mod config;
pub use config::Config;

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

    pub fn block_ipv4_in(&mut self, addr: u32, port_range: [u16; 2]) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_IN_IPV4")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV4".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.insert(addr, port_range, 0)?;
        Ok(())
    }

    pub fn block_ipv4_out(&mut self, addr: u32, port_range: [u16; 2]) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_OUT_IPV4")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV4".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.insert(addr, port_range, 0)?;
        Ok(())
    }

    pub fn remove_ipv4_in(&mut self, addr: u32) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_IN_IPV4")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV4".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.remove(&addr)?;
        Ok(())
    }

    pub fn remove_ipv4_out(&mut self, addr: u32) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_OUT_IPV4")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV4".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u32, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.remove(&addr)?;
        Ok(())
    }

    pub fn block_ipv6_in(&mut self, addr: u128, port_range: [u16; 2]) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_IN_IPV6")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV6".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.insert(addr, port_range, 0)?;
        Ok(())
    }

    pub fn block_ipv6_out(&mut self, addr: u128, port_range: [u16; 2]) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_OUT_IPV6")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV6".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.insert(addr, port_range, 0)?;
        Ok(())
    }

    pub fn remove_ipv6_in(&mut self, addr: u128) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_IN_IPV6")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_IN_IPV6".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.remove(&addr)?;
        Ok(())
    }

    pub fn remove_ipv6_out(&mut self, addr: u128) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("BLOCKED_OUT_IPV6")
            .ok_or(Error::EbpfMapNotFound("BLOCKED_OUT_IPV6".to_string()))?;
        let mut hashmap: aya::maps::HashMap<_, u128, [u16; 2]> = aya::maps::HashMap::try_from(map)?;
        hashmap.remove(&addr)?;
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

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CgroupID(u64);

impl CgroupID {
    pub fn new(id: u64) -> Self {
        Self(id)
    }

    pub fn path(&self) -> String {
        format!("/proc/{}/cgroup", self.0)
    }
}

pub struct CgroupSkbIngress {
    ebpf: Ebpf,
    cgroups: HashMap<CgroupID, CgroupSkbLinkId>,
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

    pub fn attach(&mut self, cgroup_id: CgroupID) -> Result<()> {
        let cgroup_path = cgroup_id.path();
        let cgroup_file = File::open(&cgroup_path)?;

        let link = self.program()?.attach(
            &cgroup_file,
            CgroupSkbAttachType::Ingress,
            CgroupAttachMode::AllowMultiple,
        )?;

        self.cgroups.insert(cgroup_id, link);
        Ok(())
    }

    pub fn detach(&mut self, cgroup_id: CgroupID) -> Result<()> {
        if let Some(link) = self.cgroups.remove(&cgroup_id) {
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
    cgroups: HashMap<CgroupID, CgroupSkbLinkId>,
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

    pub fn attach(&mut self, cgroup_id: CgroupID) -> Result<()> {
        let cgroup_path = cgroup_id.path();
        let cgroup_file = File::open(&cgroup_path)?;

        let link = self.program()?.attach(
            &cgroup_file,
            CgroupSkbAttachType::Egress,
            CgroupAttachMode::AllowMultiple,
        )?;

        self.cgroups.insert(cgroup_id, link);
        Ok(())
    }

    pub fn detach(&mut self, cgroup_id: CgroupID) -> Result<()> {
        if let Some(link) = self.cgroups.remove(&cgroup_id) {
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

#[cfg(test)]
mod tests {
    use testcontainers::GenericImage;

    use super::*;

    fn ebpf_container() -> GenericImage {
        GenericImage::new("ubuntu", "latest")
    }
}
