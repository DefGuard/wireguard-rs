use crate::{
    Host, InterfaceConfiguration, IpAddrMask, Key, Peer, WireguardInterfaceApi,
    WireguardInterfaceError,
    dns::{DnsConfig, clear_dns},
    netlink,
    utils::{add_peer_routing, clean_fwmark_rules},
    wgapi::{Kernel, WGApi},
};

/// Manages interfaces created with Linux kernel WireGuard module.
///
/// Communicates with kernel module using `Netlink` IPC protocol.
/// Requires Linux kernel version 5.6+.
impl WireguardInterfaceApi for WGApi<Kernel> {
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        debug!("Creating interface {}", self.ifname);
        netlink::create_interface(&self.ifname)?;
        debug!("Interface {} created successfully", self.ifname);
        Ok(())
    }

    fn assign_address(&self, address: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
        debug!("Assigning address {address} to interface {}", self.ifname);
        netlink::address_interface(&self.ifname, address)?;
        debug!(
            "Address {address} assigned to interface {} successfully",
            self.ifname
        );
        Ok(())
    }

    fn configure_interface(
        &self,
        config: &InterfaceConfiguration,
    ) -> Result<(), WireguardInterfaceError> {
        debug!(
            "Configuring interface {} with config: {config:?}",
            self.ifname
        );

        // Flush all IP addresses from WireGuard interface.
        debug!(
            "Flushing all existing IP addresses from interface {} before assigning a new one",
            self.ifname
        );
        netlink::flush_interface(&self.ifname)?;
        debug!(
            "All existing IP addresses flushed from interface {}",
            self.ifname
        );

        // Set maximum transmission unit (MTU).
        // It must be done before setting addresses. At least on Linux.
        if let Some(mtu) = config.mtu {
            debug!("Setting MTU of {mtu} for interface {}", self.ifname);
            netlink::set_mtu(&self.ifname, mtu)?;
            debug!("MTU of {mtu} set for interface {}, value: {{", self.ifname);
        } else {
            debug!(
                "Skipping setting the MTU for interface {}, as it has not been provided",
                self.ifname
            );
        }

        // Assign IP addresses to the interface.
        for address in &config.addresses {
            self.assign_address(address)?;
        }

        // configure interface
        debug!(
            "Applying the WireGuard host configuration for interface {}",
            self.ifname
        );
        let host = config.try_into()?;
        netlink::set_host(&self.ifname, &host)?;
        debug!(
            "WireGuard host configuration set for interface {}.",
            self.ifname
        );
        trace!("WireGuard host configuration: {host:?}");

        info!(
            "Interface {} has been successfully configured. \
            It has been assigned the following addresses: {:?}",
            self.ifname, config.addresses
        );
        debug!(
            "Interface {} configured with config: {config:?}",
            self.ifname
        );

        Ok(())
    }

    /// Configures peer routing. Internally uses netlink to set up routing rules for each peer.
    /// If allowed IPs contain a default route, instead of adding a route for every peer, the following changes are made:
    /// - A new default route is added
    /// - The current default route is suppressed by modifying the main routing table rule with `suppress_prefixlen 0`, this makes
    ///   it so that the whole main routing table rules are still applied except for the default route rules (so the new default route is used instead)
    /// - A rule pushing all traffic through the WireGuard interface is added with the exception of traffic marked with 51820 (default) fwmark which
    ///   is used for the WireGuard traffic itself (so it doesn't get stuck in a loop)
    ///
    /// Endpoint routes aren't needed, as WireGuard traffic bypasses the tunnel thanks to fwmark.
    fn configure_peer_routing(&self, peers: &[Peer]) -> Result<(), WireguardInterfaceError> {
        add_peer_routing(peers, &self.ifname)
    }

    fn remove_interface(&self) -> Result<(), WireguardInterfaceError> {
        debug!(
            "Removing interface {}. Getting its WireGuard host configuration first...",
            self.ifname
        );
        let host = netlink::get_host(&self.ifname)?;
        debug!(
            "WireGuard host configuration read for interface {}",
            self.ifname
        );
        trace!("WireGuard host configuration: {host:?}");
        if let Some(fwmark) = host.fwmark
            && fwmark != 0
        {
            debug!("Cleaning fwmark rules for interface {}", self.ifname);
            clean_fwmark_rules(fwmark)?;
            debug!("Fwmark rules cleaned for interface {}", self.ifname);
        }
        // Clear the DNS configuration while the interface is still around, as
        // systemd-resolved cannot revert the settings of a link which no longer exists.
        debug!(
            "Clearing the DNS configuration of interface {}",
            self.ifname
        );
        // Remove the interface even if this fails.
        if let Err(err) = clear_dns(&self.ifname) {
            warn!("Failed to clear DNS for interface {}: {err}", self.ifname);
        }

        debug!("Performing removal of interface {}", self.ifname);
        netlink::delete_interface(&self.ifname)?;

        info!("Interface {} removed successfully", self.ifname);
        Ok(())
    }

    fn configure_peer(&self, peer: &Peer) -> Result<(), WireguardInterfaceError> {
        debug!("Configuring peer {peer:?} on interface {}", self.ifname);
        netlink::set_peer(&self.ifname, peer)?;
        debug!("Peer {peer:?} configured on interface {}", self.ifname);
        Ok(())
    }

    fn remove_peer(&self, peer_pubkey: &Key) -> Result<(), WireguardInterfaceError> {
        debug!(
            "Removing peer with public key {peer_pubkey} from interface {}",
            self.ifname
        );
        netlink::delete_peer(&self.ifname, peer_pubkey)?;
        debug!(
            "Peer with public key {peer_pubkey} removed from interface {}",
            self.ifname
        );
        Ok(())
    }

    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
        debug!("Reading host info for interface {}", self.ifname);
        let host = netlink::get_host(&self.ifname)?;
        debug!("Host info read for interface {}", self.ifname);
        Ok(host)
    }

    /// Sets the DNS configuration for the interface.
    fn set_dns(&self, config: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
        config.configure_dns(&self.ifname)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use netlink_packet_route::route::RouteType;

    use super::*;
    use crate::IpVersion;

    #[ignore = "destructive"]
    #[test]
    fn docker_endpoint_route_kept() {
        const IF_NAME: &str = "wg0";
        let endpoint = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let dest = IpAddrMask::host(endpoint);

        // Pre-existing route to the endpoint.
        let gateway = netlink::get_gateway(IpVersion::IPv4).unwrap().unwrap();
        netlink::add_gateway(&dest, gateway, true, false).unwrap();

        let mut wgapi = WGApi::<Kernel>::new(IF_NAME).unwrap();
        wgapi.create_interface().unwrap();
        let mut peer = Peer::new(Key::new([1; 32]));
        peer.endpoint = Some(SocketAddr::new(endpoint, 51820));
        peer.allowed_ips
            .push(IpAddrMask::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let result = wgapi.configure_peer_routing(&[peer]);
        let route = netlink::get_route(&dest).unwrap();

        // Clean up before asserting, as all traffic is now routed through the interface.
        if let Some(fwmark) = netlink::get_host(IF_NAME).unwrap().fwmark {
            clean_fwmark_rules(fwmark).unwrap();
        }
        netlink::delete_interface(IF_NAME).unwrap();
        netlink::delete_route(&dest).unwrap();

        result.unwrap();
        assert_eq!(route.unwrap().header.kind, RouteType::BlackHole);
    }
}
