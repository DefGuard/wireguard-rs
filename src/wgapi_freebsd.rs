use crate::{
    Host, InterfaceConfiguration, IpAddrMask, Key, Peer, WireguardInterfaceApi,
    WireguardInterfaceError, bsd,
    dns::{DnsConfig, clear_dns},
    utils::add_peer_routing,
    wgapi::{Kernel, WGApi},
};

/// Manages interfaces created with FreeBSD kernel WireGuard module.
///
/// Requires FreeBSD version 13+.
impl WireguardInterfaceApi for WGApi<Kernel> {
    /// Creates a WireGuard network interface.
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        let _ = bsd::load_wireguard_kernel_module();
        debug!("Creating interface {}", self.ifname);
        bsd::create_interface(&self.ifname)?;
        debug!("Interface {} created successfully", self.ifname);
        Ok(())
    }

    fn assign_address(&self, address: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
        debug!("Assigning address {address} to interface {}", self.ifname);
        bsd::assign_address(&self.ifname, address)?;
        debug!(
            "Address {address} assigned to interface {} successfully",
            self.ifname
        );
        Ok(())
    }

    /// Add peer addresses to network routing table.
    ///
    /// For every allowed IP, it runs:
    /// `route -q -n add <inet> allowed_ip -interface if_name`
    ///
    /// Where:
    ///   - `ifname` - interface name while creating api
    ///   - `allowed_ip`- one of [Peer](crate::Peer) allowed ip
    ///
    /// For `0.0.0.0/0` or `::/0`  allowed IP, it adds default routing and skips other using:
    ///  - `route -q -n add <inet> 0.0.0.0/1 -interface if_name`.
    ///  - `route -q -n add <inet> 128.0.0.0/1 -interface if_name`.
    ///  - `route -q -n add <inet> <endpoint> -gateway <gateway>`
    ///
    /// Where:
    ///   - `<endpoint>` - Add routing for every unique Peer endpoint.
    ///   - `<gateway>`- Gateway extracted using `netstat -nr -f <inet>`.
    ///
    /// ## Note:
    /// Based on ip type `<inet>` will be equal to `-inet` or `-inet6`
    fn configure_peer_routing(&self, peers: &[Peer]) -> Result<(), WireguardInterfaceError> {
        add_peer_routing(peers, &self.ifname)?;
        self.add_endpoint_routes(peers);
        Ok(())
    }

    fn remove_endpoint_routing(&self, endpoint: &str) -> Result<(), WireguardInterfaceError> {
        self.delete_endpoint_route(endpoint)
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
        bsd::flush_interface(&self.ifname)?;
        debug!(
            "All existing IP addresses flushed from interface {}",
            self.ifname
        );

        // Set maximum transmission unit (MTU).
        // It must be done before setting addresses. At least on Linux.
        if let Some(mtu) = config.mtu {
            debug!("Setting MTU of {mtu} for interface {}", self.ifname);
            bsd::set_mtu(&self.ifname, mtu)?;
            debug!(
                "MTU of {mtu} set for interface {}, value: {mtu}",
                self.ifname
            );
        }

        // Assign IP address to the interface.
        for address in &config.addresses {
            self.assign_address(address)?;
        }

        // configure interface
        debug!(
            "Applying the WireGuard host configuration for interface {}",
            self.ifname
        );
        let host = config.try_into()?;
        bsd::set_host(&self.ifname, &host)?;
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

    /// Remove WireGuard network interface.
    fn remove_interface(&self) -> Result<(), WireguardInterfaceError> {
        // Clear the DNS configuration while the interface is still around.
        // Remove the interface even if this fails.
        if let Err(err) = clear_dns(&self.ifname) {
            warn!("Failed to clear DNS for interface {}: {err}", self.ifname);
        }
        self.delete_endpoint_routes();

        debug!("Removing interface {}", self.ifname);
        bsd::delete_interface(&self.ifname)?;

        info!("Interface {} removed successfully", self.ifname);
        Ok(())
    }

    fn configure_peer(&self, peer: &Peer) -> Result<(), WireguardInterfaceError> {
        debug!("Configuring {peer:?} on interface {}", self.ifname);
        bsd::set_peer(&self.ifname, peer)?;
        debug!(
            "{peer:?} configured successfully on interface {}",
            self.ifname
        );
        Ok(())
    }

    fn remove_peer(&self, peer_pubkey: &Key) -> Result<(), WireguardInterfaceError> {
        debug!(
            "Removing peer with public key {peer_pubkey} from interface {}",
            self.ifname
        );
        bsd::delete_peer(&self.ifname, peer_pubkey)?;
        debug!(
            "Peer with public key {peer_pubkey} removed successfully from interface {}",
            self.ifname
        );
        Ok(())
    }

    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
        debug!("Reading host info for interface {}", self.ifname);
        let host = bsd::get_host(&self.ifname)?;
        debug!("Host info read for interface {}", self.ifname);
        trace!("Host configuration: {host:?}");
        Ok(host)
    }

    /// Sets the DNS configuration for the interface using the `resolvconf` command.
    fn set_dns(&self, config: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
        config.configure_dns(&self.ifname)
    }
}
