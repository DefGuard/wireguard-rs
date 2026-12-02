use std::net::IpAddr;

use crate::{
    Host, InterfaceConfiguration, IpAddrMask, Key, Peer, dns::DnsConfig,
    error::WireguardInterfaceError,
};

/// API for managing a WireGuard interface.
///
/// Specific interface being managed is identified by name.
pub trait WireguardInterfaceApi {
    /// Creates a new WireGuard interface.
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError>;

    /// Assigns IP address to an existing interface.
    fn assign_address(&self, address: &IpAddrMask) -> Result<(), WireguardInterfaceError>;

    /// Add peer routing, basically a copy of `wg-quick up <if_name>` routing.
    /// Extracts all uniques allowed ips from [Peer](crate::Peer) slice and add routing for every
    /// address.
    fn configure_peer_routing(&self, peers: &[Peer]) -> Result<(), WireguardInterfaceError>;

    /// Remove routing to the given endpoint.
    /// This is needed for proper routing table cleanup.
    fn remove_endpoint_routing(&self, _endpoint: &str) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    /// Updates configuration of an existing WireGuard interface.
    fn configure_interface(
        &self,
        config: &InterfaceConfiguration,
    ) -> Result<(), WireguardInterfaceError>;

    /// Removes the WireGuard interface being managed.
    ///
    /// Meant to be used in `drop` method for a given API struct.
    #[cfg(not(target_os = "windows"))]
    fn remove_interface(&self) -> Result<(), WireguardInterfaceError>;

    #[cfg(target_os = "windows")]
    fn remove_interface(&mut self) -> Result<(), WireguardInterfaceError>;

    /// Adds a peer or updates peer configuration.
    fn configure_peer(&self, peer: &Peer) -> Result<(), WireguardInterfaceError>;

    /// Removes a configured peer with a given pubkey.
    fn remove_peer(&self, peer_pubkey: &Key) -> Result<(), WireguardInterfaceError>;

    /// Reads current WireGuard interface configuration and stats.
    ///
    /// Similar to `wg show <if_name>` command.
    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError>;

    /// Sets the DNS configuration for the WireGuard interface.
    ///
    /// [`DnsConfig`] describes which names should be resolved through the tunnel, so this can
    /// set up proper split DNS: a set of domains resolved by the tunnel's DNS servers while
    /// every other name keeps using the resolvers already configured on the system. See the
    /// [`dns`](crate::dns) module for what each platform backend is able to express.
    ///
    /// On Windows, split-DNS domains go to the tunnel only while a peer has handshaked in the
    /// last 180s (or has no keepalive), as Windows doesn't fall back to other resolvers.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the DNS configuration is successfully set, or an
    /// `Err(WireguardInterfaceError)` if there is an error during the configuration process.
    fn set_dns(&self, config: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError>;

    /// Sets the DNS servers and search domains for the WireGuard interface.
    ///
    /// This function takes a slice of DNS server addresses (`dns`) and search domains
    /// (`search_domains`) and configures the WireGuard interface to use them. If the search
    /// domain vector is empty it sets the "exclusive" flag making the DNS servers a preferred
    /// route for any domain. This method is equivalent to specifying the DNS section in a
    /// WireGuard configuration file and using `wg-quick` to apply the configuration.
    ///
    /// Prefer [`set_dns`](Self::set_dns), which can also express domains that are resolved
    /// through the tunnel without becoming search domains, and can keep the tunnel's DNS
    /// servers from answering every other query.
    ///
    /// # Arguments
    ///
    /// * `dns` - A slice of [`IpAddr`](std::net::IpAddr) representing the DNS server addresses to
    ///   be set for the WireGuard interface.
    ///
    /// * `search_domains` - A slice of [`&str`](std::str) representing the search domains to be set
    ///   for the WireGuard interface.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the DNS configuration is successfully set, or an
    /// `Err(WireguardInterfaceError)` if there is an error during the configuration process.
    fn configure_dns(
        &self,
        dns: &[IpAddr],
        search_domains: &[&str],
    ) -> Result<(), WireguardInterfaceError> {
        self.set_dns(&DnsConfig::from_legacy(dns, search_domains))
    }
}
