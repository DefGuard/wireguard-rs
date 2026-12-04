use std::{
    collections::HashMap,
    ffi::OsStr,
    mem,
    net::IpAddr,
    os::windows::ffi::OsStrExt,
    str::FromStr,
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use thiserror::Error;
use windows::{
    Win32::{
        Foundation::{
            ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_NO_MORE_ITEMS,
            FreeLibrary, NO_ERROR, WIN32_ERROR,
        },
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS,
                DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
                DNS_SETTING_REGISTRATION_ENABLED, DNS_SETTING_SEARCHLIST, GAA_FLAG_SKIP_ANYCAST,
                GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
                GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetIpInterfaceEntry,
                IP_ADAPTER_ADDRESSES_LH, InitializeIpInterfaceEntry, MIB_IPINTERFACE_ROW,
                SetInterfaceDnsSettings, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC},
        System::{
            LibraryLoader::{GetProcAddress, LoadLibraryW},
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WRITE, REG_DWORD,
                REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
                RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegSetValueExW,
            },
        },
    },
    core::{GUID, Owned, PCSTR, PCWSTR, PWSTR},
};
use wireguard_nt::{Wireguard, WireguardPeer};

use crate::{
    InterfaceConfiguration, WireguardInterfaceApi,
    dns::{DnsConfig, nrpt},
    error::WireguardInterfaceError,
    host::Host,
    key::Key,
    net::IpAddrMask,
    peer::Peer,
    wgapi::{Kernel, WGApi},
};

#[cfg(target_arch = "aarch64")]
const WIREGUARD_DLL_PATH: &str = "resources-windows/binaries/wireguard-arm64.dll";
#[cfg(target_arch = "x86_64")]
const WIREGUARD_DLL_PATH: &str = "resources-windows/binaries/wireguard-amd64.dll";
// Load wireguard.dll. Unsafe because we are loading an arbitrary dll file.
static WIREGUARD_DLL: LazyLock<Mutex<Wireguard>> = LazyLock::new(|| {
    Mutex::new(
        unsafe { wireguard_nt::load_from_path(WIREGUARD_DLL_PATH) }
            .expect("Failed to load wireguard.dll"),
    )
});

mod dns_leak_protection;
mod dns_registration;
mod nrpt_gate;

/// DNS state of a Windows interface.
#[derive(Default)]
pub(crate) struct WindowsDns {
    /// Addresses assigned to the adapter by `configure_interface`.
    addresses: Mutex<Vec<IpAddr>>,
    registration: dns_registration::DnsRegistration,
    leak_protection: dns_leak_protection::DnsLeakProtection,
    /// The NRPT rules `set_dns` wrote; dropping them removes them.
    nrpt_rules: Mutex<Option<NrptRules>>,
    /// Set if `create_interface` created the adapter; closing it then removes the adapter too.
    owns_adapter: bool,
}

/// An interface's NRPT rules and their watcher. Dropping removes the rules after stopping the
/// watcher, so it can't rewrite them.
struct NrptRules {
    interface_id: String,
    gate: Option<nrpt_gate::NrptGate>,
    /// Set once the rules are removed or deliberately kept.
    released: bool,
}

impl NrptRules {
    /// Like dropping, but returns the error instead of logging it.
    fn remove(mut self) -> Result<(), WindowsError> {
        self.gate = None;
        self.released = true;
        remove_nrpt_rules(&self.interface_id).map(drop)
    }

    /// Stops the watcher, leaving the rules as they are.
    fn leave_in_place(mut self) {
        self.released = true;
    }
}

impl Drop for NrptRules {
    fn drop(&mut self) {
        self.gate = None;
        if !self.released
            && let Err(err) = remove_nrpt_rules(&self.interface_id)
        {
            warn!(
                "Failed to remove the NRPT rules of interface {}, they will be removed when \
                orphaned rules are next swept: {err}",
                self.interface_id
            );
        }
    }
}

/// Locks a mutex, ignoring poisoning.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Spawns a named thread, logging a failure to start it.
fn spawn(name: &str, body: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(body)
        .inspect_err(|err| warn!("Failed to start the {name} thread: {err}"))
        .ok()
}

impl WindowsDns {
    /// Drop the result outside the lock, as dropping waits for the watcher thread.
    fn take_nrpt_rules(&self) -> Option<NrptRules> {
        lock(&self.nrpt_rules).take()
    }
}

impl Drop for WindowsDns {
    /// Covers callers that drop the API without `remove_interface`, e.g. after a failed setup.
    fn drop(&mut self) {
        let Some(rules) = self.take_nrpt_rules() else {
            return;
        };
        // An opened adapter may be someone else's, and so may its rules.
        if self.owns_adapter {
            drop(rules);
        } else {
            rules.leave_in_place();
        }
    }
}

const IPV4_LABEL: &str = "IPv4";
const IPV6_LABEL: &str = "IPv6";

/// Errors of the Windows backend.
#[derive(Debug, Error)]
pub enum WindowsError {
    /// A Win32 call failed with this error code.
    #[error("Windows error {0}: {msg}", msg = win32_message(*.0))]
    Win32(u32),
    /// The interface has no adapter, or it has no IP interface.
    #[error("Adapter not found: {0}")]
    AdapterNotFound(String),
    #[error(transparent)]
    WireguardNt(#[from] wireguard_nt::Error),
    #[error(transparent)]
    Utf16(#[from] std::string::FromUtf16Error),
    #[error(transparent)]
    Windows(#[from] windows::core::Error),
    #[error("Missing peer endpoint for peer {0}")]
    MissingPeerEndpoint(String),
}

/// Describes a Win32 error code the way Windows does.
fn win32_message(code: u32) -> String {
    windows::core::Error::from_hresult(WIN32_ERROR(code).to_hresult()).message()
}

/// Returns the GUID of every present network adapter, formatted by [`guid_to_string`].
///
/// Not `GetIfTable2`: it keeps listing the adapter of a process that died without removing it,
/// a phantom device until wireguard-nt next cleans up, so that adapter's rules were never swept.
fn live_interface_ids() -> Result<Vec<String>, WindowsError> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    loop {
        // u64 elements keep the buffer aligned for IP_ADAPTER_ADDRESSES_LH
        let mut buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = WIN32_ERROR(unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(first),
                &raw mut size,
            )
        });
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if status == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        check(status)?;

        let mut ids = Vec::new();
        let mut current = first.cast_const();
        while !current.is_null() {
            // SAFETY: `GetAdaptersAddresses` succeeded, so the list is valid while `buffer` lives.
            let adapter = unsafe { &*current };
            let mut guid = GUID::default();
            check(unsafe { ConvertInterfaceLuidToGuid(&raw const adapter.Luid, &raw mut guid) })?;
            ids.push(guid_to_string(&guid));
            current = adapter.Next;
        }
        return Ok(ids);
    }
}

/// Loads IP interface configuration for given LUID and IP family.
fn get_ip_interface(
    luid: NET_LUID_LH,
    family: ADDRESS_FAMILY,
) -> Result<MIB_IPINTERFACE_ROW, WIN32_ERROR> {
    // InitializeIpInterfaceEntry has to be called before get/set operations.
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };

    row.InterfaceLuid = luid;
    row.Family = family;
    let res = unsafe { GetIpInterfaceEntry(&mut row) };
    if res.0 != 0 {
        return Err(res);
    }
    Ok(row)
}

/// Loads IP interface configuration for given LUID and IP family.
fn update_ip_interface<F>(
    luid: NET_LUID_LH,
    family: ADDRESS_FAMILY,
    update: F,
) -> Result<(), WindowsError>
where
    F: FnOnce(&mut MIB_IPINTERFACE_ROW),
{
    let mut row = get_ip_interface(luid, family)
        .map_err(|err| WindowsError::Win32(err.0))
        .inspect_err(|err| error!("GetIpInterfaceEntry call failed: {err}"))?;

    update(&mut row);
    check(unsafe { SetIpInterfaceEntry(&mut row) })
        .inspect_err(|err| error!("SetIpInterfaceEntry call failed: {err}"))
}

impl From<WireguardPeer> for Peer {
    fn from(peer: WireguardPeer) -> Self {
        Self {
            public_key: Key::new(peer.public_key),
            preshared_key: Some(Key::new(peer.preshared_key)),
            protocol_version: None,
            endpoint: Some(peer.endpoint),
            tx_bytes: peer.tx_bytes,
            rx_bytes: peer.rx_bytes,
            last_handshake: peer.last_handshake,
            persistent_keepalive_interval: Some(peer.persistent_keepalive),
            allowed_ips: peer
                .allowed_ips
                .iter()
                .map(|ip| IpAddrMask::new(ip.addr(), ip.prefix_len()))
                .collect(),
        }
    }
}

impl From<wireguard_nt::WireguardInterface> for Host {
    fn from(iface: wireguard_nt::WireguardInterface) -> Self {
        let mut peers = HashMap::new();
        for peer in iface.peers {
            peers.insert(Key::new(peer.public_key), peer.into());
        }
        Self {
            listen_port: iface.listen_port,
            private_key: Some(Key::new(iface.private_key)),
            fwmark: None,
            peers,
        }
    }
}

/// Converts an str to wide (u16), null-terminated
fn str_to_wide_null_terminated(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Returns the GUID of an adapter by handle, which still works if the user renames it.
fn adapter_guid(adapter: &wireguard_nt::Adapter) -> Result<GUID, WindowsError> {
    let luid = NET_LUID_LH {
        Value: adapter.get_luid(),
    };
    let mut guid = GUID::default();
    check(unsafe { ConvertInterfaceLuidToGuid(&raw const luid, &raw mut guid) })?;
    Ok(guid)
}

/// Returns the id an adapter's NRPT rules are named after.
fn adapter_interface_id(adapter: &wireguard_nt::Adapter) -> Result<String, WindowsError> {
    adapter_guid(adapter).map(|guid| guid_to_string(&guid))
}

/// Formats a GUID the way it is written into a registry key name, without the enclosing braces.
fn guid_to_string(guid: &GUID) -> String {
    let [a, b, c, d, e, f, g, h] = guid.data4;
    format!(
        "{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}",
        guid.data1, guid.data2, guid.data3
    )
}

/// Views a wide string as the bytes the registry API expects.
fn as_bytes(buffer: &[u16]) -> &[u8] {
    // SAFETY: `u16` has no padding and no invalid bit patterns, and `u8` has an alignment of one,
    // so any `[u16]` can be read as twice as many bytes.
    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size_of_val(buffer)) }
}

/// Turns the status a Win32 call returns into a `Result`.
fn check(status: WIN32_ERROR) -> Result<(), WindowsError> {
    if status == NO_ERROR {
        Ok(())
    } else {
        Err(WindowsError::Win32(status.0))
    }
}

/// Creates a registry key under `HKEY_LOCAL_MACHINE`, or opens it if it already exists.
fn create_key(path: &str) -> Result<Owned<HKEY>, WindowsError> {
    let path = str_to_wide_null_terminated(path);
    let mut key = HKEY::default();
    check(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &raw mut key,
            None,
        )
    })?;
    // SAFETY: the key was just opened by this call, so we own the handle.
    Ok(unsafe { Owned::new(key) })
}

/// Opens a registry key under `HKEY_LOCAL_MACHINE`, returning `None` if it does not exist.
fn open_key(path: &str, access: REG_SAM_FLAGS) -> Result<Option<Owned<HKEY>>, WindowsError> {
    let path = str_to_wide_null_terminated(path);
    let mut key = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            access,
            &raw mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    check(status)?;
    // SAFETY: the key was just opened by this call, so we own the handle.
    Ok(Some(unsafe { Owned::new(key) }))
}

/// Writes one value into an open registry key.
fn set_value(
    key: HKEY,
    name: &str,
    value_type: REG_VALUE_TYPE,
    data: &[u8],
) -> Result<(), WindowsError> {
    let name = str_to_wide_null_terminated(name);
    check(unsafe { RegSetValueExW(key, PCWSTR(name.as_ptr()), None, value_type, Some(data)) })
}

/// Lists the names of the subkeys of an open registry key.
fn subkey_names(key: HKEY) -> Result<Vec<String>, WindowsError> {
    // Registry key names are limited to 255 characters.
    const MAX_KEY_NAME_LEN: usize = 256;

    let mut names = Vec::new();
    let mut index = 0;
    loop {
        let mut buffer = [0u16; MAX_KEY_NAME_LEN];
        // Holds the buffer size going in and the length of the name coming out, both in
        // characters and without the terminating NUL for the latter.
        let mut length = MAX_KEY_NAME_LEN as u32;
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                Some(PWSTR(buffer.as_mut_ptr())),
                &raw mut length,
                None,
                None,
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            return Ok(names);
        }
        check(status)?;
        names.push(String::from_utf16_lossy(&buffer[..length as usize]));
        index += 1;
    }
}

/// Creates the NRPT rules resolving `namespaces` through `servers`.
///
/// All or nothing: partial rules would break resolution with nothing to retry.
fn write_nrpt_rules(
    interface_id: &str,
    namespaces: &[String],
    servers: &[IpAddr],
) -> Result<(), WindowsError> {
    let result = try_write_nrpt_rules(interface_id, namespaces, servers);
    if result.is_err()
        && let Err(err) = clear_nrpt_rules(interface_id)
    {
        warn!("Failed to roll back the partly written NRPT rules of {interface_id}: {err}");
    }
    result
}

fn try_write_nrpt_rules(
    interface_id: &str,
    namespaces: &[String],
    servers: &[IpAddr],
) -> Result<(), WindowsError> {
    let servers = str_to_wide_null_terminated(&nrpt::servers_value(servers));

    for (index, chunk) in namespaces.chunks(nrpt::MAX_NAMESPACES_PER_RULE).enumerate() {
        let rule = nrpt::rule_key_name(interface_id, index);
        debug!("Creating NRPT rule {rule} resolving {chunk:?} through the interface");
        let key = create_key(&format!("{}\\{rule}", nrpt::POLICY_CONFIG_PATH))?;
        set_value(*key, "Name", REG_MULTI_SZ, as_bytes(&nrpt::multi_sz(chunk)))?;
        set_value(*key, "GenericDNSServers", REG_SZ, as_bytes(&servers))?;
        set_value(
            *key,
            "ConfigOptions",
            REG_DWORD,
            &nrpt::CONFIG_OPTION_OVERRIDE_DNS.to_ne_bytes(),
        )?;
        set_value(
            *key,
            "Version",
            REG_DWORD,
            &nrpt::RULE_VERSION.to_ne_bytes(),
        )?;
    }

    Ok(())
}

/// Policy table key and our rules under it, as (key name, interface id) pairs.
type OwnRules = (Owned<HKEY>, Vec<(String, String)>);

/// Returns our NRPT rules, or `None` if there are none.
fn our_nrpt_rules(access: REG_SAM_FLAGS) -> Result<Option<OwnRules>, WindowsError> {
    let Some(policy_config) = open_key(nrpt::POLICY_CONFIG_PATH, access)? else {
        return Ok(None);
    };

    // Collect the names before deleting anything, as removing a subkey shifts the indices of the
    // ones enumerated after it.
    let rules = subkey_names(*policy_config)?
        .into_iter()
        .filter_map(|name| {
            let interface_id = nrpt::rule_key_interface_id(&name)?.to_string();
            Some((name, interface_id))
        })
        .collect::<Vec<_>>();

    Ok((!rules.is_empty()).then_some((policy_config, rules)))
}

/// Counts the NRPT rules of the given interface.
fn count_nrpt_rules(interface_id: &str) -> Result<usize, WindowsError> {
    Ok(our_nrpt_rules(KEY_READ)?.map_or(0, |(_, rules)| {
        rules
            .iter()
            .filter(|(_, id)| id.eq_ignore_ascii_case(interface_id))
            .count()
    }))
}

/// Deletes the named rules, returning how many were deleted.
///
/// Tries every rule and returns the first failure. Missing rules count as deleted, since other
/// instances sweep the same table.
fn delete_nrpt_rules(
    policy_config: HKEY,
    rules: impl IntoIterator<Item = String>,
) -> Result<usize, WindowsError> {
    let mut deleted = 0;
    let mut first_error = None;
    for rule in rules {
        debug!("Removing NRPT rule {rule}");
        let name = str_to_wide_null_terminated(&rule);
        let status = unsafe { RegDeleteTreeW(policy_config, PCWSTR(name.as_ptr())) };
        if status == NO_ERROR || status == ERROR_FILE_NOT_FOUND {
            deleted += 1;
        } else {
            warn!("Failed to remove NRPT rule {rule}: {}", status.0);
            first_error.get_or_insert(WindowsError::Win32(status.0));
        }
    }
    first_error.map_or(Ok(deleted), Err)
}

/// Removes every NRPT rule belonging to the given interface, returning how many were removed.
fn clear_nrpt_rules(interface_id: &str) -> Result<usize, WindowsError> {
    let Some((policy_config, rules)) = our_nrpt_rules(KEY_ALL_ACCESS)? else {
        return Ok(0);
    };
    delete_nrpt_rules(
        *policy_config,
        rules
            .into_iter()
            .filter(|(_, id)| id.eq_ignore_ascii_case(interface_id))
            .map(|(name, _)| name),
    )
}

/// [`clear_nrpt_rules`], then flushes the DNS cache.
fn remove_nrpt_rules(interface_id: &str) -> Result<usize, WindowsError> {
    let result = clear_nrpt_rules(interface_id);
    // Even on error, as some rules may be gone.
    if !matches!(result, Ok(0)) {
        flush_dns_cache();
    }
    result
}

/// Removes NRPT rules of interfaces that no longer exist, e.g. after a crash or reboot.
///
/// Call it at startup, before resolving anything: leftover rules send their domains to
/// unreachable servers. Safe to call while other interfaces are up.
pub fn remove_orphaned_dns_rules() -> Result<(), WireguardInterfaceError> {
    remove_stale_nrpt_rules(None)?;
    Ok(())
}

/// Removes the rules of interfaces which no longer exist, and those of `also_stale`.
fn remove_stale_nrpt_rules(also_stale: Option<&str>) -> Result<(), WindowsError> {
    // Rules before interfaces: a rule is only written once its interface exists, so this order
    // can't see a new rule without its interface.
    let Some((policy_config, rules)) = our_nrpt_rules(KEY_ALL_ACCESS)? else {
        return Ok(());
    };

    let live = live_interface_ids()?;
    let stale = rules
        .into_iter()
        .filter(|(_, id)| {
            also_stale.is_some_and(|stale| stale.eq_ignore_ascii_case(id))
                || !live.iter().any(|live| live.eq_ignore_ascii_case(id))
        })
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    if stale.is_empty() {
        return Ok(());
    }

    info!("Removing NRPT rules left behind by previous connections: {stale:?}");
    let result = delete_nrpt_rules(*policy_config, stale);
    // Even on partial failure, to drop lookups the removed rules broke.
    flush_dns_cache();
    result.map(drop)
}

/// Flushes the DNS resolver cache.
fn flush_dns_cache() {
    let library = str_to_wide_null_terminated("dnsapi.dll");
    let module = match unsafe { LoadLibraryW(PCWSTR(library.as_ptr())) } {
        Ok(module) => module,
        Err(err) => {
            warn!("Failed to load dnsapi.dll, skipping the DNS cache flush: {err}");
            return;
        }
    };

    if let Some(flush) =
        unsafe { GetProcAddress(module, PCSTR(c"DnsFlushResolverCache".as_ptr().cast())) }
    {
        // SAFETY: `DnsFlushResolverCache` takes no argument and returns a BOOL.
        let flush: unsafe extern "system" fn() -> i32 = unsafe { mem::transmute(flush) };
        if unsafe { flush() } == 0 {
            warn!(
                "DnsFlushResolverCache reported a failure. Names looked up before the DNS \
                configuration changed may keep resolving to stale addresses until their TTL \
                expires."
            );
        } else {
            debug!("DNS resolver cache flushed");
        }
    } else {
        warn!("DnsFlushResolverCache was not found in dnsapi.dll, skipping the DNS cache flush");
    }

    if let Err(err) = unsafe { FreeLibrary(module) } {
        debug!("Failed to unload dnsapi.dll: {err}");
    }
}

/// Sets the DNS servers and the search list of an adapter, and whether Windows registers its
/// addresses in DNS.
fn set_interface_dns(
    guid: GUID,
    servers: &[IpAddr],
    search_domains: &[&str],
    register: bool,
) -> Result<(), WindowsError> {
    // The buffer has to outlive every call below, which is why it is kept in its own binding.
    let mut search_list_buffer = str_to_wide_null_terminated(&search_domains.join(","));
    let search_list = PWSTR(search_list_buffer.as_mut_ptr());

    for ipv6 in [false, true] {
        let addresses = servers
            .iter()
            .filter(|address| address.is_ipv6() == ipv6)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let mut name_server = str_to_wide_null_terminated(&addresses.join(","));
        let mut flags =
            DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST | DNS_SETTING_REGISTRATION_ENABLED;
        if ipv6 {
            flags |= DNS_SETTING_IPV6;
        }

        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(flags),
            NameServer: PWSTR(name_server.as_mut_ptr()),
            SearchList: search_list,
            RegistrationEnabled: register.into(),
            ..Default::default()
        };

        check(unsafe { SetInterfaceDnsSettings(guid, &settings) })?;
    }

    Ok(())
}

/// Manages interfaces created with Windows kernel using https://git.zx2c4.com/wireguard-nt.
impl WireguardInterfaceApi for WGApi<Kernel> {
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        debug!("Opening/creating interface {}", self.ifname);

        // Try to open the adapter. If it's not present create it.
        let wireguard = WIREGUARD_DLL.lock().expect("Failed to lock WIREGUARD_DLL");
        let (adapter, created) =
            if let Ok(adapter) = wireguard_nt::Adapter::open(&wireguard, &self.ifname) {
                debug!("Found existing adapter {}", self.ifname);
                (adapter, false)
            } else {
                debug!("Adapter {} does not exist, creating", self.ifname);
                let adapter =
                    wireguard_nt::Adapter::create(&wireguard, &self.ifname, &self.ifname, None)
                        .map_err(WindowsError::from)?;
                (adapter, true)
            };
        drop(wireguard);
        // Rules of a previous connection through this instance.
        drop(self.windows_dns.take_nrpt_rules());

        // The adapter has no DNS config yet, so any rule under its id is stale.
        let own_id = adapter_interface_id(&adapter)
            .inspect_err(|err| {
                warn!(
                    "Could not get the GUID of adapter {} to remove its stale NRPT rules: {err}",
                    self.ifname
                );
            })
            .ok();
        if let Err(err) = remove_stale_nrpt_rules(own_id.as_deref()) {
            warn!("Failed to remove NRPT rules left behind by previous connections: {err}");
        }
        self.windows_dns.owns_adapter = created;
        self.adapter = Some(Arc::new(adapter));

        info!("Opened/created interface {}", self.ifname);
        Ok(())
    }

    fn assign_address(&self, address: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
        debug!("Assigning address {address} to interface {}", self.ifname);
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

        // Retrieve the adapter - should be created by calling `Self::create_interface` first.
        let Some(ref adapter) = self.adapter else {
            Err(WindowsError::AdapterNotFound(self.ifname.clone()))?
        };

        // Prepare peers
        debug!("Preparing peers for adapter {}", self.ifname);
        let peers: Result<Vec<_>, WindowsError> = config
            .peers
            .iter()
            .map(|peer| {
                Ok(wireguard_nt::SetPeer {
                    public_key: Some(peer.public_key.as_array()),
                    preshared_key: peer.preshared_key.as_ref().map(Key::as_array),
                    keep_alive: peer.persistent_keepalive_interval,
                    allowed_ips: peer
                        .allowed_ips
                        .iter()
                        .filter_map(|ip| match ip.address {
                            IpAddr::V4(addr) => Some(IpNet::V4(Ipv4Net::new(addr, ip.cidr).ok()?)),
                            IpAddr::V6(addr) => Some(IpNet::V6(Ipv6Net::new(addr, ip.cidr).ok()?)),
                        })
                        .collect(),
                    endpoint: peer.endpoint.ok_or_else(|| {
                        WindowsError::MissingPeerEndpoint(peer.public_key.to_string())
                    })?,
                })
            })
            .collect();
        let peers = peers?;

        // Configure the interface
        debug!("Applying configuration for adapter {}", self.ifname);
        let mut interface = wireguard_nt::SetInterface {
            listen_port: Some(config.port),
            public_key: None, // derived from private key
            private_key: Some(Key::from_str(&config.prvkey)?.as_array()),
            peers,
        };
        // Before the peers go live, so that DNS leak protection doesn't block their handshakes.
        self.windows_dns.leak_protection.set_endpoints(
            adapter.get_luid(),
            config.peers.iter().filter_map(|peer| peer.endpoint),
        )?;
        adapter.set_config(&interface).map_err(WindowsError::from)?;

        // Check which IP families are available on this adapter before attempting
        // to create routes.
        let adapter_luid = adapter.get_luid();
        let luid = unsafe { mem::transmute::<u64, NET_LUID_LH>(adapter_luid) };
        let mut ipv4_available = false;
        let mut ipv6_available = false;
        for (family_name, family) in [(IPV4_LABEL, AF_INET), (IPV6_LABEL, AF_INET6)] {
            match get_ip_interface(luid, family) {
                Ok(row) => {
                    debug!(
                        "IP interface {family_name} for {}: connected={}, index={}, mtu={}",
                        self.ifname, row.Connected, row.InterfaceIndex, row.NlMtu
                    );
                    if family == AF_INET {
                        ipv4_available = true;
                    } else {
                        ipv6_available = true;
                    }
                }
                Err(err) => info!(
                    "IP interface {family_name} unavailable on {} (luid={adapter_luid:#018x}): \
                    {:#x} - skipping {family_name} routes",
                    self.ifname, err.0
                ),
            }
        }
        if !ipv4_available && !ipv6_available {
            Err(WindowsError::AdapterNotFound(self.ifname.clone()))?
        }

        // Strip allowed IPs for unavailable families so CreateIpForwardEntry2
        // inside set_default_route only attempts routes that can succeed.
        if !ipv4_available || !ipv6_available {
            for peer in &mut interface.peers {
                peer.allowed_ips.retain(|ip| match ip {
                    IpNet::V4(_) => ipv4_available,
                    IpNet::V6(_) => ipv6_available,
                });
            }
        }

        // Set adapter addresses. Skip addresses for families that are not
        // available on this adapter (e.g. IPv6 disabled system-wide).
        debug!(
            "Assigning addresses to adapter {}: {:?}",
            self.ifname, config.addresses
        );
        let addresses = config
            .addresses
            .iter()
            .filter_map(|ip| match ip.address {
                IpAddr::V4(addr) => {
                    if ipv4_available {
                        Some(IpNet::V4(Ipv4Net::new(addr, ip.cidr).ok()?))
                    } else {
                        debug!(
                            "Skipping IPv4 address {}: unavailable on adapter",
                            ip.address
                        );
                        None
                    }
                }
                IpAddr::V6(addr) => {
                    if ipv6_available {
                        Some(IpNet::V6(Ipv6Net::new(addr, ip.cidr).ok()?))
                    } else {
                        debug!(
                            "Skipping IPv6 address {}: unavailable on adapter",
                            ip.address
                        );
                        None
                    }
                }
            })
            .collect::<Vec<_>>();
        adapter
            .set_default_route(&addresses, &interface)
            .map_err(WindowsError::from)?;
        *lock(&self.windows_dns.addresses) = addresses.iter().map(IpNet::addr).collect();

        // `set_default_route` forces interface metric to 0 (the highest priority), but only for
        // the IP family of the last address.
        for (family_name, family, available) in [
            (IPV4_LABEL, AF_INET, ipv4_available),
            (IPV6_LABEL, AF_INET6, ipv6_available),
        ] {
            if !available {
                continue;
            }
            let all_traffic = interface
                .peers
                .iter()
                .flat_map(|peer| &peer.allowed_ips)
                .any(|ip| ip.prefix_len() == 0 && ip.addr().is_ipv4() == (family == AF_INET));
            debug!(
                "Setting {family_name} metric on {} to {}, MTU to {:?}",
                self.ifname,
                if all_traffic { "0" } else { "auto" },
                config.mtu
            );
            update_ip_interface(luid, family, |row| {
                row.UseAutomaticMetric = u8::from(!all_traffic);
                if all_traffic {
                    row.Metric = 0;
                }
                if let Some(mtu) = config.mtu {
                    row.NlMtu = mtu;
                }
            })?;
        }

        if config.mtu.is_some() {
            // Turn it off and on again.
            adapter.down().map_err(WindowsError::from)?;
        }

        // Bring the adapter up.
        debug!("Bringing up adapter {}", self.ifname);
        adapter.up().map_err(WindowsError::from)?;

        info!(
            "Interface {} has been successfully configured.",
            self.ifname
        );
        Ok(())
    }

    fn configure_peer_routing(&self, _peers: &[Peer]) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    fn remove_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        debug!("Removing interface {}", self.ifname);
        self.deregister_from_dns();
        self.windows_dns.leak_protection.withdraw();

        // NRPT rules outlive the adapter they were created for, so they have to be removed.
        let result = self
            .windows_dns
            .take_nrpt_rules()
            .map_or(Ok(()), NrptRules::remove)
            .inspect_err(|err| {
                error!(
                    "Failed to remove the NRPT rules of interface {}, they will be removed when \
                    orphaned rules are next swept: {err}",
                    self.ifname
                );
            });

        // Tear down regardless: leftover rules become orphans for the next sweep.
        self.adapter = None;
        result?;
        info!("Interface {} removed successfully", self.ifname);
        Ok(())
    }

    fn configure_peer(&self, peer: &Peer) -> Result<(), WireguardInterfaceError> {
        debug!("Configuring peer {peer:?} on interface {}", self.ifname);
        Ok(())
    }

    fn remove_peer(&self, peer_pubkey: &Key) -> Result<(), WireguardInterfaceError> {
        debug!(
            "Removing peer with public key {peer_pubkey} from interface {}",
            self.ifname
        );
        Ok(())
    }

    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
        debug!("Reading host info for interface {}", self.ifname);

        // Retrieve the adapter - should be created by calling `Self::create_interface` first.
        let Some(ref adapter) = self.adapter else {
            Err(WindowsError::AdapterNotFound(self.ifname.clone()))?
        };
        let host = adapter.get_config().into();
        debug!("Read interface data: {host:?}");
        Ok(host)
    }

    /// Sets the DNS configuration for the interface.
    fn set_dns(&self, config: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
        debug!("Configuring DNS for interface {}: {config:?}", self.ifname);
        let adapter = self
            .adapter
            .clone()
            .ok_or_else(|| WindowsError::AdapterNotFound(self.ifname.clone()))?;
        let guid = adapter_guid(&adapter)?;
        let interface_id = guid_to_string(&guid);

        // Block leaks before full-tunnel DNS goes live; unblock only once split DNS is in place.
        if config.default_route {
            self.update_dns_leak_protection(config)?;
        }

        // Replace whatever a previous connection of this interface left behind.
        drop(self.windows_dns.take_nrpt_rules());
        clear_nrpt_rules(&interface_id)?;

        let namespaces = config.nrpt_namespaces();
        let gate = if namespaces.is_empty() {
            debug!(
                "No domain has to be resolved through interface {}, so no NRPT rule is created",
                self.ifname
            );
            None
        } else if config.default_route {
            // Not gated: a dead full tunnel blocks the system resolvers too.
            write_nrpt_rules(&interface_id, &namespaces, config.servers)?;
            None
        } else {
            Some(nrpt_gate::NrptGate::start(
                adapter,
                &self.ifname,
                &interface_id,
                &namespaces,
                config.servers,
            )?)
        };
        if !namespaces.is_empty() {
            // Stored now so a failure below still removes them.
            *lock(&self.windows_dns.nrpt_rules) = Some(NrptRules {
                interface_id: interface_id.clone(),
                gate,
                released: false,
            });
        }

        // Split DNS keeps the servers off the adapter, or unrelated queries would go to the tunnel.
        let servers = if config.default_route {
            config.servers
        } else {
            &[]
        };
        // Windows can't register with no adapter servers; split DNS is registered by the library.
        set_interface_dns(guid, servers, config.search_domains, config.default_route)?;

        flush_dns_cache();

        // Split DNS is in place, so a failure above has left the protection on.
        if !config.default_route {
            self.update_dns_leak_protection(config)?;
        }
        self.update_dns_registration(&interface_id, config, &namespaces);

        info!(
            "Configured DNS for interface {}, resolving {namespaces:?} through {:?}",
            self.ifname, config.servers
        );
        Ok(())
    }
}
