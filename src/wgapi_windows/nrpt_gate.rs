//! Keeps split-DNS NRPT rules only while the tunnel is up.

use std::{
    net::IpAddr,
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
    time::{Duration, SystemTime},
};

use wireguard_nt::Adapter;

use super::{
    WindowsError, clear_nrpt_rules, count_nrpt_rules, flush_dns_cache, spawn, write_nrpt_rules,
};
use crate::dns::nrpt;

/// Short, so rules appear soon after the first handshake.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

struct Rules {
    interface_id: String,
    namespaces: Vec<String>,
    servers: Vec<IpAddr>,
}

impl Rules {
    fn write(&self) -> Result<(), WindowsError> {
        write_nrpt_rules(&self.interface_id, &self.namespaces, &self.servers)
    }

    fn set(&self, present: bool) -> Result<(), WindowsError> {
        // Clear first so surplus rules don't survive a rewrite.
        let result = clear_nrpt_rules(&self.interface_id)
            .and_then(|_| if present { self.write() } else { Ok(()) });
        flush_dns_cache();
        result
    }

    /// Syncs the registry with `reachable`, returning whether anything changed.
    ///
    /// Reads the registry each time so external changes get repaired.
    fn sync(&self, reachable: bool) -> Result<bool, WindowsError> {
        let wanted = if reachable {
            nrpt::rule_count(self.namespaces.len())
        } else {
            0
        };
        if count_nrpt_rules(&self.interface_id)? == wanted {
            return Ok(false);
        }
        self.set(reachable)?;
        Ok(true)
    }
}

fn tunnel_reachable(adapter: &Adapter) -> bool {
    let peers = adapter.get_config().peers;
    nrpt::tunnel_reachable(
        peers
            .iter()
            .map(|peer| (peer.last_handshake, peer.persistent_keepalive)),
        SystemTime::now(),
    )
}

/// Dropping it stops the watcher but leaves the rules as they are.
pub(super) struct NrptGate {
    // Dropping the sender stops the thread.
    watcher: Option<(Sender<()>, JoinHandle<()>)>,
}

impl NrptGate {
    /// Writes the rules now if the tunnel is up, then keeps them in step with it.
    ///
    /// Expects no existing rules; the caller flushes the DNS cache.
    pub(super) fn start(
        adapter: Arc<Adapter>,
        ifname: &str,
        interface_id: &str,
        namespaces: &[String],
        servers: &[IpAddr],
    ) -> Result<Self, WindowsError> {
        let rules = Rules {
            interface_id: interface_id.to_string(),
            namespaces: namespaces.to_vec(),
            servers: servers.to_vec(),
        };

        let reachable = tunnel_reachable(&adapter);
        if reachable {
            rules.write()?;
        } else {
            debug!(
                "No peer of interface {ifname} has handshaked yet, its NRPT rules will be created \
                once one does"
            );
        }

        let (stop, stopped) = mpsc::channel();
        let watched_ifname = ifname.to_string();
        let watcher = spawn("nrpt-gate", move || {
            let ifname = watched_ifname;
            let mut last_reachable = reachable;
            // Logged once per outage instead of every second.
            let mut failing = false;
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(CHECK_INTERVAL) {
                let reachable = tunnel_reachable(&adapter);
                match rules.sync(reachable) {
                    Ok(changed) => {
                        if failing {
                            info!("The NRPT rules of interface {ifname} are in sync again");
                            failing = false;
                        }
                        if !changed {
                            // Nothing to report.
                        } else if reachable == last_reachable {
                            warn!(
                                "The NRPT rules of interface {ifname} were changed by something \
                                else, restored them"
                            );
                        } else if reachable {
                            info!(
                                "Interface {ifname} is reachable, resolving {:?} through {:?}",
                                rules.namespaces, rules.servers
                            );
                        } else {
                            warn!(
                                "No handshake on interface {ifname} for over {}s, removed its \
                                NRPT rules so {:?} resolve through the system resolvers until it \
                                is back",
                                nrpt::PEER_STALE_AFTER.as_secs(),
                                rules.namespaces
                            );
                        }
                        last_reachable = reachable;
                    }
                    Err(err) => {
                        if !failing {
                            let action = if reachable { "create" } else { "remove" };
                            warn!(
                                "Failed to {action} the NRPT rules of interface {ifname}, will \
                                keep retrying: {err}"
                            );
                            failing = true;
                        }
                    }
                }
            }
        });

        if watcher.is_none() && !reachable {
            // Unconditional rules beat split DNS which never comes up.
            warn!("Without the NRPT gate, the rules of interface {ifname} stay in place");
            write_nrpt_rules(interface_id, namespaces, servers)?;
        }
        Ok(Self {
            watcher: watcher.map(|watcher| (stop, watcher)),
        })
    }
}

impl Drop for NrptGate {
    fn drop(&mut self) {
        if let Some((stop, watcher)) = self.watcher.take() {
            drop(stop);
            if watcher.join().is_err() {
                warn!("The NRPT gate thread panicked");
            }
        }
    }
}
