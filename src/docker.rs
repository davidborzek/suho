// SPDX-License-Identifier: GPL-3.0-or-later
//! Docker source: the running containers suho may govern.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bollard::Docker;
use bollard::models::{EventMessage, EventMessageTypeEnum};
use bollard::query_parameters::EventsOptionsBuilder;
use futures_util::StreamExt;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::warn;

/// A running container relevant to suho.
#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    /// Docker network attachments: network name → the container's addresses on
    /// it (IPv4 and/or IPv6). A container on several networks has several
    /// addresses — the enforcer must cover all of them, and `network:` peers
    /// resolve against these names.
    pub networks: BTreeMap<String, Vec<IpAddr>>,
}

/// Wraps the Docker API client.
pub struct Source {
    docker: Docker,
}

impl Source {
    /// Connect using the standard Docker environment (`DOCKER_HOST`, or the
    /// local socket / a socket proxy).
    ///
    /// # Errors
    /// Fails if the Docker client cannot be constructed.
    pub fn connect() -> Result<Self> {
        let docker =
            Docker::connect_with_local_defaults().context("connecting to the Docker API")?;
        Ok(Self { docker })
    }

    /// List running containers as [`Target`]s.
    ///
    /// # Errors
    /// Fails if the Docker API call fails.
    pub async fn list_targets(&self) -> Result<Vec<Target>> {
        // `None` = default query = running containers only.
        let containers = self
            .docker
            .list_containers(None)
            .await
            .context("listing containers")?;

        let targets = containers
            .into_iter()
            .map(|c| {
                let labels = c.labels.unwrap_or_default().into_iter().collect();
                let name = c
                    .names
                    .and_then(|names| names.into_iter().next())
                    .map(|n| n.trim_start_matches('/').to_owned())
                    .unwrap_or_default();
                let networks = c
                    .network_settings
                    .and_then(|ns| ns.networks)
                    .map(|nets| {
                        nets.into_iter()
                            .map(|(net, e)| {
                                let addrs: Vec<IpAddr> = [e.ip_address, e.global_ipv6_address]
                                    .into_iter()
                                    .flatten()
                                    .filter(|s| !s.is_empty())
                                    .filter_map(|s| s.parse().ok())
                                    .collect();
                                (net, addrs)
                            })
                            .filter(|(_, addrs)| !addrs.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                Target {
                    name,
                    labels,
                    networks,
                }
            })
            .collect();
        Ok(targets)
    }

    /// Watch Docker for changes that may need a reconcile, returning a channel
    /// that carries the time each relevant event was received. Resubscribes on
    /// error, replaying from just before the last event seen so none in the gap
    /// are missed; the task ends once the receiver is dropped.
    #[must_use]
    pub fn watch(&self, on_restart: impl Fn() + Send + 'static) -> mpsc::Receiver<Instant> {
        let docker = self.docker.clone();
        let (tx, rx) = mpsc::channel(1);
        // Docker time (ns since epoch) up to which events were seen. Taken before
        // the task runs, so it precedes the snapshot of any reconcile that
        // follows this call and even the first subscription replays from there.
        let mut seen_until = unix_nanos(SystemTime::now());
        tokio::spawn(async move {
            let mut resubscribing = false;
            loop {
                // Every iteration after the first is a self-heal re-subscribe
                // (the event stream errored or ended); surface it as a metric.
                if resubscribing {
                    on_restart();
                }
                resubscribing = true;
                let options = EventsOptionsBuilder::new()
                    .since(&replay_since(seen_until))
                    .build();
                let mut events = std::pin::pin!(docker.events(Some(options)));
                while let Some(event) = events.next().await {
                    match event {
                        Ok(msg) => {
                            if let Some(at) = msg.time_nano {
                                seen_until = seen_until.max(at);
                            }
                            if is_relevant(&msg) && signal(&tx, Instant::now()).is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            warn!(%err, "docker event stream error, resubscribing");
                            break;
                        }
                    }
                }
                if tx.is_closed() {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        rx
    }
}

/// How far before the last seen event a re-subscription starts replaying,
/// absorbing clock skew between suho and the Docker daemon. A replayed event
/// only costs an extra reconcile; a missed one leaves stale rules until the
/// next resync.
const REPLAY_OVERLAP_NANOS: i64 = 1_000_000_000;

fn unix_nanos(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

/// The Docker events `since` filter value (`<secs>.<nanos>`) for replaying
/// from shortly before `seen_until`.
fn replay_since(seen_until: i64) -> String {
    let since = seen_until.saturating_sub(REPLAY_OVERLAP_NANOS).max(0);
    format!("{}.{:09}", since / 1_000_000_000, since % 1_000_000_000)
}

/// Signal a pending reconcile; `Err` once the receiver is gone.
fn signal(tx: &mpsc::Sender<Instant>, at: Instant) -> Result<(), ()> {
    // Capacity 1: a full buffer already holds an earlier, still unhandled
    // event, which the reconcile will cover too, so dropping this one is fine.
    if tx.try_send(at).is_err() && tx.is_closed() {
        return Err(());
    }
    Ok(())
}

/// Events that change the target set or a container's addresses: container
/// start/stop/removal and network (dis)connects.
fn is_relevant(msg: &EventMessage) -> bool {
    match msg.typ {
        Some(EventMessageTypeEnum::CONTAINER) => {
            matches!(msg.action.as_deref(), Some("start" | "die" | "destroy"))
        }
        Some(EventMessageTypeEnum::NETWORK) => {
            matches!(msg.action.as_deref(), Some("connect" | "disconnect"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(typ: EventMessageTypeEnum, action: &str) -> EventMessage {
        EventMessage {
            typ: Some(typ),
            action: Some(action.to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn replay_since_starts_one_second_before_last_seen_event() {
        assert_eq!(
            replay_since(1_700_000_000_000_000_005),
            "1699999999.000000005"
        );
        assert_eq!(replay_since(500), "0.000000000");
    }

    #[test]
    fn unix_nanos_of_system_time() {
        let at = UNIX_EPOCH + Duration::new(1_700_000_000, 5);
        assert_eq!(unix_nanos(at), 1_700_000_000_000_000_005);
    }

    #[test]
    fn relevant_events() {
        use EventMessageTypeEnum::{CONTAINER, IMAGE, NETWORK};
        for (typ, action) in [
            (CONTAINER, "start"),
            (CONTAINER, "die"),
            (CONTAINER, "destroy"),
            (NETWORK, "connect"),
            (NETWORK, "disconnect"),
        ] {
            assert!(is_relevant(&event(typ, action)), "{typ:?} {action}");
        }
        for (typ, action) in [
            (CONTAINER, "create"),
            (CONTAINER, "exec_start"),
            (NETWORK, "create"),
            (IMAGE, "pull"),
        ] {
            assert!(!is_relevant(&event(typ, action)), "{typ:?} {action}");
        }
    }
}
