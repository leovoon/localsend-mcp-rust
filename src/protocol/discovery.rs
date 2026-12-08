//! LocalSend discovery: UDP multicast announcer/listener plus HTTP subnet scan.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use if_addrs::IfAddr;
use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::config::{Protocol, DEFAULT_PORT, MULTICAST_GROUP};
use crate::protocol::client;
use crate::protocol::types::DeviceInfo;
use crate::state::{AppState, PeerView};

const SCAN_CONCURRENCY: usize = 64;
const MAX_SCAN_HOSTS: usize = 1024;

#[derive(Debug, Clone)]
pub struct LocalIface {
    /// Interface name (`en1`, `utun1`, ...), surfaced in warnings so a failing
    /// interface can be identified without re-running `ifconfig`.
    pub name: String,
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
}

/// Active, non-loopback IPv4 interfaces.
pub fn local_interfaces() -> Vec<LocalIface> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|iface| !iface.is_loopback())
        .filter_map(|iface| match iface.addr {
            IfAddr::V4(v4) => Some(LocalIface {
                name: iface.name.clone(),
                ip: v4.ip,
                netmask: v4.netmask,
            }),
            IfAddr::V6(_) => None,
        })
        .collect()
}

/// All local IPv4 addresses (used for certificate SANs and subnet scans).
pub fn local_ipv4_addresses() -> Vec<Ipv4Addr> {
    let mut addresses: Vec<_> = local_interfaces()
        .into_iter()
        .map(|iface| iface.ip)
        .collect();
    addresses.sort();
    addresses.dedup();
    addresses
}

fn multicast_socket(port: u16, join: bool) -> Result<StdUdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(SocketProtocol::UDP))
        .context("failed to create UDP socket")?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }
    socket.set_nonblocking(true)?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(1)?;
    let bind_addr: SocketAddr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    socket
        .bind(&bind_addr.into())
        .with_context(|| format!("failed to bind UDP port {port}"))?;
    if join {
        let group = Ipv4Addr::from(MULTICAST_GROUP);
        let mut joined = false;
        for iface in local_interfaces() {
            match socket.join_multicast_v4(&group, &iface.ip) {
                Ok(()) => joined = true,
                Err(error) => tracing::debug!(
                    iface = %iface.name,
                    ip = %iface.ip,
                    %error,
                    "interface skipped for multicast join"
                ),
            }
        }
        if !joined {
            // Fall back to the default interface.
            if let Err(error) = socket.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED) {
                tracing::warn!(%error, "no interface accepted the multicast join");
            }
        }
    }
    Ok(socket.into())
}

/// Serialize an announcement packet.
pub fn announcement_bytes(info: &DeviceInfo, announce: bool) -> Result<Vec<u8>> {
    let mut payload = info.clone();
    payload.announce = announce;
    Ok(serde_json::to_vec(&payload)?)
}

/// Build a throwaway UDP socket for one announcement attempt.
///
/// Returns `std::io::Error` (not `anyhow::Error`) so `raw_os_error()` survives
/// into the logs: `EHOSTUNREACH` and `EPERM` there are the signature of macOS
/// Local Network Privacy blocking an unbundled binary.
fn create_announce_socket() -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(SocketProtocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
    socket.set_multicast_ttl_v4(1)?;
    socket.set_multicast_loop_v4(true)?;
    Ok(socket)
}

/// Send one datagram on a fresh socket, optionally pinned to one interface.
///
/// A fresh socket per attempt is deliberate: a failed `set_multicast_if_v4` or
/// an interface choice from a previous attempt must never leak into the next
/// one or into the default-route fallback.
fn send_multicast_datagram(
    payload: &[u8],
    destination: SocketAddr,
    iface_ip: Option<Ipv4Addr>,
) -> std::io::Result<usize> {
    let socket = create_announce_socket()?;
    if let Some(ip) = iface_ip {
        socket.set_multicast_if_v4(&ip)?;
    }
    socket.send_to(payload, &destination.into())
}

/// Try every interface, then fall back to the kernel's default multicast route.
///
/// Interfaces without a multicast route (VPNs, point-to-point links) must not
/// stop the announcement from reaching the others; if none of them work, the
/// default route is the last resort.
fn dispatch_multicast<F, G>(
    interfaces: &[LocalIface],
    mut send_on_iface: F,
    mut send_default: G,
) -> Result<usize>
where
    F: FnMut(&LocalIface) -> std::io::Result<usize>,
    G: FnMut() -> std::io::Result<usize>,
{
    if interfaces.is_empty() {
        send_default().map_err(|error| {
            tracing::warn!(
                os_error = ?error.raw_os_error(),
                %error,
                "multicast announcement failed on default route (no active interfaces)"
            );
            anyhow::anyhow!("default-route multicast announcement failed: {error}")
        })?;
        return Ok(1);
    }

    let mut sent = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for iface in interfaces {
        match send_on_iface(iface) {
            Ok(_) => sent += 1,
            Err(error) => {
                let raw = error.raw_os_error();
                tracing::warn!(
                    iface = %iface.name,
                    ip = %iface.ip,
                    os_error = ?raw,
                    %error,
                    "multicast announcement failed on interface"
                );
                errors.push(format!("{} ({}): {error}", iface.name, iface.ip));
            }
        }
    }

    if sent > 0 {
        return Ok(sent);
    }

    // Fallback: retry once without forcing IP_MULTICAST_IF so the kernel
    // selects the default multicast route (helps on VPN-only or multi-homed hosts).
    match send_default() {
        Ok(_) => {
            tracing::warn!(
                errors = %errors.join("; "),
                "all per-interface multicast sends failed; default-route fallback succeeded"
            );
            Ok(1)
        }
        Err(fallback_error) => {
            tracing::warn!(
                os_error = ?fallback_error.raw_os_error(),
                error = %fallback_error,
                "default-route multicast fallback failed"
            );
            anyhow::bail!(
                "no interface accepted the multicast announcement (per-interface: {}; default-route fallback: {fallback_error})",
                errors.join("; ")
            );
        }
    }
}

/// Send one multicast announcement on every active IPv4 interface.
pub async fn announce_once(state: &Arc<AppState>) -> Result<()> {
    let info = state.self_info().await;
    let payload = announcement_bytes(&info, true)?;
    // The multicast port is fixed by the LocalSend spec; the advertised
    // receiver port lives inside the packet (`info.port`).
    let destination: SocketAddr = SocketAddr::from((Ipv4Addr::from(MULTICAST_GROUP), DEFAULT_PORT));
    let interfaces = local_interfaces();

    let sent = dispatch_multicast(
        &interfaces,
        |iface| send_multicast_datagram(&payload, destination, Some(iface.ip)),
        || send_multicast_datagram(&payload, destination, None),
    )?;

    tracing::debug!(
        port = DEFAULT_PORT,
        sent,
        interfaces = interfaces.len(),
        "sent multicast announcement"
    );
    Ok(())
}

/// Long-running multicast listener + periodic announcer.
///
/// Another process may already hold the multicast port (on macOS the official
/// desktop app binds it without port sharing). The announcer then keeps
/// running alone: peers answer announcements by registering over HTTP.
pub async fn run(state: Arc<AppState>, cancel: CancellationToken) {
    let listener = match multicast_socket(DEFAULT_PORT, true) {
        Ok(std_socket) => match UdpSocket::from_std(std_socket) {
            Ok(socket) => Some(socket),
            Err(error) => {
                tracing::error!(%error, "failed to adopt UDP socket");
                return;
            }
        },
        Err(error) => {
            tracing::warn!(
                error = format!("{error:#}"),
                port = DEFAULT_PORT,
                "cannot bind multicast port; announcing only, discovery will rely on HTTP registration"
            );
            None
        }
    };

    if let Err(error) = announce_once(&state).await {
        tracing::warn!(%error, "initial announcement failed");
    }

    let interval_secs = state.config.read().await.announce_interval_secs;
    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval.tick().await; // consume the immediate first tick

    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = interval.tick() => {
                if let Err(error) = announce_once(&state).await {
                    tracing::warn!(%error, "periodic announcement failed");
                }
                state.prune_sessions().await;
            }
            result = receive(listener.as_ref(), &mut buffer) => {
                match result {
                    Ok((len, source)) => {
                        handle_packet(&state, &buffer[..len], source).await;
                    }
                    Err(error) => {
                        tracing::debug!(%error, "multicast receive error");
                    }
                }
            }
        }
    }
    tracing::debug!("discovery listener stopped");
}

/// Await one datagram, or never resolve while there is no listener.
async fn receive(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

async fn handle_packet(state: &Arc<AppState>, bytes: &[u8], source: SocketAddr) {
    let info: DeviceInfo = match serde_json::from_slice(bytes) {
        Ok(info) => info,
        Err(error) => {
            tracing::trace!(%error, %source, "ignoring malformed announcement");
            return;
        }
    };
    if info.fingerprint == state.identity.fingerprint {
        return;
    }

    let ip = source.ip();
    let is_new = state.upsert_peer(info.clone(), ip).await;
    if is_new {
        tracing::info!(alias = %info.alias, %ip, port = info.port, "discovered peer");
    }

    if info.announce {
        let own = state.self_info().await;
        let protocol = info.protocol.parse::<Protocol>().unwrap_or(Protocol::Https);
        let port = info.port;
        let client = state.http_client.clone();
        let state = state.clone();
        tokio::spawn(async move {
            match client::register_at(&client, protocol, ip, port, &own, client::REGISTER_TIMEOUT)
                .await
            {
                Ok(peer) => {
                    state.upsert_peer(peer, ip).await;
                }
                Err(error) => {
                    tracing::debug!(%error, %ip, "HTTP register failed, replying over multicast");
                    let _ = announce_once(&state).await;
                }
            }
        });
    }
}

/// Announce, wait for responses, optionally sweep the local /24s, then return peers.
pub async fn discover(
    state: &Arc<AppState>,
    timeout: Duration,
    subnet_scan: bool,
) -> Vec<PeerView> {
    if let Err(error) = announce_once(state).await {
        tracing::warn!(%error, "announcement failed before discovery window");
    }
    sleep(timeout).await;
    if subnet_scan {
        scan_subnet(state).await;
    }
    state.peer_views().await
}

/// Append candidate hosts for one interface.
///
/// Networks of /24 or smaller are swept in full; larger networks are sampled
/// as a /24 around the interface address to keep the scan bounded.
fn push_scan_targets(
    iface: &LocalIface,
    own: &HashSet<Ipv4Addr>,
    seen: &mut HashSet<Ipv4Addr>,
    targets: &mut Vec<Ipv4Addr>,
) {
    let ip = u32::from(iface.ip);
    let mask = u32::from(iface.netmask);
    let host_bits = 32 - mask.leading_ones();
    let (network, host_count) = if (1..=8).contains(&host_bits) {
        (ip & mask, (1u32 << host_bits).saturating_sub(2))
    } else {
        (ip & 0xFFFF_FF00, 254)
    };
    let start = network + 1;
    for offset in 0..host_count {
        let candidate = Ipv4Addr::from(start + offset);
        if candidate == iface.ip || own.contains(&candidate) {
            continue;
        }
        if seen.insert(candidate) {
            targets.push(candidate);
            if targets.len() >= MAX_SCAN_HOSTS {
                return;
            }
        }
    }
}

/// Sweep the local /24 around every interface with bounded concurrency.
pub async fn scan_subnet(state: &Arc<AppState>) -> usize {
    let preferred = state.config.read().await.protocol;

    let own: HashSet<Ipv4Addr> = local_ipv4_addresses().into_iter().collect();
    let mut targets: Vec<Ipv4Addr> = Vec::new();
    let mut seen = HashSet::new();
    for iface in local_interfaces() {
        push_scan_targets(&iface, &own, &mut seen, &mut targets);
        if targets.len() >= MAX_SCAN_HOSTS {
            break;
        }
    }

    let total = targets.len();
    tracing::info!(total, "starting HTTP subnet scan");
    let semaphore = Arc::new(Semaphore::new(SCAN_CONCURRENCY));
    let info = state.self_info().await;
    let mut tasks = JoinSet::new();

    for target in targets {
        let semaphore = semaphore.clone();
        let client = state.http_client.clone();
        let info = info.clone();
        tasks.spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok()?;
            // Peers listen on the protocol-default port; our own receiver port
            // may differ when co-existing with the official desktop app.
            client::probe_and_register(
                &client,
                &info,
                IpAddr::V4(target),
                DEFAULT_PORT,
                preferred,
                client::REGISTER_TIMEOUT,
            )
            .await
            .map(|(protocol, mut peer)| {
                peer.protocol = protocol.as_str().to_string();
                (target, peer)
            })
        });
    }

    let mut found = 0usize;
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some((ip, peer))) = result {
            found += 1;
            state.upsert_peer(peer, IpAddr::V4(ip)).await;
        }
    }
    tracing::info!(total, found, "subnet scan complete");
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announcement_marks_announce_flag() {
        let info = DeviceInfo {
            alias: "Test".into(),
            version: "2.0".into(),
            device_model: "Rust MCP".into(),
            device_type: "headless".into(),
            fingerprint: "fp".into(),
            port: 53317,
            protocol: "https".into(),
            download: false,
            announce: true,
        };
        let bytes = announcement_bytes(&info, false).unwrap();
        let parsed: DeviceInfo = serde_json::from_slice(&bytes).unwrap();
        assert!(!parsed.announce);
        assert_eq!(parsed.alias, "Test");
    }

    fn iface(name: &str, ip: [u8; 4]) -> LocalIface {
        LocalIface {
            name: name.to_string(),
            ip: Ipv4Addr::from(ip),
            netmask: Ipv4Addr::from([255, 255, 255, 0]),
        }
    }

    fn fixtures() -> Vec<LocalIface> {
        vec![
            iface("en1", [192, 168, 7, 20]),
            iface("utun1", [100, 96, 42, 11]),
        ]
    }

    /// `code` keeps `raw_os_error()` realistic; `message` gives assertions a
    /// distinct string per error site.
    fn io_error(code: i32, message: &str) -> std::io::Error {
        std::io::Error::other(format!("[{code}] {message}"))
    }

    #[test]
    fn dispatch_multicast_succeeds_when_at_least_one_interface_accepts() {
        let interfaces = fixtures();
        let mut default_calls = 0;
        let sent = dispatch_multicast(
            &interfaces,
            |iface| {
                if iface.name == "utun1" {
                    Err(io_error(51, "Network is unreachable"))
                } else {
                    Ok(100)
                }
            },
            || {
                default_calls += 1;
                Ok(100)
            },
        )
        .unwrap();

        assert_eq!(sent, 1);
        assert_eq!(
            default_calls, 0,
            "default route must not be tried on partial success"
        );
    }

    #[test]
    fn dispatch_multicast_falls_back_to_default_route_when_all_interfaces_fail() {
        let interfaces = fixtures();
        let mut default_calls = 0;
        let sent = dispatch_multicast(
            &interfaces,
            |_| Err(io_error(65, "No route to host")),
            || {
                default_calls += 1;
                Ok(100)
            },
        )
        .unwrap();

        assert_eq!(sent, 1);
        assert_eq!(default_calls, 1);
    }

    #[test]
    fn dispatch_multicast_reports_all_errors_when_fallback_also_fails() {
        let interfaces = fixtures();
        let result = dispatch_multicast(
            &interfaces,
            |_| Err(io_error(65, "No route to host")),
            || Err(io_error(1, "Operation not permitted")),
        );

        let message = format!("{}", result.unwrap_err());
        assert!(message.contains("en1"), "missing en1 in {message}");
        assert!(message.contains("utun1"), "missing utun1 in {message}");
        assert!(
            message.contains("Operation not permitted"),
            "missing fallback error in {message}"
        );
    }

    #[test]
    fn dispatch_multicast_empty_interfaces_uses_default_route() {
        let no_interfaces: Vec<LocalIface> = Vec::new();

        let mut calls = 0;
        let sent = dispatch_multicast(
            &no_interfaces,
            |_| unreachable!("no interface exists"),
            || {
                calls += 1;
                Ok(100)
            },
        )
        .unwrap();
        assert_eq!(sent, 1);
        assert_eq!(calls, 1);

        let mut calls = 0;
        let error = dispatch_multicast(
            &no_interfaces,
            |_| unreachable!("no interface exists"),
            || {
                calls += 1;
                Err(io_error(51, "Network is unreachable"))
            },
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        assert!(
            format!("{error:#}").contains("default-route multicast announcement failed"),
            "unexpected error: {error:#}"
        );
    }
}
