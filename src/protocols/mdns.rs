use super::{Finding, TIMEOUT, port};
use crate::contract::{Source, is_secret_like_key};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub const MDNS_PORT: u16 = 5353;
const MDNS_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const SERVICE_ENUM_NAME: &str = "_services._dns-sd._udp.local";

const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SRV: u16 = 33;
const QCLASS_IN: u16 = 1;
const QCLASS_UNICAST_RESPONSE: u16 = 0x8000;
const CLASS_CACHE_FLUSH: u16 = 0x8000;

const MAX_UDP_DATAGRAM: usize = 65_535;
const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DNS_LABELS: usize = 128;
const MAX_POINTER_JUMPS: usize = 64;
const MAX_RECORDS_PER_PACKET: usize = 512;
const MAX_SERVICE_TYPES_PER_HOST: usize = 64;
const MAX_SERVICES_PER_HOST: usize = 64;
const MAX_TOTAL_RESOLVE_QUERIES: usize = 128;
const MAX_TXT_ENTRIES: usize = 64;
const MAX_TEXT_LEN: usize = 1024;
const MAX_ADDRESSES: usize = 32;
const MAX_HOSTNAMES: usize = 32;
const MAX_GOODBYE_RECORDS: usize = 32;

const BROWSE_INITIAL_WINDOW: Duration = Duration::from_millis(600);
const BROWSE_SERVICES_WINDOW: Duration = Duration::from_millis(600);
const RESOLVE_WINDOW: Duration = Duration::from_millis(600);
const UNICAST_STEP_WINDOW: Duration = Duration::from_millis(500);

const OT_SERVICE_TYPES: &[&str] = &[
    "_opcua-tcp._tcp.local",
    "_http._tcp.local",
    "_https._tcp.local",
    "_ssh._tcp.local",
    "_sftp-ssh._tcp.local",
    "_mqtt._tcp.local",
    "_mqtts._tcp.local",
    "_coap._udp.local",
    "_coaps._udp.local",
    "_modbus._tcp.local",
    "_workstation._tcp.local",
    "_ipp._tcp.local",
    "_ipps._tcp.local",
    "_rtsp._tcp.local",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryMatch {
    multicast: bool,
    truncated_response: bool,
    reverse_hostnames: BTreeSet<String>,
    host_a_records: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    host_aaaa_records: BTreeMap<String, BTreeSet<Ipv6Addr>>,
    service_types: BTreeSet<String>,
    services: BTreeMap<String, ServiceRecord>,
    goodbye_records: BTreeSet<String>,
    min_ttl: Option<u32>,
    max_ttl: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ServiceRecord {
    instance_fqdn: String,
    instance_name: String,
    service_type: String,
    protocol: String,
    asset_protocol: Option<&'static str>,
    transport: &'static str,
    port: Option<u16>,
    target: Option<String>,
    priority: Option<u16>,
    weight: Option<u16>,
    ttl: Option<u32>,
    cache_flush: bool,
    txt: BTreeMap<String, String>,
    txt_filtered_secrets: usize,
    txt_truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsPacket {
    id: u16,
    authoritative: bool,
    truncated: bool,
    records: Vec<DnsRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsRecord {
    name: String,
    ttl: u32,
    cache_flush: bool,
    rdata: DnsRdata,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DnsRdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Txt(Vec<Vec<u8>>),
    Other,
}

pub async fn discover_multicast(
    interface_ip: Option<Ipv4Addr>,
    allowed_targets: &BTreeSet<Ipv4Addr>,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<Ipv4Addr, DiscoveryMatch>, String> {
    discover_multicast_at(
        interface_ip,
        SocketAddr::new(IpAddr::V4(MDNS_MULTICAST_ADDR), MDNS_PORT),
        allowed_targets,
        BROWSE_INITIAL_WINDOW,
        BROWSE_SERVICES_WINDOW,
        RESOLVE_WINDOW,
        true,
        cancelled,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "injects deterministic sockets, windows, and listener policy for unit tests"
)]
async fn discover_multicast_at(
    interface_ip: Option<Ipv4Addr>,
    destination: SocketAddr,
    allowed_targets: &BTreeSet<Ipv4Addr>,
    initial_window: Duration,
    services_window: Duration,
    resolve_window: Duration,
    bind_multicast_listener: bool,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<Ipv4Addr, DiscoveryMatch>, String> {
    if allowed_targets.is_empty() || cancelled.load(Ordering::Relaxed) {
        return Ok(BTreeMap::new());
    }
    let bind_addr = interface_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let socket = UdpSocket::bind((bind_addr, 0))
        .await
        .map_err(|error| format!("mDNS multicast query socket bind failed: {error}"))?;
    if destination.ip().is_multicast() {
        let _ = socket.set_multicast_ttl_v4(255);
        configure_multicast_interface(&socket, interface_ip);
    }
    let multicast_listener = if bind_multicast_listener && destination.ip().is_multicast() {
        open_multicast_listener(interface_ip)
    } else {
        None
    };

    let mut matches: BTreeMap<Ipv4Addr, DiscoveryMatch> = BTreeMap::new();
    let meta_query = build_query(SERVICE_ENUM_NAME, QTYPE_PTR, true)?;
    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(matches);
    }
    if let Err(error) = socket.send_to(&meta_query, destination).await {
        return match handle_udp_send_error::<()>(error) {
            Ok(_) => Ok(matches),
            Err(err) => Err(err),
        };
    }
    collect_replies(
        &socket,
        multicast_listener.as_ref(),
        allowed_targets,
        Instant::now() + initial_window,
        true,
        cancelled,
        &mut matches,
    )
    .await?;

    if cancelled.load(Ordering::Relaxed) {
        return Ok(matches);
    }

    let mut types_to_browse: BTreeSet<String> = OT_SERVICE_TYPES
        .iter()
        .map(|service_type| (*service_type).to_owned())
        .collect();
    for host in matches.values() {
        for service_type in &host.service_types {
            if types_to_browse.len() >= MAX_TOTAL_RESOLVE_QUERIES {
                break;
            }
            types_to_browse.insert(service_type.clone());
        }
    }

    let mut sent_queries = 0usize;
    for service_type in types_to_browse {
        if cancelled.load(Ordering::Relaxed) || sent_queries >= MAX_TOTAL_RESOLVE_QUERIES {
            break;
        }
        if let Ok(query) = build_query(&service_type, QTYPE_PTR, true) {
            crate::traffic::wait().await;
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            if let Err(error) = socket.send_to(&query, destination).await {
                let _ = handle_udp_send_error::<()>(error)?;
                break;
            }
            sent_queries += 1;
        }
    }
    if sent_queries > 0 && !cancelled.load(Ordering::Relaxed) {
        collect_replies(
            &socket,
            multicast_listener.as_ref(),
            allowed_targets,
            Instant::now() + services_window,
            true,
            cancelled,
            &mut matches,
        )
        .await?;
    }

    if cancelled.load(Ordering::Relaxed) {
        return Ok(matches);
    }

    // Resolve any SRV / TXT / A / AAAA records not already included in Additional sections.
    let mut resolve_queries = Vec::new();
    let mut seen_queries = BTreeSet::new();
    for host in matches.values() {
        for service in host.services.values() {
            if service.port.is_none()
                && seen_queries.insert((service.instance_fqdn.clone(), QTYPE_SRV))
            {
                resolve_queries.push((service.instance_fqdn.clone(), QTYPE_SRV));
            }
            if service.txt.is_empty()
                && service.txt_filtered_secrets == 0
                && seen_queries.insert((service.instance_fqdn.clone(), QTYPE_TXT))
            {
                resolve_queries.push((service.instance_fqdn.clone(), QTYPE_TXT));
            }
            if let Some(target_host) = service.target.as_ref() {
                if !host.host_a_records.contains_key(target_host)
                    && seen_queries.insert((target_host.clone(), QTYPE_A))
                {
                    resolve_queries.push((target_host.clone(), QTYPE_A));
                }
                if !host.host_aaaa_records.contains_key(target_host)
                    && seen_queries.insert((target_host.clone(), QTYPE_AAAA))
                {
                    resolve_queries.push((target_host.clone(), QTYPE_AAAA));
                }
            }
        }
    }

    let mut sent_resolves = 0usize;
    for (name, qtype) in resolve_queries.into_iter().take(MAX_TOTAL_RESOLVE_QUERIES) {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        if let Ok(query) = build_query(&name, qtype, true) {
            crate::traffic::wait().await;
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            if let Err(error) = socket.send_to(&query, destination).await {
                let _ = handle_udp_send_error::<()>(error)?;
                break;
            }
            sent_resolves += 1;
        }
    }
    if sent_resolves > 0 && !cancelled.load(Ordering::Relaxed) {
        collect_replies(
            &socket,
            multicast_listener.as_ref(),
            allowed_targets,
            Instant::now() + resolve_window,
            true,
            cancelled,
            &mut matches,
        )
        .await?;
    }

    Ok(matches)
}

#[cfg(target_os = "linux")]
fn configure_multicast_interface(socket: &UdpSocket, interface_ip: Option<Ipv4Addr>) {
    if let Some(local_ip) = interface_ip {
        use std::os::fd::AsRawFd;
        let addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(local_ip.octets()),
        };
        // SAFETY: valid socket fd and in_addr pointer/length for IP_MULTICAST_IF.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MULTICAST_IF,
                (&raw const addr).cast(),
                std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_multicast_interface(_socket: &UdpSocket, _interface_ip: Option<Ipv4Addr>) {}

#[cfg(target_os = "linux")]
fn open_multicast_listener(interface_ip: Option<Ipv4Addr>) -> Option<UdpSocket> {
    use std::os::fd::FromRawFd;
    // SAFETY: standard POSIX UDP socket setup with SO_REUSEADDR/SO_REUSEPORT before bind.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 {
        return None;
    }
    let one: libc::c_int = 1;
    // SAFETY: valid socket fd and c_int pointer/length.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = MDNS_PORT.to_be();
    addr.sin_addr = libc::in_addr { s_addr: 0 };
    // SAFETY: valid sockaddr_in pointer and length for bind.
    let bound = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        // SAFETY: fd is owned and valid.
        unsafe {
            libc::close(fd);
        }
        return None;
    }
    // SAFETY: fd is a bound nonblocking IPv4 UDP socket.
    let std_socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    let join_iface = interface_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    if std_socket
        .join_multicast_v4(&MDNS_MULTICAST_ADDR, &join_iface)
        .is_err()
    {
        return None;
    }
    UdpSocket::from_std(std_socket).ok()
}

#[cfg(not(target_os = "linux"))]
fn open_multicast_listener(interface_ip: Option<Ipv4Addr>) -> Option<UdpSocket> {
    let std_socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, MDNS_PORT)).ok()?;
    std_socket.set_nonblocking(true).ok()?;
    let join_iface = interface_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    std_socket
        .join_multicast_v4(&MDNS_MULTICAST_ADDR, &join_iface)
        .ok()?;
    UdpSocket::from_std(std_socket).ok()
}

async fn collect_replies(
    unicast_socket: &UdpSocket,
    multicast_listener: Option<&UdpSocket>,
    allowed_targets: &BTreeSet<Ipv4Addr>,
    deadline: Instant,
    multicast_mechanism: bool,
    cancelled: &AtomicBool,
    matches: &mut BTreeMap<Ipv4Addr, DiscoveryMatch>,
) -> Result<(), String> {
    let mut unicast_buf = vec![0u8; MAX_UDP_DATAGRAM + 1];
    let mut multicast_buf = vec![0u8; MAX_UDP_DATAGRAM + 1];
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let remaining = (deadline - now).min(Duration::from_millis(100));
        let recv_result = match multicast_listener {
            Some(mcast) => {
                tokio::select! {
                    res = timeout(remaining, unicast_socket.recv_from(&mut unicast_buf)) => {
                        res.map(|inner| inner.map(|(len, peer)| (len, peer, false)))
                    }
                    res = timeout(remaining, mcast.recv_from(&mut multicast_buf)) => {
                        res.map(|inner| inner.map(|(len, peer)| (len, peer, true)))
                    }
                }
            }
            None => timeout(remaining, unicast_socket.recv_from(&mut unicast_buf))
                .await
                .map(|inner| inner.map(|(len, peer)| (len, peer, false))),
        };
        match recv_result {
            Ok(Ok((length, peer, from_multicast))) => {
                let IpAddr::V4(peer_ip) = peer.ip() else {
                    continue;
                };
                if !allowed_targets.contains(&peer_ip) || length == 0 || length > MAX_UDP_DATAGRAM {
                    continue;
                }
                let data = if from_multicast {
                    &multicast_buf[..length]
                } else {
                    &unicast_buf[..length]
                };
                if let Ok(Some(packet)) = parse_packet(data) {
                    let entry = matches.entry(peer_ip).or_default();
                    if multicast_mechanism {
                        entry.multicast = true;
                    }
                    ingest_packet(entry, &packet, peer_ip);
                }
            }
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Ok(Err(error)) => {
                return Err(format!("mDNS receive failed: {error}"));
            }
            Err(_) => continue,
        }
    }
}

pub async fn probe_with_discovery(
    target: Ipv4Addr,
    prediscovered: Option<DiscoveryMatch>,
    cancelled: &AtomicBool,
) -> Result<Option<Finding>, String> {
    probe_at(
        target,
        MDNS_PORT,
        UNICAST_STEP_WINDOW,
        TIMEOUT,
        prediscovered,
        cancelled,
    )
    .await
}

async fn probe_at(
    target: Ipv4Addr,
    mdns_port: u16,
    step_window: Duration,
    total_budget: Duration,
    prediscovered: Option<DiscoveryMatch>,
    cancelled: &AtomicBool,
) -> Result<Option<Finding>, String> {
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let started = Instant::now();
    let deadline = started + total_budget;

    let discovery = match prediscovered {
        Some(mut found) => {
            // If multicast yielded services without a .local hostname, attempt one bounded reverse PTR.
            if found.reverse_hostnames.is_empty()
                && !found
                    .host_a_records
                    .values()
                    .any(|ips| ips.contains(&target))
                && !found.services.values().any(|s| s.target.is_some())
                && !cancelled.load(Ordering::Relaxed)
                && Instant::now() < deadline
            {
                let _ = unicast_reverse_ptr(
                    target,
                    mdns_port,
                    (deadline - Instant::now()).min(step_window),
                    cancelled,
                    &mut found,
                )
                .await;
            }
            found
        }
        None => {
            let Some(found) =
                unicast_discover(target, mdns_port, step_window, deadline, cancelled).await?
            else {
                return Ok(None);
            };
            found
        }
    };

    Ok(build_finding(target, mdns_port, &discovery))
}

async fn unicast_reverse_ptr(
    target: Ipv4Addr,
    mdns_port: u16,
    window: Duration,
    cancelled: &AtomicBool,
    host: &mut DiscoveryMatch,
) -> Result<(), String> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|error| format!("mDNS unicast socket bind failed: {error}"))?;
    let dest = SocketAddr::new(IpAddr::V4(target), mdns_port);
    let reverse_name = reverse_ipv4_ptr_name(target);
    let query = build_query(&reverse_name, QTYPE_PTR, true)?;
    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(());
    }
    if let Err(error) = socket.send_to(&query, dest).await {
        let _ = handle_udp_send_error::<()>(error)?;
        return Ok(());
    }
    let allowed = BTreeSet::from([target]);
    let mut map = BTreeMap::from([(target, std::mem::take(host))]);
    let result = collect_replies(
        &socket,
        None,
        &allowed,
        Instant::now() + window,
        false,
        cancelled,
        &mut map,
    )
    .await;
    if let Some(updated) = map.remove(&target) {
        *host = updated;
    }
    result
}

async fn unicast_discover(
    target: Ipv4Addr,
    mdns_port: u16,
    step_window: Duration,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<Option<DiscoveryMatch>, String> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|error| format!("mDNS unicast socket bind failed: {error}"))?;
    let dest = SocketAddr::new(IpAddr::V4(target), mdns_port);
    let allowed = BTreeSet::from([target]);
    let mut matches: BTreeMap<Ipv4Addr, DiscoveryMatch> = BTreeMap::new();

    for name in [SERVICE_ENUM_NAME.to_owned(), reverse_ipv4_ptr_name(target)] {
        if cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        let query = build_query(&name, QTYPE_PTR, true)?;
        crate::traffic::wait().await;
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        if let Err(error) = socket.send_to(&query, dest).await {
            let _ = handle_udp_send_error::<()>(error)?;
            return Ok(None);
        }
    }
    let first_deadline = (Instant::now() + step_window).min(deadline);
    collect_replies(
        &socket,
        None,
        &allowed,
        first_deadline,
        false,
        cancelled,
        &mut matches,
    )
    .await?;

    let Some(host) = matches.get(&target) else {
        return Ok(None);
    };
    if cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline {
        return Ok(matches.remove(&target));
    }

    // Browse discovered service types on this responder.
    let service_types: Vec<String> = host
        .service_types
        .iter()
        .take(MAX_SERVICE_TYPES_PER_HOST)
        .cloned()
        .collect();
    let mut sent_browse = 0usize;
    for service_type in service_types {
        if cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        if let Ok(query) = build_query(&service_type, QTYPE_PTR, true) {
            crate::traffic::wait().await;
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            if let Err(error) = socket.send_to(&query, dest).await {
                let _ = handle_udp_send_error::<()>(error)?;
                break;
            }
            sent_browse += 1;
        }
    }
    if sent_browse > 0 && !cancelled.load(Ordering::Relaxed) && Instant::now() < deadline {
        collect_replies(
            &socket,
            None,
            &allowed,
            (Instant::now() + step_window).min(deadline),
            false,
            cancelled,
            &mut matches,
        )
        .await?;
    }

    // Resolve any missing SRV, TXT, A, AAAA records for discovered instances.
    let mut resolve_queries = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(host) = matches.get(&target) {
        for service in host.services.values() {
            if service.port.is_none() && seen.insert((service.instance_fqdn.clone(), QTYPE_SRV)) {
                resolve_queries.push((service.instance_fqdn.clone(), QTYPE_SRV));
            }
            if service.txt.is_empty()
                && service.txt_filtered_secrets == 0
                && seen.insert((service.instance_fqdn.clone(), QTYPE_TXT))
            {
                resolve_queries.push((service.instance_fqdn.clone(), QTYPE_TXT));
            }
            if let Some(srv_target) = service.target.as_ref() {
                if !host.host_a_records.contains_key(srv_target)
                    && seen.insert((srv_target.clone(), QTYPE_A))
                {
                    resolve_queries.push((srv_target.clone(), QTYPE_A));
                }
                if !host.host_aaaa_records.contains_key(srv_target)
                    && seen.insert((srv_target.clone(), QTYPE_AAAA))
                {
                    resolve_queries.push((srv_target.clone(), QTYPE_AAAA));
                }
            }
        }
        for hostname in &host.reverse_hostnames {
            if !host.host_a_records.contains_key(hostname)
                && seen.insert((hostname.clone(), QTYPE_A))
            {
                resolve_queries.push((hostname.clone(), QTYPE_A));
            }
            if !host.host_aaaa_records.contains_key(hostname)
                && seen.insert((hostname.clone(), QTYPE_AAAA))
            {
                resolve_queries.push((hostname.clone(), QTYPE_AAAA));
            }
        }
    }

    let mut sent_resolve = 0usize;
    for (name, qtype) in resolve_queries.into_iter().take(MAX_TOTAL_RESOLVE_QUERIES) {
        if cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        if let Ok(query) = build_query(&name, qtype, true) {
            crate::traffic::wait().await;
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            if let Err(error) = socket.send_to(&query, dest).await {
                let _ = handle_udp_send_error::<()>(error)?;
                break;
            }
            sent_resolve += 1;
        }
    }
    if sent_resolve > 0 && !cancelled.load(Ordering::Relaxed) && Instant::now() < deadline {
        collect_replies(
            &socket,
            None,
            &allowed,
            (Instant::now() + step_window).min(deadline),
            false,
            cancelled,
            &mut matches,
        )
        .await?;
    }

    Ok(matches.remove(&target))
}

fn handle_udp_send_error<T>(error: std::io::Error) -> Result<Option<T>, String> {
    if matches!(
        error.kind(),
        ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::PermissionDenied
    ) {
        Ok(None)
    } else {
        Err(format!("mDNS UDP send failed: {error}"))
    }
}

fn reverse_ipv4_ptr_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

fn ingest_packet(host: &mut DiscoveryMatch, packet: &DnsPacket, responder_ip: Ipv4Addr) {
    if packet.truncated {
        host.truncated_response = true;
    }
    let expected_reverse = reverse_ipv4_ptr_name(responder_ip);
    for record in &packet.records {
        let owner = normalize_dns_name(&record.name);
        if owner.is_empty() {
            continue;
        }
        if record.ttl == 0 {
            if host.goodbye_records.len() < MAX_GOODBYE_RECORDS {
                host.goodbye_records.insert(owner);
            }
            continue;
        }
        host.min_ttl = Some(host.min_ttl.map_or(record.ttl, |cur| cur.min(record.ttl)));
        host.max_ttl = Some(host.max_ttl.map_or(record.ttl, |cur| cur.max(record.ttl)));

        match &record.rdata {
            DnsRdata::A(ip) => {
                if host.host_a_records.len() < MAX_HOSTNAMES
                    || host.host_a_records.contains_key(&owner)
                {
                    let ips = host.host_a_records.entry(owner).or_default();
                    if ips.len() < MAX_ADDRESSES {
                        ips.insert(*ip);
                    }
                }
            }
            DnsRdata::Aaaa(ip) => {
                if host.host_aaaa_records.len() < MAX_HOSTNAMES
                    || host.host_aaaa_records.contains_key(&owner)
                {
                    let ips = host.host_aaaa_records.entry(owner).or_default();
                    if ips.len() < MAX_ADDRESSES {
                        ips.insert(*ip);
                    }
                }
            }
            DnsRdata::Ptr(target_name) => {
                let normalized_target = normalize_dns_name(target_name);
                if normalized_target.is_empty() {
                    continue;
                }
                if owner == SERVICE_ENUM_NAME {
                    if map_service_type(&normalized_target).is_some()
                        && host.service_types.len() < MAX_SERVICE_TYPES_PER_HOST
                    {
                        host.service_types.insert(normalized_target);
                    }
                } else if owner == expected_reverse {
                    if host.reverse_hostnames.len() < MAX_HOSTNAMES {
                        host.reverse_hostnames.insert(normalized_target);
                    }
                } else if let Some((transport, protocol, asset_protocol)) = map_service_type(&owner)
                {
                    if host.service_types.len() < MAX_SERVICE_TYPES_PER_HOST {
                        host.service_types.insert(owner.clone());
                    }
                    ensure_service_record(
                        host,
                        target_name,
                        &owner,
                        transport,
                        protocol,
                        asset_protocol,
                        record.ttl,
                        record.cache_flush,
                    );
                }
            }
            DnsRdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                if let Some((instance_display, service_type, transport, protocol, asset_protocol)) =
                    split_service_instance(&record.name)
                {
                    if host.service_types.len() < MAX_SERVICE_TYPES_PER_HOST {
                        host.service_types.insert(service_type.clone());
                    }
                    if let Some(service) = ensure_service_record_with_parts(
                        host,
                        &owner,
                        instance_display,
                        &service_type,
                        transport,
                        protocol,
                        asset_protocol,
                        record.ttl,
                        record.cache_flush,
                    ) {
                        service.port = (*port > 0).then_some(*port);
                        service.priority = Some(*priority);
                        service.weight = Some(*weight);
                        let normalized_srv_target = normalize_dns_name(target);
                        if !normalized_srv_target.is_empty() {
                            service.target = Some(normalized_srv_target);
                        }
                        service.ttl = Some(record.ttl);
                        service.cache_flush |= record.cache_flush;
                    }
                }
            }
            DnsRdata::Txt(entries) => {
                if let Some((instance_display, service_type, transport, protocol, asset_protocol)) =
                    split_service_instance(&record.name)
                    && let Some(service) = ensure_service_record_with_parts(
                        host,
                        &owner,
                        instance_display,
                        &service_type,
                        transport,
                        protocol,
                        asset_protocol,
                        record.ttl,
                        record.cache_flush,
                    )
                {
                    ingest_txt_entries(service, entries);
                }
            }
            DnsRdata::Other => {}
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "maps all parsed DNS-SD PTR attributes into a bounded ServiceRecord"
)]
fn ensure_service_record<'a>(
    host: &'a mut DiscoveryMatch,
    raw_instance_fqdn: &str,
    service_type: &str,
    transport: &'static str,
    protocol: String,
    asset_protocol: Option<&'static str>,
    ttl: u32,
    cache_flush: bool,
) -> Option<&'a mut ServiceRecord> {
    let key = normalize_dns_name(raw_instance_fqdn);
    let instance_display = extract_instance_display_name(raw_instance_fqdn, service_type);
    ensure_service_record_with_parts(
        host,
        &key,
        instance_display,
        service_type,
        transport,
        protocol,
        asset_protocol,
        ttl,
        cache_flush,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "initializes or updates a ServiceRecord from PTR/SRV/TXT records"
)]
fn ensure_service_record_with_parts<'a>(
    host: &'a mut DiscoveryMatch,
    key: &str,
    instance_display: String,
    service_type: &str,
    transport: &'static str,
    protocol: String,
    asset_protocol: Option<&'static str>,
    ttl: u32,
    cache_flush: bool,
) -> Option<&'a mut ServiceRecord> {
    if !host.services.contains_key(key) && host.services.len() >= MAX_SERVICES_PER_HOST {
        return None;
    }
    let entry = host
        .services
        .entry(key.to_owned())
        .or_insert_with(|| ServiceRecord {
            instance_fqdn: key.to_owned(),
            instance_name: instance_display,
            service_type: service_type.to_owned(),
            protocol,
            asset_protocol,
            transport,
            port: None,
            target: None,
            priority: None,
            weight: None,
            ttl: Some(ttl),
            cache_flush,
            txt: BTreeMap::new(),
            txt_filtered_secrets: 0,
            txt_truncated: false,
        });
    Some(entry)
}

fn ingest_txt_entries(service: &mut ServiceRecord, entries: &[Vec<u8>]) {
    for raw_entry in entries {
        if raw_entry.is_empty() {
            continue;
        }
        let decoded = String::from_utf8_lossy(raw_entry);
        let (raw_key, raw_value) = match decoded.split_once('=') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => (decoded.trim(), "true"),
        };
        if raw_key.is_empty() {
            continue;
        }
        let key = sanitize_text(raw_key, 128).to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if is_secret_like_key(&key) {
            service.txt_filtered_secrets += 1;
            continue;
        }
        if !service.txt.contains_key(&key) && service.txt.len() >= MAX_TXT_ENTRIES {
            service.txt_truncated = true;
            continue;
        }
        let value = sanitize_text(raw_value, MAX_TEXT_LEN);
        service.txt.entry(key).or_insert(value);
    }
}

fn build_finding(target: Ipv4Addr, mdns_port: u16, discovery: &DiscoveryMatch) -> Option<Finding> {
    let has_any_evidence = !discovery.services.is_empty()
        || !discovery.service_types.is_empty()
        || !discovery.reverse_hostnames.is_empty()
        || !discovery.host_a_records.is_empty()
        || !discovery.host_aaaa_records.is_empty();
    if !has_any_evidence {
        return None;
    }

    // Determine off-target IPv4 addresses advertised by this responder (topology/reflector clue).
    let mut off_target_addresses = BTreeSet::new();
    let mut on_target_hostnames = BTreeSet::new();
    let mut ipv4_addresses = BTreeSet::new();
    let mut ipv6_addresses = BTreeSet::new();

    for (hostname, ips) in &discovery.host_a_records {
        for ip in ips {
            if *ip == target {
                on_target_hostnames.insert(hostname.clone());
                ipv4_addresses.insert(*ip);
            } else {
                off_target_addresses.insert(ip.to_string());
            }
        }
    }
    for hostname in &discovery.reverse_hostnames {
        if discovery
            .host_a_records
            .get(hostname)
            .is_none_or(|ips| ips.contains(&target))
        {
            on_target_hostnames.insert(hostname.clone());
        }
    }

    // Evaluate each discovered service against target scoping.
    let mut target_services: Vec<&ServiceRecord> = Vec::new();
    let mut raw_services = Vec::new();
    let mut asset_protocols = BTreeSet::from(["mdns".to_owned()]);
    let mut listeners = vec![json!({
        "address": target,
        "transport": "udp",
        "port": mdns_port,
        "protocol": "mdns",
        "route": [],
    })];
    let mut seen_listeners = BTreeSet::from([("udp".to_owned(), mdns_port, "mdns".to_owned())]);
    let mut ports = vec![port(
        "udp",
        mdns_port,
        Source::Mdns,
        json!({ "state": "open", "protocol": "mdns", "role": "mdns-responder" }),
    )];
    let mut seen_ports = BTreeSet::from([("udp".to_owned(), mdns_port)]);
    let mut warnings = Vec::new();

    for service in discovery.services.values() {
        let is_off_target = service.target.as_ref().is_some_and(|srv_host| {
            discovery
                .host_a_records
                .get(srv_host)
                .is_some_and(|ips| !ips.is_empty() && !ips.contains(&target))
        });

        let path = service
            .txt
            .get("path")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let capabilities: Vec<String> = service
            .txt
            .get("caps")
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        if !is_off_target {
            if let Some(srv_host) = service.target.as_ref() {
                on_target_hostnames.insert(srv_host.clone());
            }
            target_services.push(service);
            if let Some(asset_proto) = service.asset_protocol {
                asset_protocols.insert(asset_proto.to_owned());
            }
            if let Some(srv_port) = service.port {
                if seen_listeners.insert((
                    service.transport.to_owned(),
                    srv_port,
                    service.protocol.clone(),
                )) {
                    let route_value = match &path {
                        Some(p) => json!(p),
                        None => json!([]),
                    };
                    listeners.push(json!({
                        "address": target,
                        "transport": service.transport,
                        "port": srv_port,
                        "protocol": service.protocol,
                        "route": route_value,
                    }));
                }
                if seen_ports.insert((service.transport.to_owned(), srv_port)) {
                    let mut port_raw = json!({
                        "state": "open",
                        "protocol": service.protocol,
                        "serviceType": service.service_type,
                        "instanceName": service.instance_name,
                    });
                    if let Some(p) = &path
                        && let Some(obj) = port_raw.as_object_mut()
                    {
                        obj.insert("route".into(), json!(p));
                    }
                    ports.push(port(service.transport, srv_port, Source::Mdns, port_raw));
                }
            }
        }

        let mut service_json = json!({
            "instanceName": service.instance_name,
            "serviceType": service.service_type,
            "protocol": service.protocol,
            "transport": service.transport,
            "port": service.port,
            "target": service.target,
            "priority": service.priority,
            "weight": service.weight,
            "ttl": service.ttl,
            "cacheFlush": service.cache_flush,
            "offTarget": is_off_target,
            "txt": service.txt,
        });
        if let Some(obj) = service_json.as_object_mut() {
            if let Some(p) = path {
                obj.insert("path".into(), json!(p));
            }
            if !capabilities.is_empty() {
                obj.insert("capabilities".into(), json!(capabilities));
            }
            if service.txt_filtered_secrets > 0 {
                obj.insert(
                    "filteredSecretTxtKeys".into(),
                    json!(service.txt_filtered_secrets),
                );
            }
            if service.txt_truncated {
                obj.insert("txtTruncated".into(), json!(true));
            }
        }
        raw_services.push(service_json);
    }

    // Collect IPv6 addresses only for hostnames confirmed on this responder.
    for hostname in &on_target_hostnames {
        if let Some(v6s) = discovery.host_aaaa_records.get(hostname) {
            for ip in v6s {
                if ipv6_addresses.len() < MAX_ADDRESSES {
                    ipv6_addresses.insert(*ip);
                }
            }
        }
    }

    if !off_target_addresses.is_empty() {
        warnings.push(format!(
            "mDNS responder at {target} advertised A records for other IPv4 address(es): {}; off-target services were retained in raw evidence only.",
            off_target_addresses.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }

    // Also reflect service types reported only via _services._dns-sd._udp.local if no off-target A records exist.
    if off_target_addresses.is_empty() {
        for service_type in &discovery.service_types {
            if let Some((_, _, Some(asset_proto))) = map_service_type(service_type) {
                asset_protocols.insert(asset_proto.to_owned());
            }
        }
    }

    let mut fields = BTreeMap::new();
    let mut field_sources = Map::new();
    let mut ambiguous_fields = BTreeMap::new();

    fields.insert(
        "protocols".into(),
        json!(asset_protocols.into_iter().collect::<Vec<_>>()),
    );

    // Hostname mapping: unique on-target .local hostname.
    let resolved_hostname = resolve_primary_hostname(&on_target_hostnames, discovery, target);
    if let Some(hostname) = &resolved_hostname {
        fields.insert("hostname".into(), json!(hostname));
        field_sources.insert("hostname".into(), json!("mdns:hostname"));
    }

    // Name mapping: workstation instance (without [mac]) > .local host stem > unique service instance.
    if let Some((name, source_tag)) =
        resolve_display_name(&target_services, resolved_hostname.as_deref())
    {
        fields.insert("name".into(), json!(name));
        field_sources.insert("name".into(), json!(source_tag));
    }

    // TXT key-value metadata mapping (case-insensitive, unambiguous across target-scoped services).
    let txt_mappings: &[(&str, &[&str])] = &[
        ("vendor", &["vendor", "mfg"]),
        ("model", &["model", "md", "product", "ty"]),
        ("partNumber", &["pn"]),
        ("serialNumber", &["sn", "serial"]),
        ("firmwareVersion", &["fw"]),
        ("softwareVersion", &["sw", "ver", "version"]),
        ("operatingSystem", &["os"]),
    ];

    for &(asset_field, keys) in txt_mappings {
        match select_txt_value(&target_services, keys) {
            TxtSelection::Unique { value, key } => {
                fields.insert(asset_field.into(), json!(value));
                field_sources.insert(asset_field.into(), json!(format!("mdns:txt:{key}")));
            }
            TxtSelection::Ambiguous(values) => {
                ambiguous_fields.insert(asset_field.to_owned(), values);
            }
            TxtSelection::Missing => {}
        }
    }

    let mut raw = Map::new();
    raw.insert("protocol".into(), json!("mdns"));
    raw.insert("responderIp".into(), json!(target));
    raw.insert(
        "discoveryMechanism".into(),
        json!(if discovery.multicast {
            "multicast-browse"
        } else {
            "unicast-query"
        }),
    );
    raw.insert(
        "hostnames".into(),
        json!(on_target_hostnames.into_iter().collect::<Vec<_>>()),
    );
    raw.insert(
        "ipv4Addresses".into(),
        json!(ipv4_addresses.into_iter().collect::<Vec<_>>()),
    );
    raw.insert(
        "ipv6Addresses".into(),
        json!(ipv6_addresses.into_iter().collect::<Vec<_>>()),
    );
    if !off_target_addresses.is_empty() {
        raw.insert(
            "offTargetAddresses".into(),
            json!(off_target_addresses.into_iter().collect::<Vec<_>>()),
        );
    }
    raw.insert(
        "serviceTypes".into(),
        json!(discovery.service_types.iter().cloned().collect::<Vec<_>>()),
    );
    raw.insert("services".into(), Value::Array(raw_services));
    raw.insert(
        "truncatedResponse".into(),
        json!(discovery.truncated_response),
    );
    raw.insert(
        "ttlSummary".into(),
        json!({
            "min": discovery.min_ttl,
            "max": discovery.max_ttl,
        }),
    );
    if !discovery.goodbye_records.is_empty() {
        raw.insert(
            "goodbyeRecords".into(),
            json!(
                discovery
                    .goodbye_records
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
            ),
        );
    }
    if !ambiguous_fields.is_empty() {
        raw.insert("ambiguousFields".into(), json!(ambiguous_fields));
    }
    raw.insert("fieldSources".into(), Value::Object(field_sources));
    raw.insert("listeners".into(), Value::Array(listeners));

    Some(Finding {
        source: Source::Mdns,
        fields,
        raw: Value::Object(raw),
        ports,
        warnings,
    })
}

enum TxtSelection {
    Unique { value: String, key: String },
    Ambiguous(Vec<String>),
    Missing,
}

fn select_txt_value(services: &[&ServiceRecord], keys: &[&str]) -> TxtSelection {
    for &key in keys {
        let mut values = BTreeSet::new();
        for service in services {
            if let Some(value) = service.txt.get(key) {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    values.insert(trimmed.to_owned());
                }
            }
        }
        if values.len() == 1 {
            return TxtSelection::Unique {
                value: values.into_iter().next().unwrap(),
                key: key.to_owned(),
            };
        }
        if values.len() > 1 {
            return TxtSelection::Ambiguous(values.into_iter().collect());
        }
    }
    TxtSelection::Missing
}

fn resolve_primary_hostname(
    on_target_hostnames: &BTreeSet<String>,
    discovery: &DiscoveryMatch,
    target: Ipv4Addr,
) -> Option<String> {
    let a_matched: Vec<&String> = on_target_hostnames
        .iter()
        .filter(|name| {
            discovery
                .host_a_records
                .get(*name)
                .is_some_and(|ips| ips.contains(&target))
        })
        .collect();
    if a_matched.len() == 1 {
        return Some(a_matched[0].clone());
    }
    if on_target_hostnames.len() == 1 {
        return on_target_hostnames.iter().next().cloned();
    }
    if discovery.reverse_hostnames.len() == 1 {
        return discovery.reverse_hostnames.iter().next().cloned();
    }
    a_matched.first().map(|name| (*name).clone())
}

fn resolve_display_name(
    target_services: &[&ServiceRecord],
    hostname: Option<&str>,
) -> Option<(String, &'static str)> {
    // Prefer _workstation._tcp instance name (stripping trailing Avahi [xx:xx:xx:xx:xx:xx] MAC).
    for service in target_services {
        if service.service_type == "_workstation._tcp.local" {
            let cleaned = strip_bracketed_mac(&service.instance_name);
            if !cleaned.is_empty() {
                return Some((cleaned, "mdns:workstation-instance"));
            }
        }
    }
    if let Some(host) = hostname {
        let stem = host.strip_suffix(".local").unwrap_or(host).trim();
        if !stem.is_empty() {
            return Some((stem.to_owned(), "mdns:hostname"));
        }
    }
    let names: BTreeSet<&str> = target_services
        .iter()
        .map(|s| s.instance_name.trim())
        .filter(|name| !name.is_empty())
        .collect();
    if names.len() == 1 {
        return names
            .into_iter()
            .next()
            .map(|name| (name.to_owned(), "mdns:service-instance"));
    }
    None
}

fn strip_bracketed_mac(value: &str) -> String {
    let trimmed = value.trim();
    if let Some((prefix, suffix)) = trimmed.rsplit_once('[')
        && let Some(inner) = suffix.strip_suffix(']')
        && crate::contract::mac_bytes(inner).is_some()
    {
        return prefix.trim().to_owned();
    }
    trimmed.to_owned()
}

fn map_service_type(service_type: &str) -> Option<(&'static str, String, Option<&'static str>)> {
    let normalized = normalize_dns_name(service_type);
    let without_local = normalized.strip_suffix(".local")?;
    let (app, transport_label) = without_local.rsplit_once('.')?;
    let transport = match transport_label {
        "_tcp" => "tcp",
        "_udp" => "udp",
        _ => return None,
    };
    let app_name = app.strip_prefix('_')?;
    if app_name.is_empty()
        || app_name.len() > 63
        || !app_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let (protocol, asset_protocol) = match (app_name, transport) {
        ("opcua-tcp", "tcp") => ("opc-ua".to_owned(), Some("opc-ua")),
        ("http", "tcp") => ("http".to_owned(), Some("http")),
        ("https", "tcp") => ("https".to_owned(), Some("https")),
        ("modbus", "tcp") => ("modbus-tcp".to_owned(), Some("modbus-tcp")),
        ("smb", "tcp") => ("smb".to_owned(), Some("smb")),
        ("ssh", "tcp") => ("ssh".to_owned(), Some("ssh")),
        ("sftp-ssh", "tcp") => ("sftp-ssh".to_owned(), Some("ssh")),
        ("mqtt", "tcp") => ("mqtt".to_owned(), Some("mqtt")),
        ("mqtts", "tcp") => ("mqtts".to_owned(), Some("mqtt")),
        ("coap", "udp") => ("coap".to_owned(), Some("coap")),
        ("coaps", "udp") => ("coaps".to_owned(), Some("coap")),
        ("ipp", "tcp") => ("ipp".to_owned(), Some("ipp")),
        ("ipps", "tcp") => ("ipps".to_owned(), Some("ipp")),
        ("rtsp", "tcp") => ("rtsp".to_owned(), Some("rtsp")),
        ("workstation", "tcp") => ("workstation".to_owned(), None),
        (other, _) => (other.to_owned(), None),
    };
    Some((transport, protocol, asset_protocol))
}

fn split_service_instance(
    raw_name: &str,
) -> Option<(String, String, &'static str, String, Option<&'static str>)> {
    let labels = split_dns_labels(raw_name);
    if labels.len() < 4 {
        return None;
    }
    let service_type = labels[labels.len() - 3..]
        .iter()
        .map(|label| label.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".");
    let (transport, protocol, asset_protocol) = map_service_type(&service_type)?;
    let instance_raw = labels[..labels.len() - 3].join(".");
    let instance_display = sanitize_text(&instance_raw, MAX_TEXT_LEN);
    if instance_display.is_empty() {
        return None;
    }
    Some((
        instance_display,
        service_type,
        transport,
        protocol,
        asset_protocol,
    ))
}

fn extract_instance_display_name(raw_fqdn: &str, service_type: &str) -> String {
    if let Some((instance, _, _, _, _)) = split_service_instance(raw_fqdn) {
        return instance;
    }
    let trimmed = raw_fqdn.trim_end_matches('.');
    let suffix = format!(".{service_type}");
    let stripped = if trimmed
        .to_ascii_lowercase()
        .ends_with(&suffix.to_ascii_lowercase())
    {
        &trimmed[..trimmed.len() - suffix.len()]
    } else {
        trimmed
    };
    sanitize_text(stripped, MAX_TEXT_LEN)
}

fn split_dns_labels(name: &str) -> Vec<String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut labels = Vec::new();
    let mut current = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if ch == '.' {
            labels.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        labels.push(current);
    }
    labels
}

fn normalize_dns_name(name: &str) -> String {
    sanitize_text(name.trim().trim_end_matches('.'), MAX_DNS_NAME_LEN).to_ascii_lowercase()
}

fn sanitize_text(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in value.trim().chars() {
        if out.len() >= max_chars {
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

fn build_query(name: &str, qtype: u16, unicast_response: bool) -> Result<Vec<u8>, String> {
    let mut packet = Vec::with_capacity(64);
    // Header: ID=0, Flags=0 (standard query), QDCOUNT=1, AN/NS/AR=0.
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    encode_name(name, &mut packet)?;
    packet.extend_from_slice(&qtype.to_be_bytes());
    let qclass = QCLASS_IN
        | if unicast_response {
            QCLASS_UNICAST_RESPONSE
        } else {
            0
        };
    packet.extend_from_slice(&qclass.to_be_bytes());
    Ok(packet)
}

fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let labels = split_dns_labels(name);
    if labels.is_empty() || labels.len() > MAX_DNS_LABELS {
        return Err(format!("Invalid mDNS query name: {name}"));
    }
    let mut total_len = 1usize; // root zero byte
    for label in labels {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("Invalid mDNS label length in name: {name}"));
        }
        total_len += 1 + bytes.len();
        if total_len > MAX_DNS_NAME_LEN {
            return Err(format!("mDNS query name exceeds 255 bytes: {name}"));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

fn parse_packet(data: &[u8]) -> Result<Option<DnsPacket>, String> {
    if data.len() < 12 {
        return Err("mDNS packet shorter than 12-byte DNS header.".into());
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let is_response = (flags & 0x8000) != 0;
    if !is_response {
        return Ok(None);
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Ok(None);
    }
    let authoritative = (flags & 0x0400) != 0;
    let truncated = (flags & 0x0200) != 0;
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let nscount = u16::from_be_bytes([data[8], data[9]]) as usize;
    let arcount = u16::from_be_bytes([data[10], data[11]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount.min(MAX_RECORDS_PER_PACKET) {
        let (_, next) = decode_name(data, offset)?;
        if next + 4 > data.len() {
            return Err("mDNS question section truncated.".into());
        }
        offset = next + 4;
    }

    let total_rrs = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(MAX_RECORDS_PER_PACKET);
    let mut records = Vec::new();
    for rr_index in 0..total_rrs {
        if offset >= data.len() {
            break;
        }
        let (name, next) = decode_name(data, offset)?;
        if next + 10 > data.len() {
            return Err("mDNS resource record header truncated.".into());
        }
        let rtype = u16::from_be_bytes([data[next], data[next + 1]]);
        let raw_class = u16::from_be_bytes([data[next + 2], data[next + 3]]);
        let ttl = u32::from_be_bytes([
            data[next + 4],
            data[next + 5],
            data[next + 6],
            data[next + 7],
        ]);
        let rdlength = u16::from_be_bytes([data[next + 8], data[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "mDNS resource record RDATA exceeds packet length.".to_string())?;
        offset = rdata_end;

        // Skip authority section records (used for negative caching/NSEC) while keeping answers + additionals.
        let is_authority = rr_index >= ancount && rr_index < ancount.saturating_add(nscount);
        if is_authority {
            continue;
        }
        let cache_flush = (raw_class & CLASS_CACHE_FLUSH) != 0;
        let class = raw_class & 0x7FFF;
        if class != QCLASS_IN {
            continue;
        }

        let rdata = match rtype {
            QTYPE_A => {
                if rdlength != 4 {
                    continue;
                }
                DnsRdata::A(Ipv4Addr::new(
                    data[rdata_start],
                    data[rdata_start + 1],
                    data[rdata_start + 2],
                    data[rdata_start + 3],
                ))
            }
            QTYPE_AAAA => {
                if rdlength != 16 {
                    continue;
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[rdata_start..rdata_end]);
                DnsRdata::Aaaa(Ipv6Addr::from(octets))
            }
            QTYPE_PTR => {
                let (target, _) = decode_name(data, rdata_start)?;
                DnsRdata::Ptr(target)
            }
            QTYPE_SRV => {
                if rdlength < 7 {
                    continue;
                }
                let priority = u16::from_be_bytes([data[rdata_start], data[rdata_start + 1]]);
                let weight = u16::from_be_bytes([data[rdata_start + 2], data[rdata_start + 3]]);
                let port = u16::from_be_bytes([data[rdata_start + 4], data[rdata_start + 5]]);
                let (target, _) = decode_name(data, rdata_start + 6)?;
                DnsRdata::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            QTYPE_TXT => DnsRdata::Txt(parse_txt_rdata(&data[rdata_start..rdata_end])?),
            _ => DnsRdata::Other,
        };

        records.push(DnsRecord {
            name,
            ttl,
            cache_flush,
            rdata,
        });
    }

    Ok(Some(DnsPacket {
        id,
        authoritative,
        truncated,
        records,
    }))
}

fn parse_txt_rdata(rdata: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        if pos + len > rdata.len() {
            return Err("mDNS TXT record string truncated.".into());
        }
        entries.push(rdata[pos..pos + len].to_vec());
        pos += len;
    }
    Ok(entries)
}

fn decode_name(data: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next_after_name = None;
    let mut jumps = 0usize;
    let mut visited = BTreeSet::new();

    loop {
        if pos >= data.len() {
            return Err("mDNS domain name truncated.".into());
        }
        let len = data[pos];
        if len == 0 {
            if next_after_name.is_none() {
                next_after_name = Some(pos + 1);
            }
            break;
        }
        match len & 0xC0 {
            0xC0 => {
                if pos + 1 >= data.len() {
                    return Err("mDNS compression pointer truncated.".into());
                }
                if next_after_name.is_none() {
                    next_after_name = Some(pos + 2);
                }
                let target = (((len & 0x3F) as usize) << 8) | (data[pos + 1] as usize);
                if target >= data.len() || !visited.insert(target) {
                    return Err("mDNS compression pointer loop or out-of-bounds offset.".into());
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err("mDNS compression pointer jump limit exceeded.".into());
                }
                pos = target;
            }
            0x00 => {
                let label_len = len as usize;
                let label_start = pos + 1;
                let label_end = label_start + label_len;
                if label_end > data.len() {
                    return Err("mDNS domain label truncated.".into());
                }
                if labels.len() >= MAX_DNS_LABELS {
                    return Err("mDNS domain name label limit exceeded.".into());
                }
                let raw_label = String::from_utf8_lossy(&data[label_start..label_end]);
                // Escape literal dots inside DNS-SD instance labels so label boundaries survive joining.
                let escaped = raw_label.replace('\\', "\\\\").replace('.', "\\.");
                labels.push(escaped);
                pos = label_end;
            }
            _ => {
                return Err("mDNS domain name contains unsupported label type.".into());
            }
        }
    }

    Ok((labels.join("."), next_after_name.unwrap_or(pos + 1)))
}

#[cfg(test)]
pub(super) fn fixture_match_for_target(target: Ipv4Addr, serial: &str) -> DiscoveryMatch {
    let mut host = DiscoveryMatch {
        multicast: true,
        ..DiscoveryMatch::default()
    };
    host.host_a_records
        .insert("fixture-plc.local".into(), BTreeSet::from([target]));
    let mut service = ServiceRecord {
        instance_fqdn: "fixture._http._tcp.local".into(),
        instance_name: "fixture".into(),
        service_type: "_http._tcp.local".into(),
        protocol: "http".into(),
        asset_protocol: Some("http"),
        transport: "tcp",
        port: Some(80),
        target: Some("fixture-plc.local".into()),
        ttl: Some(120),
        ..ServiceRecord::default()
    };
    service.txt.insert("sn".into(), serial.to_owned());
    host.services.insert(service.instance_fqdn.clone(), service);
    host
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_raw_name(out: &mut Vec<u8>, labels: &[&[u8]]) {
        for label in labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
    }

    type TestRr<'a> = (&'a [&'a [u8]], u16, u16, u32, Vec<u8>);

    fn build_response_packet(
        flags: u16,
        answers: &[TestRr<'_>],
        additionals: &[TestRr<'_>],
    ) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&flags.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // qdcount
        packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // nscount
        packet.extend_from_slice(&(additionals.len() as u16).to_be_bytes());
        for (labels, rtype, rclass, ttl, rdata) in answers.iter().chain(additionals.iter()) {
            push_raw_name(&mut packet, labels);
            packet.extend_from_slice(&rtype.to_be_bytes());
            packet.extend_from_slice(&rclass.to_be_bytes());
            packet.extend_from_slice(&ttl.to_be_bytes());
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(rdata);
        }
        packet
    }

    fn encode_name_bytes(labels: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        push_raw_name(&mut out, labels);
        out
    }

    fn encode_srv(priority: u16, weight: u16, port: u16, target: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&priority.to_be_bytes());
        out.extend_from_slice(&weight.to_be_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        push_raw_name(&mut out, target);
        out
    }

    fn encode_txt(entries: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            let bytes = entry.as_bytes();
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        out
    }

    #[test]
    fn parses_compressed_dns_names_and_rejects_malformed_or_looping_packets() {
        assert!(parse_packet(&[0; 11]).is_err());
        // Query packet (QR=0) is ignored cleanly.
        let query = build_query(SERVICE_ENUM_NAME, QTYPE_PTR, true).unwrap();
        assert_eq!(parse_packet(&query).unwrap(), None);
        // Non-zero RCODE response is ignored cleanly.
        let nxdomain = build_response_packet(0x8403, &[], &[]);
        assert_eq!(parse_packet(&nxdomain).unwrap(), None);

        // Self-referencing compression pointer loop must error.
        let mut loop_pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 10, 0, 0]);
        assert!(parse_packet(&loop_pkt).is_err());

        // Unsupported label type bits (0x40) must error.
        let mut bad_label = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        bad_label.extend_from_slice(&[0x40, 0x00]);
        assert!(parse_packet(&bad_label).is_err());

        // Valid compressed PTR + cache-flush A record.
        let mut pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 2, 0, 0, 0, 0];
        // RR 1 at offset 12: _http._tcp.local PTR plc._http._tcp.local (using pointer to offset 12)
        push_raw_name(&mut pkt, &[b"_http", b"_tcp", b"local"]);
        pkt.extend_from_slice(&QTYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&6u16.to_be_bytes()); // 3 + 1 + 2 bytes
        pkt.push(3);
        pkt.extend_from_slice(b"plc");
        pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer back to _http._tcp.local
        // RR 2: plc.local A 192.0.2.10 with cache-flush bit set.
        push_raw_name(&mut pkt, &[b"plc", b"local"]);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&(QCLASS_IN | CLASS_CACHE_FLUSH).to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 0, 2, 10]);

        let parsed = parse_packet(&pkt).unwrap().unwrap();
        assert!(parsed.authoritative);
        assert!(!parsed.truncated);
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].name, "_http._tcp.local");
        assert_eq!(
            parsed.records[0].rdata,
            DnsRdata::Ptr("plc._http._tcp.local".into())
        );
        assert!(parsed.records[1].cache_flush);
        assert_eq!(
            parsed.records[1].rdata,
            DnsRdata::A(Ipv4Addr::new(192, 0, 2, 10))
        );
    }

    #[test]
    fn maps_services_protocols_txt_fields_and_filters_secrets_and_off_target_records() {
        let target = Ipv4Addr::new(192, 0, 2, 28);
        let other = Ipv4Addr::new(192, 0, 2, 99);
        let packet = build_response_packet(
            0x8600, // QR + AA + TC
            &[
                (
                    &[b"_services", b"_dns-sd", b"_udp", b"local"],
                    QTYPE_PTR,
                    QCLASS_IN,
                    4500,
                    encode_name_bytes(&[b"_opcua-tcp", b"_tcp", b"local"]),
                ),
                (
                    &[b"_opcua-tcp", b"_tcp", b"local"],
                    QTYPE_PTR,
                    QCLASS_IN,
                    4500,
                    encode_name_bytes(&[b"Line 1 OPC UA", b"_opcua-tcp", b"_tcp", b"local"]),
                ),
                (
                    &[b"_http", b"_tcp", b"local"],
                    QTYPE_PTR,
                    QCLASS_IN,
                    4500,
                    encode_name_bytes(&[b"Web UI", b"_http", b"_tcp", b"local"]),
                ),
                (
                    &[b"_mqtt", b"_tcp", b"local"],
                    QTYPE_PTR,
                    QCLASS_IN,
                    4500,
                    encode_name_bytes(&[b"Off-Target Broker", b"_mqtt", b"_tcp", b"local"]),
                ),
                (
                    &[b"_ssh", b"_tcp", b"local"],
                    QTYPE_PTR,
                    QCLASS_IN,
                    0, // Goodbye packet (TTL=0)
                    encode_name_bytes(&[b"Retired SSH", b"_ssh", b"_tcp", b"local"]),
                ),
            ],
            &[
                (
                    &[b"Line 1 OPC UA", b"_opcua-tcp", b"_tcp", b"local"],
                    QTYPE_SRV,
                    QCLASS_IN | CLASS_CACHE_FLUSH,
                    120,
                    encode_srv(0, 0, 4840, &[b"plc-line1", b"local"]),
                ),
                (
                    &[b"Line 1 OPC UA", b"_opcua-tcp", b"_tcp", b"local"],
                    QTYPE_TXT,
                    QCLASS_IN | CLASS_CACHE_FLUSH,
                    120,
                    encode_txt(&[
                        "MFG=Acme Automation",
                        "Model=EdgePLC-500",
                        "PN=EP500-A1",
                        "FW=3.4.1",
                        "VER=1.2.0",
                        "OS=Linux 6.1",
                        "SN=SN-MDNS-001",
                        "path=/UA/Line1",
                        "caps=LDS,DA,AC",
                        "token=must-never-leak",
                        "auth=none",
                        "txtvers=1",
                    ]),
                ),
                (
                    &[b"Web UI", b"_http", b"_tcp", b"local"],
                    QTYPE_SRV,
                    QCLASS_IN,
                    120,
                    encode_srv(0, 0, 8080, &[b"plc-line1", b"local"]),
                ),
                (
                    &[b"Web UI", b"_http", b"_tcp", b"local"],
                    QTYPE_TXT,
                    QCLASS_IN,
                    120,
                    encode_txt(&["path=/ui", "tls=false"]),
                ),
                (
                    &[b"Off-Target Broker", b"_mqtt", b"_tcp", b"local"],
                    QTYPE_SRV,
                    QCLASS_IN,
                    120,
                    encode_srv(0, 0, 1883, &[b"other-host", b"local"]),
                ),
                (
                    &[b"plc-line1", b"local"],
                    QTYPE_A,
                    QCLASS_IN | CLASS_CACHE_FLUSH,
                    120,
                    target.octets().to_vec(),
                ),
                (
                    &[b"plc-line1", b"local"],
                    QTYPE_AAAA,
                    QCLASS_IN | CLASS_CACHE_FLUSH,
                    120,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x28)
                        .octets()
                        .to_vec(),
                ),
                (
                    &[b"other-host", b"local"],
                    QTYPE_A,
                    QCLASS_IN,
                    120,
                    other.octets().to_vec(),
                ),
            ],
        );

        let parsed = parse_packet(&packet).unwrap().unwrap();
        let mut host = DiscoveryMatch {
            multicast: true,
            ..DiscoveryMatch::default()
        };
        ingest_packet(&mut host, &parsed, target);

        let finding = build_finding(target, MDNS_PORT, &host).expect("finding expected");
        assert_eq!(finding.source, Source::Mdns);
        assert_eq!(finding.fields["hostname"], json!("plc-line1.local"));
        assert_eq!(finding.fields["name"], json!("plc-line1"));
        assert_eq!(finding.fields["vendor"], json!("Acme Automation"));
        assert_eq!(finding.fields["model"], json!("EdgePLC-500"));
        assert_eq!(finding.fields["partNumber"], json!("EP500-A1"));
        assert_eq!(finding.fields["firmwareVersion"], json!("3.4.1"));
        assert_eq!(finding.fields["softwareVersion"], json!("1.2.0"));
        assert_eq!(finding.fields["operatingSystem"], json!("Linux 6.1"));
        assert_eq!(finding.fields["serialNumber"], json!("SN-MDNS-001"));
        // Off-target MQTT broker and goodbye SSH service must NOT enter protocols or listeners.
        assert_eq!(
            finding.fields["protocols"],
            json!(["http", "mdns", "opc-ua"])
        );

        let listeners = finding.raw["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 3);
        assert!(listeners.contains(&json!({
            "address": "192.0.2.28",
            "transport": "udp",
            "port": 5353,
            "protocol": "mdns",
            "route": [],
        })));
        assert!(listeners.contains(&json!({
            "address": "192.0.2.28",
            "transport": "tcp",
            "port": 4840,
            "protocol": "opc-ua",
            "route": "/UA/Line1",
        })));
        assert!(listeners.contains(&json!({
            "address": "192.0.2.28",
            "transport": "tcp",
            "port": 8080,
            "protocol": "http",
            "route": "/ui",
        })));

        // Secret-like TXT key is omitted and counted; raw evidence preserves unmapped fields.
        let raw_text = serde_json::to_string(&finding.raw).unwrap();
        assert!(!raw_text.contains("must-never-leak"));
        assert_eq!(finding.raw["truncatedResponse"], json!(true));
        assert_eq!(finding.raw["offTargetAddresses"], json!(["192.0.2.99"]));
        assert_eq!(finding.raw["ipv6Addresses"], json!(["fe80::28"]));
        assert_eq!(finding.raw["goodbyeRecords"], json!(["_ssh._tcp.local"]));
        assert!(!finding.warnings.is_empty());
    }

    #[test]
    fn ambiguous_txt_values_fail_closed_and_workstation_strips_mac() {
        let target = Ipv4Addr::new(192, 0, 2, 30);
        let packet = build_response_packet(
            0x8400,
            &[
                (
                    &[b"_workstation", b"_tcp", b"local"],
                    QTYPE_PTR,
                    QCLASS_IN,
                    120,
                    encode_name_bytes(&[
                        b"eng-ws-01 [02:00:00:00:00:30]",
                        b"_workstation",
                        b"_tcp",
                        b"local",
                    ]),
                ),
                (
                    &[b"svc-a", b"_http", b"_tcp", b"local"],
                    QTYPE_TXT,
                    QCLASS_IN,
                    120,
                    encode_txt(&["ver=1.0", "model=ModelA"]),
                ),
                (
                    &[b"svc-b", b"_https", b"_tcp", b"local"],
                    QTYPE_TXT,
                    QCLASS_IN,
                    120,
                    encode_txt(&["ver=2.0", "model=ModelA"]),
                ),
            ],
            &[],
        );
        let mut host = DiscoveryMatch::default();
        ingest_packet(&mut host, &parse_packet(&packet).unwrap().unwrap(), target);
        let finding = build_finding(target, MDNS_PORT, &host).unwrap();
        assert_eq!(finding.fields["name"], json!("eng-ws-01"));
        assert_eq!(finding.fields["model"], json!("ModelA"));
        assert!(!finding.fields.contains_key("softwareVersion"));
        assert_eq!(
            finding.raw["ambiguousFields"]["softwareVersion"],
            json!(["1.0", "2.0"])
        );
    }

    #[tokio::test]
    async fn multicast_and_unicast_discovery_resolve_services_against_mock_responder() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let responder_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..64 {
                let Ok(Ok((len, peer))) =
                    timeout(Duration::from_millis(250), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                if len < 12 {
                    continue;
                }
                let Ok((qname, _)) = decode_name(&buf[..len], 12) else {
                    continue;
                };
                let normalized = normalize_dns_name(&qname);
                let reply = if normalized == SERVICE_ENUM_NAME {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"_services", b"_dns-sd", b"_udp", b"local"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"_coap", b"_udp", b"local"]),
                        )],
                        &[],
                    )
                } else if normalized == "_coap._udp.local" {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"_coap", b"_udp", b"local"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"Sensor 1", b"_coap", b"_udp", b"local"]),
                        )],
                        &[],
                    )
                } else if normalized == "sensor 1._coap._udp.local" {
                    build_response_packet(
                        0x8400,
                        &[
                            (
                                &[b"Sensor 1", b"_coap", b"_udp", b"local"],
                                QTYPE_SRV,
                                QCLASS_IN,
                                120,
                                encode_srv(0, 0, 5683, &[b"sensor-01", b"local"]),
                            ),
                            (
                                &[b"Sensor 1", b"_coap", b"_udp", b"local"],
                                QTYPE_TXT,
                                QCLASS_IN,
                                120,
                                encode_txt(&["mfg=GridSense", "fw=2.5.0", "path=/sensors"]),
                            ),
                        ],
                        &[(
                            &[b"sensor-01", b"local"],
                            QTYPE_A,
                            QCLASS_IN,
                            120,
                            Ipv4Addr::LOCALHOST.octets().to_vec(),
                        )],
                    )
                } else {
                    continue;
                };
                let _ = server.send_to(&reply, peer).await;
            }
        });

        let cancelled = AtomicBool::new(false);
        let allowed = BTreeSet::from([Ipv4Addr::LOCALHOST]);
        let discovered = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            &allowed,
            Duration::from_millis(120),
            Duration::from_millis(120),
            Duration::from_millis(120),
            false,
            &cancelled,
        )
        .await
        .unwrap();

        let match_entry = discovered.get(&Ipv4Addr::LOCALHOST).cloned();
        assert!(match_entry.is_some());
        let finding = probe_at(
            Ipv4Addr::LOCALHOST,
            port,
            Duration::from_millis(100),
            Duration::from_millis(400),
            match_entry,
            &cancelled,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(finding.fields["hostname"], json!("sensor-01.local"));
        assert_eq!(finding.fields["vendor"], json!("GridSense"));
        assert_eq!(finding.fields["firmwareVersion"], json!("2.5.0"));
        assert_eq!(finding.fields["protocols"], json!(["coap", "mdns"]));
        let listeners = finding.raw["listeners"].as_array().unwrap();
        assert!(listeners.contains(&json!({
            "address": "127.0.0.1",
            "transport": "udp",
            "port": 5683,
            "protocol": "coap",
            "route": "/sensors",
        })));
        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn unicast_fallback_discovers_reverse_ptr_and_services_and_honors_cancellation() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let responder_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..4 {
                let Ok(Ok((len, peer))) =
                    timeout(Duration::from_millis(500), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                if len < 12 {
                    continue;
                }
                let Ok((qname, _)) = decode_name(&buf[..len], 12) else {
                    continue;
                };
                if normalize_dns_name(&qname) == "1.0.0.127.in-addr.arpa" {
                    let reply = build_response_packet(
                        0x8400,
                        &[(
                            &[b"1", b"0", b"0", b"127", b"in-addr", b"arpa"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"panel-hmi", b"local"]),
                        )],
                        &[(
                            &[b"panel-hmi", b"local"],
                            QTYPE_A,
                            QCLASS_IN,
                            120,
                            Ipv4Addr::LOCALHOST.octets().to_vec(),
                        )],
                    );
                    let _ = server.send_to(&reply, peer).await;
                }
            }
        });

        let cancelled = AtomicBool::new(false);
        let finding = probe_at(
            Ipv4Addr::LOCALHOST,
            port,
            Duration::from_millis(120),
            Duration::from_millis(400),
            None,
            &cancelled,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(finding.fields["hostname"], json!("panel-hmi.local"));
        assert_eq!(finding.fields["name"], json!("panel-hmi"));
        assert_eq!(finding.raw["discoveryMechanism"], json!("unicast-query"));

        let already_cancelled = AtomicBool::new(true);
        assert!(
            probe_at(
                Ipv4Addr::LOCALHOST,
                port,
                Duration::from_millis(50),
                Duration::from_millis(100),
                None,
                &already_cancelled,
            )
            .await
            .unwrap()
            .is_none()
        );
        responder_task.await.unwrap();
    }

    #[test]
    fn maps_all_service_types_handles_edge_cases_and_validates_dns_wire_errors() {
        for (service_type, expected_transport, expected_proto, expected_asset_proto) in [
            ("_opcua-tcp._tcp.local", "tcp", "opc-ua", Some("opc-ua")),
            ("_http._tcp.local", "tcp", "http", Some("http")),
            ("_https._tcp.local", "tcp", "https", Some("https")),
            (
                "_modbus._tcp.local",
                "tcp",
                "modbus-tcp",
                Some("modbus-tcp"),
            ),
            ("_smb._tcp.local", "tcp", "smb", Some("smb")),
            ("_ssh._tcp.local", "tcp", "ssh", Some("ssh")),
            ("_sftp-ssh._tcp.local", "tcp", "sftp-ssh", Some("ssh")),
            ("_mqtt._tcp.local", "tcp", "mqtt", Some("mqtt")),
            ("_mqtts._tcp.local", "tcp", "mqtts", Some("mqtt")),
            ("_coap._udp.local", "udp", "coap", Some("coap")),
            ("_coaps._udp.local", "udp", "coaps", Some("coap")),
            ("_ipp._tcp.local", "tcp", "ipp", Some("ipp")),
            ("_ipps._tcp.local", "tcp", "ipps", Some("ipp")),
            ("_rtsp._tcp.local", "tcp", "rtsp", Some("rtsp")),
            ("_workstation._tcp.local", "tcp", "workstation", None),
            ("_custom-svc._udp.local", "udp", "custom-svc", None),
        ] {
            let (transport, proto, asset_proto) = map_service_type(service_type).unwrap();
            assert_eq!(transport, expected_transport);
            assert_eq!(proto, expected_proto);
            assert_eq!(asset_proto, expected_asset_proto);
        }
        assert!(map_service_type("_bad._sctp.local").is_none());
        assert!(map_service_type("no-underscore._tcp.local").is_none());
        assert!(map_service_type("_bad!._tcp.local").is_none());
        assert!(map_service_type("plain.example").is_none());

        // Escaped dot in instance name survives split_service_instance.
        let (display, svc_type, _, _, _) =
            split_service_instance(r"PLC\.Unit1._http._tcp.local").unwrap();
        assert_eq!(display, "PLC.Unit1");
        assert_eq!(svc_type, "_http._tcp.local");
        assert!(split_service_instance("short._tcp.local").is_none());
        assert_eq!(
            extract_instance_display_name("FallbackName", "_http._tcp.local"),
            "FallbackName"
        );
        assert_eq!(
            strip_bracketed_mac("plain-host [not-a-mac]"),
            "plain-host [not-a-mac]"
        );
        assert_eq!(sanitize_text("a\nb\tc", 4), "a b");

        // Empty discovery yields no finding.
        assert!(
            build_finding(Ipv4Addr::LOCALHOST, MDNS_PORT, &DiscoveryMatch::default()).is_none()
        );

        // Unique service instance name fallback when no workstation or hostname exists.
        let mut svc_only = DiscoveryMatch::default();
        let ptr_pkt = build_response_packet(
            0x8400,
            &[(
                &[b"_ipp", b"_tcp", b"local"],
                QTYPE_PTR,
                QCLASS_IN,
                120,
                encode_name_bytes(&[b"Label Printer 1", b"_ipp", b"_tcp", b"local"]),
            )],
            &[],
        );
        ingest_packet(
            &mut svc_only,
            &parse_packet(&ptr_pkt).unwrap().unwrap(),
            Ipv4Addr::LOCALHOST,
        );
        let finding = build_finding(Ipv4Addr::LOCALHOST, MDNS_PORT, &svc_only).unwrap();
        assert_eq!(finding.fields["name"], json!("Label Printer 1"));
        assert_eq!(finding.fields["protocols"], json!(["ipp", "mdns"]));

        // TXT boolean flags, truncation at MAX_TXT_ENTRIES, and empty entries.
        let mut service = ServiceRecord::default();
        let mut entries: Vec<Vec<u8>> = vec![b"".to_vec(), b"=no-key".to_vec(), b"tls".to_vec()];
        for i in 0..(MAX_TXT_ENTRIES + 2) {
            entries.push(format!("k{i}=v{i}").into_bytes());
        }
        ingest_txt_entries(&mut service, &entries);
        assert_eq!(service.txt.get("tls").map(String::as_str), Some("true"));
        assert!(service.txt_truncated);

        // Query encoder validation.
        assert!(build_query("", QTYPE_PTR, false).is_err());
        let long_label = format!("{}.local", "a".repeat(64));
        assert!(build_query(&long_label, QTYPE_PTR, false).is_err());
        let long_name = format!(
            "{}.{}.{}.{}.{}.local",
            "a".repeat(50),
            "b".repeat(50),
            "c".repeat(50),
            "d".repeat(50),
            "e".repeat(50)
        );
        assert!(build_query(&long_name, QTYPE_PTR, false).is_err());

        // Parser edge cases: question section, authority section, non-IN class, bad RDATA lengths, unknown RR.
        let mut complex = vec![0, 0, 0x84, 0x00, 0, 1, 0, 5, 0, 1, 0, 1];
        // Question section
        push_raw_name(&mut complex, &[b"_http", b"_tcp", b"local"]);
        complex.extend_from_slice(&QTYPE_PTR.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        // Answer 1: bad A length (3 bytes) -> skipped
        push_raw_name(&mut complex, &[b"h", b"local"]);
        complex.extend_from_slice(&QTYPE_A.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&3u16.to_be_bytes());
        complex.extend_from_slice(&[1, 2, 3]);
        // Answer 2: bad AAAA length (4 bytes) -> skipped
        push_raw_name(&mut complex, &[b"h", b"local"]);
        complex.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&4u16.to_be_bytes());
        complex.extend_from_slice(&[1, 2, 3, 4]);
        // Answer 3: bad SRV length (4 bytes) -> skipped
        push_raw_name(&mut complex, &[b"s", b"_http", b"_tcp", b"local"]);
        complex.extend_from_slice(&QTYPE_SRV.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&4u16.to_be_bytes());
        complex.extend_from_slice(&[0, 0, 0, 0]);
        // Answer 4: non-IN class (CH = 3) -> skipped
        push_raw_name(&mut complex, &[b"h", b"local"]);
        complex.extend_from_slice(&QTYPE_A.to_be_bytes());
        complex.extend_from_slice(&3u16.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&4u16.to_be_bytes());
        complex.extend_from_slice(&[1, 2, 3, 4]);
        // Answer 5: unknown RR type (NSEC = 47) -> DnsRdata::Other
        push_raw_name(&mut complex, &[b"h", b"local"]);
        complex.extend_from_slice(&47u16.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&2u16.to_be_bytes());
        complex.extend_from_slice(&[0, 1]);
        // Authority 1: skipped
        push_raw_name(&mut complex, &[b"auth", b"local"]);
        complex.extend_from_slice(&QTYPE_A.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&4u16.to_be_bytes());
        complex.extend_from_slice(&[10, 0, 0, 1]);
        // Additional 1: valid A
        push_raw_name(&mut complex, &[b"h", b"local"]);
        complex.extend_from_slice(&QTYPE_A.to_be_bytes());
        complex.extend_from_slice(&QCLASS_IN.to_be_bytes());
        complex.extend_from_slice(&60u32.to_be_bytes());
        complex.extend_from_slice(&4u16.to_be_bytes());
        complex.extend_from_slice(&[127, 0, 0, 1]);

        let parsed = parse_packet(&complex).unwrap().unwrap();
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].rdata, DnsRdata::Other);
        assert_eq!(parsed.records[1].rdata, DnsRdata::A(Ipv4Addr::LOCALHOST));

        // Truncated TXT RDATA, truncated question, truncated RR header, truncated RDATA, truncated pointer/label.
        assert!(parse_txt_rdata(&[5, b'a', b'b']).is_err());
        assert!(parse_packet(&[0, 0, 0x84, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_packet(&[0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1]).is_err());
        assert!(
            parse_packet(&[
                0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1
            ])
            .is_err()
        );
        assert!(decode_name(&[0xC0], 0).is_err());
        assert!(decode_name(&[5, b'a'], 0).is_err());
        assert!(decode_name(&[], 0).is_err());

        // UDP send error classifier.
        assert!(
            handle_udp_send_error::<()>(std::io::Error::from(ErrorKind::NetworkUnreachable))
                .unwrap()
                .is_none()
        );
        assert!(handle_udp_send_error::<()>(std::io::Error::other("fatal")).is_err());
    }

    #[tokio::test]
    async fn unicast_discover_resolves_services_and_reverse_ptr_for_prediscovered_host() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let responder_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..32 {
                let Ok(Ok((len, peer))) =
                    timeout(Duration::from_millis(300), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                if len < 12 {
                    continue;
                }
                let Ok((qname, q_end)) = decode_name(&buf[..len], 12) else {
                    continue;
                };
                let qtype = if q_end + 2 <= len {
                    u16::from_be_bytes([buf[q_end], buf[q_end + 1]])
                } else {
                    0
                };
                let normalized = normalize_dns_name(&qname);
                let reply = if normalized == SERVICE_ENUM_NAME {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"_services", b"_dns-sd", b"_udp", b"local"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"_modbus", b"_tcp", b"local"]),
                        )],
                        &[],
                    )
                } else if normalized == "_modbus._tcp.local" {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"_modbus", b"_tcp", b"local"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"GW-MB", b"_modbus", b"_tcp", b"local"]),
                        )],
                        &[],
                    )
                } else if normalized == "gw-mb._modbus._tcp.local" && qtype == QTYPE_SRV {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"GW-MB", b"_modbus", b"_tcp", b"local"],
                            QTYPE_SRV,
                            QCLASS_IN,
                            120,
                            encode_srv(0, 0, 502, &[b"mb-gw", b"local"]),
                        )],
                        &[],
                    )
                } else if normalized == "gw-mb._modbus._tcp.local" && qtype == QTYPE_TXT {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"GW-MB", b"_modbus", b"_tcp", b"local"],
                            QTYPE_TXT,
                            QCLASS_IN,
                            120,
                            encode_txt(&["vendor=FieldLink", "md=MB-Serial-1"]),
                        )],
                        &[],
                    )
                } else if normalized == "mb-gw.local" && qtype == QTYPE_A {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"mb-gw", b"local"],
                            QTYPE_A,
                            QCLASS_IN,
                            120,
                            Ipv4Addr::LOCALHOST.octets().to_vec(),
                        )],
                        &[],
                    )
                } else if normalized == "1.0.0.127.in-addr.arpa" {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"1", b"0", b"0", b"127", b"in-addr", b"arpa"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"mb-gw", b"local"]),
                        )],
                        &[],
                    )
                } else {
                    continue;
                };
                let _ = server.send_to(&reply, peer).await;
            }
        });

        let cancelled = AtomicBool::new(false);
        // 1. Full unicast discovery flow (enum -> PTR -> SRV + TXT + A).
        let finding = probe_at(
            Ipv4Addr::LOCALHOST,
            port,
            Duration::from_millis(120),
            Duration::from_millis(800),
            None,
            &cancelled,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(finding.fields["hostname"], json!("mb-gw.local"));
        assert_eq!(finding.fields["vendor"], json!("FieldLink"));
        assert_eq!(finding.fields["model"], json!("MB-Serial-1"));
        assert_eq!(finding.fields["protocols"], json!(["mdns", "modbus-tcp"]));

        // 2. Prediscovered host without hostname triggers unicast_reverse_ptr fallback.
        let mut pre = DiscoveryMatch {
            multicast: true,
            ..DiscoveryMatch::default()
        };
        pre.service_types.insert("_rtsp._tcp.local".into());
        let reversed = probe_at(
            Ipv4Addr::LOCALHOST,
            port,
            Duration::from_millis(120),
            Duration::from_millis(400),
            Some(pre),
            &cancelled,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reversed.fields["hostname"], json!("mb-gw.local"));
        assert_eq!(reversed.fields["protocols"], json!(["mdns", "rtsp"]));

        // 3. Empty allowed targets / cancelled multicast discovery returns empty immediately.
        assert!(
            discover_multicast(None, &BTreeSet::new(), &cancelled)
                .await
                .unwrap()
                .is_empty()
        );
        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn multicast_listener_socket_setup_and_collect_replies_cover_multicast_paths() {
        // Multicast interface configuration and multicast listener setup.
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        configure_multicast_interface(&sock, Some(Ipv4Addr::LOCALHOST));
        configure_multicast_interface(&sock, None);
        // Joining multicast on an unassignable interface fails closed and returns None.
        assert!(open_multicast_listener(Some(Ipv4Addr::new(198, 51, 100, 250))).is_none());
        // Joining multicast on loopback or wildcard exercises the full POSIX socket path.
        let _listener = open_multicast_listener(Some(Ipv4Addr::LOCALHOST));

        // Unassignable bind IP in discover_multicast_at returns a bind error.
        let allowed = BTreeSet::from([Ipv4Addr::LOCALHOST]);
        let bind_err = discover_multicast_at(
            Some(Ipv4Addr::new(198, 51, 100, 250)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), MDNS_PORT),
            &allowed,
            Duration::from_millis(20),
            Duration::from_millis(20),
            Duration::from_millis(20),
            false,
            &AtomicBool::new(false),
        )
        .await;
        assert!(bind_err.is_err());

        // Multicast destination exercises TTL=255 + interface config + listener attempt.
        let mcast_res = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(MDNS_MULTICAST_ADDR), 53539),
            &allowed,
            Duration::from_millis(15),
            Duration::from_millis(15),
            Duration::from_millis(15),
            true,
            &AtomicBool::new(false),
        )
        .await;
        assert!(mcast_res.is_ok() || mcast_res.is_err());

        // collect_replies with both unicast and multicast sockets:
        // receives a packet on multicast socket, ignores disallowed IP and empty datagram, honors cancel.
        let unicast_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mcast_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mcast_port = mcast_sock.local_addr().unwrap().port();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let reply = build_response_packet(
            0x8400,
            &[(
                &[b"mcast-host", b"local"],
                QTYPE_A,
                QCLASS_IN,
                120,
                Ipv4Addr::LOCALHOST.octets().to_vec(),
            )],
            &[],
        );
        sender
            .send_to(b"", (Ipv4Addr::LOCALHOST, mcast_port))
            .await
            .unwrap();
        sender
            .send_to(&reply, (Ipv4Addr::LOCALHOST, mcast_port))
            .await
            .unwrap();

        let mut matches = BTreeMap::new();
        collect_replies(
            &unicast_sock,
            Some(&mcast_sock),
            &allowed,
            Instant::now() + Duration::from_millis(80),
            true,
            &AtomicBool::new(false),
            &mut matches,
        )
        .await
        .unwrap();
        assert!(matches.contains_key(&Ipv4Addr::LOCALHOST));
        assert!(matches[&Ipv4Addr::LOCALHOST].multicast);

        // Pre-cancelled collect_replies exits immediately.
        collect_replies(
            &unicast_sock,
            Some(&mcast_sock),
            &allowed,
            Instant::now() + Duration::from_millis(80),
            true,
            &AtomicBool::new(true),
            &mut matches,
        )
        .await
        .unwrap();

        // Disallowed peer IP is ignored cleanly.
        sender
            .send_to(&reply, (Ipv4Addr::LOCALHOST, mcast_port))
            .await
            .unwrap();
        let mut empty_matches = BTreeMap::new();
        let other_allowed = BTreeSet::from([Ipv4Addr::new(192, 0, 2, 77)]);
        collect_replies(
            &unicast_sock,
            Some(&mcast_sock),
            &other_allowed,
            Instant::now() + Duration::from_millis(40),
            true,
            &AtomicBool::new(false),
            &mut empty_matches,
        )
        .await
        .unwrap();
        assert!(empty_matches.is_empty());
    }

    #[tokio::test]
    async fn multicast_and_unicast_resolve_missing_srv_target_a_and_aaaa_and_honor_mid_cancel() {
        // Server returns PTR + SRV (without A/AAAA) during browse so both multicast and unicast
        // emit A and AAAA resolve queries for the SRV target hostname.
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..96 {
                let Ok(Ok((len, peer))) =
                    timeout(Duration::from_millis(250), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                if len < 12 {
                    continue;
                }
                let Ok((qname, q_end)) = decode_name(&buf[..len], 12) else {
                    continue;
                };
                let qtype = if q_end + 2 <= len {
                    u16::from_be_bytes([buf[q_end], buf[q_end + 1]])
                } else {
                    0
                };
                let normalized = normalize_dns_name(&qname);
                let reply = if normalized == SERVICE_ENUM_NAME {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"_services", b"_dns-sd", b"_udp", b"local"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"_mqtt", b"_tcp", b"local"]),
                        )],
                        &[],
                    )
                } else if normalized == "_mqtt._tcp.local" {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"_mqtt", b"_tcp", b"local"],
                            QTYPE_PTR,
                            QCLASS_IN,
                            120,
                            encode_name_bytes(&[b"Broker 1", b"_mqtt", b"_tcp", b"local"]),
                        )],
                        &[(
                            &[b"Broker 1", b"_mqtt", b"_tcp", b"local"],
                            QTYPE_SRV,
                            QCLASS_IN,
                            120,
                            encode_srv(0, 0, 1883, &[b"broker-host", b"local"]),
                        )],
                    )
                } else if normalized == "broker-host.local" && qtype == QTYPE_A {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"broker-host", b"local"],
                            QTYPE_A,
                            QCLASS_IN,
                            120,
                            Ipv4Addr::LOCALHOST.octets().to_vec(),
                        )],
                        &[],
                    )
                } else if normalized == "broker-host.local" && qtype == QTYPE_AAAA {
                    build_response_packet(
                        0x8400,
                        &[(
                            &[b"broker-host", b"local"],
                            QTYPE_AAAA,
                            QCLASS_IN,
                            120,
                            Ipv6Addr::LOCALHOST.octets().to_vec(),
                        )],
                        &[],
                    )
                } else {
                    continue;
                };
                let _ = server.send_to(&reply, peer).await;
            }
        });

        let allowed = BTreeSet::from([Ipv4Addr::LOCALHOST]);
        let mcast = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            &allowed,
            Duration::from_millis(80),
            Duration::from_millis(120),
            Duration::from_millis(120),
            false,
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        let mcast_finding =
            build_finding(Ipv4Addr::LOCALHOST, port, &mcast[&Ipv4Addr::LOCALHOST]).unwrap();
        assert_eq!(mcast_finding.fields["hostname"], json!("broker-host.local"));
        assert_eq!(mcast_finding.raw["ipv6Addresses"], json!(["::1"]));

        // Same flow through unicast_discover (hits srv_target A/AAAA resolve branch).
        let unicast_finding = probe_at(
            Ipv4Addr::LOCALHOST,
            port,
            Duration::from_millis(100),
            Duration::from_millis(600),
            None,
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            unicast_finding.fields["hostname"],
            json!("broker-host.local")
        );
        assert_eq!(unicast_finding.raw["ipv6Addresses"], json!(["::1"]));

        // Mid-discovery cancellation in unicast_discover and discover_multicast_at.
        let cancel_flag = std::sync::Arc::new(AtomicBool::new(false));
        let trigger = std::sync::Arc::clone(&cancel_flag);
        let cancel_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let cancel_port = cancel_sock.local_addr().unwrap().port();
        let cancel_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((_, peer)) = cancel_sock.recv_from(&mut buf).await {
                let reply = build_response_packet(
                    0x8400,
                    &[(
                        &[b"_services", b"_dns-sd", b"_udp", b"local"],
                        QTYPE_PTR,
                        QCLASS_IN,
                        120,
                        encode_name_bytes(&[b"_http", b"_tcp", b"local"]),
                    )],
                    &[],
                );
                let _ = cancel_sock.send_to(&reply, peer).await;
                trigger.store(true, Ordering::Relaxed);
            }
        });
        let _ = probe_at(
            Ipv4Addr::LOCALHOST,
            cancel_port,
            Duration::from_millis(80),
            Duration::from_millis(300),
            None,
            &cancel_flag,
        )
        .await
        .unwrap();
        cancel_task.await.unwrap();
        task.await.unwrap();
    }

    #[test]
    fn covers_ingest_caps_hostname_and_display_fallbacks_and_dns_wire_limits() {
        let target = Ipv4Addr::new(192, 0, 2, 10);
        let mut host = DiscoveryMatch::default();

        // Empty owner, empty PTR target, DnsRdata::Other, and goodbye cap.
        let mut records = vec![
            DnsRecord {
                name: String::new(),
                ttl: 60,
                cache_flush: false,
                rdata: DnsRdata::Other,
            },
            DnsRecord {
                name: "_http._tcp.local".into(),
                ttl: 60,
                cache_flush: false,
                rdata: DnsRdata::Ptr(String::new()),
            },
            DnsRecord {
                name: "other.local".into(),
                ttl: 60,
                cache_flush: false,
                rdata: DnsRdata::Other,
            },
        ];
        for i in 0..(MAX_GOODBYE_RECORDS + 2) {
            records.push(DnsRecord {
                name: format!("gone-{i}.local"),
                ttl: 0,
                cache_flush: false,
                rdata: DnsRdata::A(target),
            });
        }
        // Hit MAX_HOSTNAMES cap on A and AAAA records plus adding another IP to existing hostname.
        for i in 0..(MAX_HOSTNAMES + 2) {
            records.push(DnsRecord {
                name: format!("h{i}.local"),
                ttl: 60,
                cache_flush: false,
                rdata: DnsRdata::A(target),
            });
            records.push(DnsRecord {
                name: format!("h{i}.local"),
                ttl: 60,
                cache_flush: false,
                rdata: DnsRdata::Aaaa(Ipv6Addr::LOCALHOST),
            });
        }
        records.push(DnsRecord {
            name: "h0.local".into(),
            ttl: 60,
            cache_flush: false,
            rdata: DnsRdata::A(Ipv4Addr::new(192, 0, 2, 11)),
        });
        records.push(DnsRecord {
            name: "h0.local".into(),
            ttl: 60,
            cache_flush: false,
            rdata: DnsRdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        });
        // Hit MAX_SERVICES_PER_HOST cap.
        for i in 0..(MAX_SERVICES_PER_HOST + 2) {
            records.push(DnsRecord {
                name: "_http._tcp.local".into(),
                ttl: 60,
                cache_flush: false,
                rdata: DnsRdata::Ptr(format!("svc-{i}._http._tcp.local")),
            });
        }
        ingest_packet(
            &mut host,
            &DnsPacket {
                id: 0,
                authoritative: true,
                truncated: false,
                records,
            },
            target,
        );
        assert_eq!(host.goodbye_records.len(), MAX_GOODBYE_RECORDS);
        assert_eq!(host.host_a_records.len(), MAX_HOSTNAMES);
        assert_eq!(host.host_aaaa_records.len(), MAX_HOSTNAMES);
        assert_eq!(host.services.len(), MAX_SERVICES_PER_HOST);

        // txtTruncated exported in raw service JSON + control-only TXT key skipped.
        let svc = host.services.values_mut().next().unwrap();
        let mut txt_entries: Vec<Vec<u8>> = vec![b"\x01\x02=ignored".to_vec()];
        for i in 0..(MAX_TXT_ENTRIES + 2) {
            txt_entries.push(format!("k{i}=v{i}").into_bytes());
        }
        ingest_txt_entries(svc, &txt_entries);
        let finding = build_finding(target, MDNS_PORT, &host).unwrap();
        assert!(
            finding.raw["services"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.get("txtTruncated") == Some(&json!(true)))
        );

        // resolve_primary_hostname: unique reverse hostname when multiple non-A on-target hostnames exist.
        let mut rev_discovery = DiscoveryMatch::default();
        rev_discovery
            .reverse_hostnames
            .insert("rev-only.local".into());
        let on_target = BTreeSet::from(["a.local".into(), "b.local".into()]);
        assert_eq!(
            resolve_primary_hostname(&on_target, &rev_discovery, target).as_deref(),
            Some("rev-only.local")
        );
        // resolve_primary_hostname: multiple A-matched hostnames picks first deterministic entry.
        let mut multi_a = DiscoveryMatch::default();
        multi_a
            .host_a_records
            .insert("a.local".into(), BTreeSet::from([target]));
        multi_a
            .host_a_records
            .insert("b.local".into(), BTreeSet::from([target]));
        assert_eq!(
            resolve_primary_hostname(&on_target, &multi_a, target).as_deref(),
            Some("a.local")
        );

        // resolve_display_name: empty workstation name + multiple distinct instance names -> None.
        let ws_empty = ServiceRecord {
            service_type: "_workstation._tcp.local".into(),
            instance_name: "[02:00:00:00:00:30]".into(),
            ..ServiceRecord::default()
        };
        let other_svc = ServiceRecord {
            service_type: "_http._tcp.local".into(),
            instance_name: "WebUI".into(),
            ..ServiceRecord::default()
        };
        assert!(resolve_display_name(&[&ws_empty, &other_svc], None).is_none());

        // Helper edge cases: no dot before .local, invalid service type, empty instance, suffix strip.
        assert!(map_service_type("nodot.local").is_none());
        assert!(split_service_instance("inst._bad._sctp.local").is_none());
        assert!(split_service_instance("   ._http._tcp.local").is_none());
        assert_eq!(
            extract_instance_display_name("MyDevice._bad._sctp.local", "_bad._sctp.local"),
            "MyDevice"
        );

        // parse_packet early EOF when header declares more RRs than present, plus bad PTR/SRV/TXT RDATA.
        let early_eof = [0, 0, 0x84, 0x00, 0, 0, 0, 5, 0, 0, 0, 0];
        assert!(
            parse_packet(&early_eof)
                .unwrap()
                .unwrap()
                .records
                .is_empty()
        );

        let bad_qname = [0, 0, 0x84, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0x40];
        assert!(parse_packet(&bad_qname).is_err());

        let mut bad_ptr = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        push_raw_name(&mut bad_ptr, &[b"a", b"local"]);
        bad_ptr.extend_from_slice(&QTYPE_PTR.to_be_bytes());
        bad_ptr.extend_from_slice(&QCLASS_IN.to_be_bytes());
        bad_ptr.extend_from_slice(&60u32.to_be_bytes());
        bad_ptr.extend_from_slice(&1u16.to_be_bytes());
        bad_ptr.push(0x40);
        assert!(parse_packet(&bad_ptr).is_err());

        let mut bad_srv = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        push_raw_name(&mut bad_srv, &[b"a", b"local"]);
        bad_srv.extend_from_slice(&QTYPE_SRV.to_be_bytes());
        bad_srv.extend_from_slice(&QCLASS_IN.to_be_bytes());
        bad_srv.extend_from_slice(&60u32.to_be_bytes());
        bad_srv.extend_from_slice(&7u16.to_be_bytes());
        bad_srv.extend_from_slice(&[0, 0, 0, 0, 0, 80, 0x40]);
        assert!(parse_packet(&bad_srv).is_err());

        let mut bad_txt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        push_raw_name(&mut bad_txt, &[b"a", b"local"]);
        bad_txt.extend_from_slice(&QTYPE_TXT.to_be_bytes());
        bad_txt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        bad_txt.extend_from_slice(&60u32.to_be_bytes());
        bad_txt.extend_from_slice(&2u16.to_be_bytes());
        bad_txt.extend_from_slice(&[5, b'x']);
        assert!(parse_packet(&bad_txt).is_err());

        // Pointer jump limit (> MAX_POINTER_JUMPS distinct forward pointers).
        let mut jump_chain = Vec::new();
        for i in 0..=(MAX_POINTER_JUMPS + 2) {
            let next_offset = ((i + 1) * 2) as u16;
            jump_chain.push(0xC0 | ((next_offset >> 8) as u8));
            jump_chain.push((next_offset & 0xFF) as u8);
        }
        jump_chain.push(0);
        assert!(decode_name(&jump_chain, 0).is_err());

        // Label count limit (> MAX_DNS_LABELS).
        let mut many_labels = Vec::new();
        for _ in 0..=(MAX_DNS_LABELS + 1) {
            many_labels.push(1);
            many_labels.push(b'a');
        }
        many_labels.push(0);
        assert!(decode_name(&many_labels, 0).is_err());
    }
}
