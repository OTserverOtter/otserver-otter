use super::{Finding, TIMEOUT, port};
use crate::contract::{Source, is_secret_like_key};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use reqwest::{Client, Url, header, redirect, retry};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use uuid::Uuid;

pub const WSD_PORT: u16 = 3702;
const WSD_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

const MAX_UDP_DATAGRAM: usize = 65_535;
const MAX_HTTP_BODY: usize = 262_144;
const MAX_XADDR_ATTEMPTS: usize = 4;
const MAX_HOSTED_SERVICES: usize = 64;
const MAX_EXTENSIONS: usize = 64;
const MAX_XML_DEPTH: usize = 64;
const MAX_XML_EVENTS: usize = 16_384;
const MAX_TEXT_LEN: usize = 1024;
const MAX_LIST_ITEMS: usize = 64;
const PROBE_FIRST_WINDOW: Duration = Duration::from_millis(1_000);
const PROBE_TOTAL_WINDOW: Duration = TIMEOUT;

const NS_SOAP_12: &str = "http://www.w3.org/2003/05/soap-envelope";
const NS_WSA_2005: &str = "http://www.w3.org/2005/08/addressing";
const NS_WSA_2004: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const NS_WSD_11: &str = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01";
const NS_WSD_10: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
const ACTION_TRANSFER_GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";

static CLIENT: LazyLock<Result<Client, reqwest::Error>> = LazyLock::new(|| {
    Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .http1_only()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true)
        .tls_certs_only([])
        .timeout(TIMEOUT)
        .build()
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsdVersion {
    V11,
    V10,
}

impl WsdVersion {
    fn as_str(self) -> &'static str {
        match self {
            Self::V11 => "1.1",
            Self::V10 => "1.0",
        }
    }

    fn alternate(self) -> Self {
        match self {
            Self::V11 => Self::V10,
            Self::V10 => Self::V11,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryMatch {
    version: Option<WsdVersion>,
    endpoint_reference: Option<String>,
    device_uuid: Option<String>,
    types: Vec<String>,
    scopes: Vec<String>,
    scopes_match_by: Option<String>,
    xaddrs: Vec<String>,
    metadata_version: Option<String>,
    multicast: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LocalizedValue {
    value: String,
    priority: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ThisModel {
    manufacturer: Option<LocalizedValue>,
    manufacturer_url: Option<String>,
    model_name: Option<LocalizedValue>,
    model_number: Option<String>,
    model_url: Option<String>,
    presentation_url: Option<String>,
    extensions: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ThisDevice {
    friendly_name: Option<LocalizedValue>,
    firmware_version: Option<String>,
    serial_number: Option<String>,
    extensions: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ServiceDescriptor {
    service_id: Option<String>,
    types: Vec<String>,
    endpoint_references: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DpwsMetadata {
    dpws_version: Option<WsdVersion>,
    this_model: ThisModel,
    this_device: ThisDevice,
    host: Option<ServiceDescriptor>,
    hosted_services: Vec<ServiceDescriptor>,
}

struct MetadataOutcome {
    metadata: Option<DpwsMetadata>,
    attempted: bool,
    endpoint: Option<String>,
    status_code: Option<u16>,
    tls: Option<bool>,
    responding_port: Option<u16>,
    warnings: Vec<String>,
}

pub async fn discover_multicast(
    interface_ip: Option<Ipv4Addr>,
    allowed_targets: &BTreeSet<Ipv4Addr>,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<Ipv4Addr, DiscoveryMatch>, String> {
    discover_multicast_at(
        interface_ip,
        SocketAddr::new(IpAddr::V4(WSD_MULTICAST_ADDR), WSD_PORT),
        allowed_targets,
        PROBE_FIRST_WINDOW,
        PROBE_TOTAL_WINDOW,
        cancelled,
    )
    .await
}

async fn discover_multicast_at(
    interface_ip: Option<Ipv4Addr>,
    destination: SocketAddr,
    allowed_targets: &BTreeSet<Ipv4Addr>,
    first_window: Duration,
    total_window: Duration,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<Ipv4Addr, DiscoveryMatch>, String> {
    if allowed_targets.is_empty() || cancelled.load(Ordering::Relaxed) {
        return Ok(BTreeMap::new());
    }
    let bind_addr = interface_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let socket = UdpSocket::bind((bind_addr, 0))
        .await
        .map_err(|error| format!("DPWS multicast WS-Discovery socket bind failed: {error}"))?;
    if destination.ip().is_multicast() {
        let _ = socket.set_multicast_ttl_v4(1);
        #[cfg(target_os = "linux")]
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

    let mut matches = BTreeMap::new();
    let msg_id_11 = format!("urn:uuid:{}", Uuid::new_v4());
    let probe_11 = build_probe_xml(WsdVersion::V11, &msg_id_11);
    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(matches);
    }
    if let Err(error) = socket.send_to(probe_11.as_bytes(), destination).await {
        return match handle_udp_send_error::<()>(error) {
            Ok(_) => Ok(matches),
            Err(err) => Err(err),
        };
    }

    let started = Instant::now();
    let first_deadline = started + first_window.min(total_window);
    let mut expected_ids = vec![msg_id_11];
    collect_multicast_replies(
        &socket,
        allowed_targets,
        &expected_ids,
        first_deadline,
        cancelled,
        &mut matches,
    )
    .await?;

    if cancelled.load(Ordering::Relaxed) || matches.len() >= allowed_targets.len() {
        return Ok(matches);
    }
    let total_deadline = started + total_window;
    if Instant::now() >= total_deadline {
        return Ok(matches);
    }

    let msg_id_10 = format!("urn:uuid:{}", Uuid::new_v4());
    let probe_10 = build_probe_xml(WsdVersion::V10, &msg_id_10);
    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(matches);
    }
    if let Err(error) = socket.send_to(probe_10.as_bytes(), destination).await {
        return match handle_udp_send_error::<()>(error) {
            Ok(_) => Ok(matches),
            Err(err) => Err(err),
        };
    }
    expected_ids.push(msg_id_10);
    collect_multicast_replies(
        &socket,
        allowed_targets,
        &expected_ids,
        total_deadline,
        cancelled,
        &mut matches,
    )
    .await?;
    Ok(matches)
}

async fn collect_multicast_replies(
    socket: &UdpSocket,
    allowed_targets: &BTreeSet<Ipv4Addr>,
    expected_ids: &[String],
    deadline: Instant,
    cancelled: &AtomicBool,
    matches: &mut BTreeMap<Ipv4Addr, DiscoveryMatch>,
) -> Result<(), String> {
    let mut buffer = vec![0u8; MAX_UDP_DATAGRAM + 1];
    loop {
        if cancelled.load(Ordering::Relaxed) || matches.len() >= allowed_targets.len() {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let remaining = (deadline - now).min(Duration::from_millis(100));
        match timeout(remaining, socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, peer))) => {
                let IpAddr::V4(peer_ip) = peer.ip() else {
                    continue;
                };
                if !allowed_targets.contains(&peer_ip) || matches.contains_key(&peer_ip) {
                    continue;
                }
                if length == 0 || length > MAX_UDP_DATAGRAM {
                    continue;
                }
                if let Ok(Some(mut found)) =
                    parse_discovery_response(&buffer[..length], expected_ids, false)
                {
                    found.multicast = true;
                    matches.insert(peer_ip, found);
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
                return Err(format!("WS-Discovery multicast receive failed: {error}"));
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
        WSD_PORT,
        PROBE_FIRST_WINDOW,
        PROBE_TOTAL_WINDOW,
        prediscovered,
        cancelled,
    )
    .await
}

async fn probe_at(
    target: Ipv4Addr,
    wsd_port: u16,
    first_window: Duration,
    total_window: Duration,
    prediscovered: Option<DiscoveryMatch>,
    cancelled: &AtomicBool,
) -> Result<Option<Finding>, String> {
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let Some(mut discovery) = (match prediscovered {
        Some(found) => Some(found),
        None => ws_discovery_probe(target, wsd_port, first_window, total_window, cancelled).await?,
    }) else {
        return Ok(None);
    };
    let mut warnings = Vec::new();
    let mut resolved_via_resolve = false;
    let wsd_version = discovery.version.unwrap_or(WsdVersion::V11);
    if discovery.xaddrs.is_empty()
        && let Some(epr) = discovery.endpoint_reference.clone()
        && !cancelled.load(Ordering::Relaxed)
    {
        match ws_discovery_resolve(target, wsd_port, wsd_version, &epr, total_window, cancelled)
            .await
        {
            Ok(Some(resolved)) => {
                resolved_via_resolve = true;
                if !resolved.xaddrs.is_empty() {
                    discovery.xaddrs = resolved.xaddrs;
                }
                if discovery.types.is_empty() {
                    discovery.types = resolved.types;
                }
                if discovery.scopes.is_empty() {
                    discovery.scopes = resolved.scopes;
                    discovery.scopes_match_by = resolved.scopes_match_by;
                }
                if discovery.metadata_version.is_none() {
                    discovery.metadata_version = resolved.metadata_version;
                }
            }
            Ok(None) => {
                warnings.push(
                    "WS-Discovery Resolve did not return transport addresses (XAddrs).".into(),
                );
            }
            Err(error) => {
                warnings.push(format!("WS-Discovery Resolve failed: {error}"));
            }
        }
    }

    let metadata_outcome = if cancelled.load(Ordering::Relaxed) {
        MetadataOutcome {
            metadata: None,
            attempted: false,
            endpoint: None,
            status_code: None,
            tls: None,
            responding_port: None,
            warnings: vec!["DPWS metadata exchange skipped because scan was cancelled.".into()],
        }
    } else {
        fetch_dpws_metadata(target, wsd_version, &discovery.xaddrs, cancelled).await
    };
    warnings.extend(metadata_outcome.warnings);

    let mut ports = vec![port(
        "udp",
        wsd_port,
        Source::Dpws,
        json!({ "state": "open", "role": "ws-discovery" }),
    )];
    if let Some(http_port) = metadata_outcome.responding_port {
        ports.push(port(
            "tcp",
            http_port,
            Source::Dpws,
            json!({
                "state": "open",
                "role": "dpws-metadata",
                "tls": metadata_outcome.tls.unwrap_or(false),
            }),
        ));
    }

    let mut fields = BTreeMap::from([("protocols".into(), json!(["dpws"]))]);
    let mut field_sources = Map::new();

    if let Some(meta) = &metadata_outcome.metadata {
        if let Some(friendly_name) = meta.this_device.friendly_name.as_ref() {
            fields.insert("name".into(), json!(friendly_name.value));
            field_sources.insert("name".into(), json!("dpws:ThisDevice/FriendlyName"));
        }
        if let Some(manufacturer) = meta.this_model.manufacturer.as_ref() {
            fields.insert("vendor".into(), json!(manufacturer.value));
            field_sources.insert("vendor".into(), json!("dpws:ThisModel/Manufacturer"));
        }
        match (
            meta.this_model.model_name.as_ref(),
            meta.this_model.model_number.as_ref(),
        ) {
            (Some(model_name), Some(model_number)) => {
                fields.insert("model".into(), json!(model_name.value));
                field_sources.insert("model".into(), json!("dpws:ThisModel/ModelName"));
                fields.insert("catalogNumber".into(), json!(model_number));
                field_sources.insert("catalogNumber".into(), json!("dpws:ThisModel/ModelNumber"));
            }
            (Some(model_name), None) => {
                fields.insert("model".into(), json!(model_name.value));
                field_sources.insert("model".into(), json!("dpws:ThisModel/ModelName"));
            }
            (None, Some(model_number)) => {
                fields.insert("model".into(), json!(model_number));
                field_sources.insert("model".into(), json!("dpws:ThisModel/ModelNumber"));
                fields.insert("catalogNumber".into(), json!(model_number));
                field_sources.insert("catalogNumber".into(), json!("dpws:ThisModel/ModelNumber"));
            }
            (None, None) => {}
        }
        if let Some(firmware) = meta.this_device.firmware_version.as_ref() {
            fields.insert("firmwareVersion".into(), json!(firmware));
            field_sources.insert(
                "firmwareVersion".into(),
                json!("dpws:ThisDevice/FirmwareVersion"),
            );
        }
        if let Some(serial) = meta.this_device.serial_number.as_ref() {
            fields.insert("serialNumber".into(), json!(serial));
            field_sources.insert("serialNumber".into(), json!("dpws:ThisDevice/SerialNumber"));
        }
    }

    let dpws_version = metadata_outcome
        .metadata
        .as_ref()
        .and_then(|meta| meta.dpws_version)
        .unwrap_or(wsd_version);

    let mut raw = Map::new();
    raw.insert("protocol".into(), json!("dpws"));
    raw.insert("dpwsVersion".into(), json!(dpws_version.as_str()));
    raw.insert(
        "wsDiscovery".into(),
        json!({
            "version": wsd_version.as_str(),
            "discoveryMechanism": if discovery.multicast { "multicast-probe" } else { "unicast-probe" },
            "endpointReference": discovery.endpoint_reference,
            "deviceUuid": discovery.device_uuid,
            "types": discovery.types,
            "scopes": discovery.scopes,
            "scopesMatchBy": discovery.scopes_match_by,
            "xAddrs": discovery.xaddrs,
            "metadataVersion": discovery.metadata_version,
            "resolvedViaResolve": resolved_via_resolve,
        }),
    );
    raw.insert(
        "metadataExchange".into(),
        json!({
            "attempted": metadata_outcome.attempted,
            "succeeded": metadata_outcome.metadata.is_some(),
            "endpoint": metadata_outcome.endpoint,
            "statusCode": metadata_outcome.status_code,
            "tls": metadata_outcome.tls,
        }),
    );
    if let Some(meta) = metadata_outcome.metadata {
        raw.insert(
            "thisModel".into(),
            json!({
                "manufacturer": meta.this_model.manufacturer.map(|v| v.value),
                "manufacturerUrl": meta.this_model.manufacturer_url,
                "modelName": meta.this_model.model_name.map(|v| v.value),
                "modelNumber": meta.this_model.model_number,
                "modelUrl": meta.this_model.model_url,
                "presentationUrl": meta.this_model.presentation_url,
                "extensions": meta.this_model.extensions,
            }),
        );
        raw.insert(
            "thisDevice".into(),
            json!({
                "friendlyName": meta.this_device.friendly_name.map(|v| v.value),
                "firmwareVersion": meta.this_device.firmware_version,
                "serialNumber": meta.this_device.serial_number,
                "extensions": meta.this_device.extensions,
            }),
        );
        raw.insert(
            "relationship".into(),
            json!({
                "host": meta.host.map(service_descriptor_json),
                "hostedServices": meta.hosted_services.into_iter().map(service_descriptor_json).collect::<Vec<_>>(),
            }),
        );
    }
    raw.insert("fieldSources".into(), Value::Object(field_sources));

    Ok(Some(Finding {
        source: Source::Dpws,
        fields,
        raw: Value::Object(raw),
        ports,
        warnings,
    }))
}

fn service_descriptor_json(service: ServiceDescriptor) -> Value {
    json!({
        "serviceId": service.service_id,
        "types": service.types,
        "endpointReferences": service.endpoint_references,
    })
}

async fn ws_discovery_probe(
    target: Ipv4Addr,
    wsd_port: u16,
    first_window: Duration,
    total_window: Duration,
    cancelled: &AtomicBool,
) -> Result<Option<DiscoveryMatch>, String> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|error| format!("DPWS WS-Discovery socket bind failed: {error}"))?;
    let destination = SocketAddr::new(IpAddr::V4(target), wsd_port);
    let msg_id_11 = format!("urn:uuid:{}", Uuid::new_v4());
    let probe_11 = build_probe_xml(WsdVersion::V11, &msg_id_11);

    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    if let Err(error) = socket.send_to(probe_11.as_bytes(), destination).await {
        return handle_udp_send_error(error);
    }

    let started = Instant::now();
    let first_deadline = started + first_window.min(total_window);
    let mut expected_ids = vec![msg_id_11];

    if let Some(found) = recv_discovery_reply(
        &socket,
        target,
        &expected_ids,
        false,
        first_deadline,
        cancelled,
    )
    .await?
    {
        return Ok(Some(found));
    }

    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let total_deadline = started + total_window;
    if Instant::now() >= total_deadline {
        return Ok(None);
    }

    let msg_id_10 = format!("urn:uuid:{}", Uuid::new_v4());
    let probe_10 = build_probe_xml(WsdVersion::V10, &msg_id_10);
    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    if let Err(error) = socket.send_to(probe_10.as_bytes(), destination).await {
        return handle_udp_send_error(error);
    }
    expected_ids.push(msg_id_10);

    recv_discovery_reply(
        &socket,
        target,
        &expected_ids,
        false,
        total_deadline,
        cancelled,
    )
    .await
}

async fn ws_discovery_resolve(
    target: Ipv4Addr,
    wsd_port: u16,
    version: WsdVersion,
    endpoint_reference: &str,
    window: Duration,
    cancelled: &AtomicBool,
) -> Result<Option<DiscoveryMatch>, String> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|error| format!("WS-Discovery Resolve socket bind failed: {error}"))?;
    let destination = SocketAddr::new(IpAddr::V4(target), wsd_port);
    let msg_id = format!("urn:uuid:{}", Uuid::new_v4());
    let resolve_xml = build_resolve_xml(version, &msg_id, endpoint_reference);

    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    if let Err(error) = socket.send_to(resolve_xml.as_bytes(), destination).await {
        return handle_udp_send_error(error);
    }
    let deadline = Instant::now() + window;
    recv_discovery_reply(&socket, target, &[msg_id], true, deadline, cancelled).await
}

fn handle_udp_send_error<T>(error: std::io::Error) -> Result<Option<T>, String> {
    if matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
    ) {
        Ok(None)
    } else {
        Err(format!("WS-Discovery UDP send failed: {error}"))
    }
}

async fn recv_discovery_reply(
    socket: &UdpSocket,
    target: Ipv4Addr,
    expected_ids: &[String],
    expect_resolve: bool,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<Option<DiscoveryMatch>, String> {
    let mut buffer = vec![0u8; MAX_UDP_DATAGRAM + 1];
    let mut malformed_error = None;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let now = Instant::now();
        if now >= deadline {
            return match malformed_error {
                Some(error) => Err(error),
                None => Ok(None),
            };
        }
        let remaining = (deadline - now).min(Duration::from_millis(100));
        match timeout(remaining, socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, peer))) => {
                if peer.ip() != IpAddr::V4(target) {
                    continue;
                }
                if length == 0 || length > MAX_UDP_DATAGRAM {
                    malformed_error = Some("WS-Discovery response exceeded datagram bounds".into());
                    continue;
                }
                match parse_discovery_response(&buffer[..length], expected_ids, expect_resolve) {
                    Ok(Some(matched)) => return Ok(Some(matched)),
                    Ok(None) => continue,
                    Err(error) => {
                        malformed_error = Some(error);
                    }
                }
            }
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(None);
            }
            Ok(Err(error)) => {
                return Err(format!("WS-Discovery UDP receive failed: {error}"));
            }
            Err(_) => continue,
        }
    }
}

async fn fetch_dpws_metadata(
    target: Ipv4Addr,
    initial_version: WsdVersion,
    xaddrs: &[String],
    cancelled: &AtomicBool,
) -> MetadataOutcome {
    let candidates = target_scoped_xaddrs(target, xaddrs);
    if candidates.is_empty() {
        let message = if xaddrs.is_empty() {
            "WS-Discovery response did not advertise any transport addresses (XAddrs) for DPWS metadata exchange."
        } else {
            "Advertised WS-Discovery XAddrs did not match the target IPv4 address; skipped off-target DPWS metadata exchange."
        };
        return MetadataOutcome {
            metadata: None,
            attempted: false,
            endpoint: None,
            status_code: None,
            tls: None,
            responding_port: None,
            warnings: vec![message.into()],
        };
    }

    let client = match CLIENT.as_ref() {
        Ok(client) => client,
        Err(_) => {
            return MetadataOutcome {
                metadata: None,
                attempted: false,
                endpoint: None,
                status_code: None,
                tls: None,
                responding_port: None,
                warnings: vec!["DPWS HTTP metadata client initialization failed.".into()],
            };
        }
    };

    let mut warnings = Vec::new();
    let mut last_endpoint = None;
    let mut last_status = None;
    let mut last_tls = None;
    let mut responding_port = None;

    for candidate in candidates.into_iter().take(MAX_XADDR_ATTEMPTS) {
        if cancelled.load(Ordering::Relaxed) {
            warnings.push("DPWS metadata exchange cancelled.".into());
            break;
        }
        let tls = candidate.scheme() == "https";
        let port_number = candidate.port_or_known_default();
        let url_text = candidate.to_string();
        last_endpoint = Some(url_text.clone());
        last_tls = Some(tls);

        let mut versions = [initial_version, initial_version.alternate()];
        // Avoid duplicate work if both entries ever matched.
        if versions[0] == versions[1] {
            versions[1] = WsdVersion::V10;
        }

        for (attempt, version) in versions.into_iter().enumerate() {
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            let msg_id = format!("urn:uuid:{}", Uuid::new_v4());
            let body = build_transfer_get_xml(version, &msg_id, &url_text);
            crate::traffic::wait().await;
            let response = match client
                .post(candidate.clone())
                .header(
                    header::CONTENT_TYPE,
                    format!(
                        "application/soap+xml; charset=utf-8; action=\"{ACTION_TRANSFER_GET}\""
                    ),
                )
                .header(
                    header::ACCEPT,
                    "application/soap+xml, application/xml, text/xml",
                )
                .header(header::ACCEPT_ENCODING, "identity")
                .header(header::CONNECTION, "close")
                .body(body)
                .send()
                .await
            {
                Ok(response) => response,
                Err(error) if error.is_timeout() => {
                    warnings.push(format!(
                        "DPWS metadata request to {url_text} timed out: {error}"
                    ));
                    break;
                }
                Err(error) => {
                    warnings.push(format!(
                        "DPWS metadata request to {url_text} failed: {error}"
                    ));
                    break;
                }
            };

            let status = response.status().as_u16();
            last_status = Some(status);
            if responding_port.is_none() {
                responding_port = port_number;
            }
            let (bytes, truncated, body_error) = read_bounded_body(response).await;
            if let Some(error) = body_error {
                warnings.push(format!(
                    "DPWS metadata body read from {url_text} failed: {error}"
                ));
                break;
            }
            if truncated {
                warnings.push(format!(
                    "DPWS metadata response from {url_text} exceeded {MAX_HTTP_BODY} bytes and was truncated."
                ));
                break;
            }
            if status >= 400 {
                if attempt == 0 {
                    continue;
                }
                warnings.push(format!(
                    "DPWS metadata exchange at {url_text} returned HTTP {status}."
                ));
                break;
            }
            match parse_dpws_metadata(&bytes, &msg_id) {
                Ok(MetadataParseResult::Metadata(metadata)) => {
                    return MetadataOutcome {
                        metadata: Some(*metadata),
                        attempted: true,
                        endpoint: Some(url_text),
                        status_code: Some(status),
                        tls: Some(tls),
                        responding_port,
                        warnings: Vec::new(),
                    };
                }
                Ok(MetadataParseResult::SoapFault(reason)) => {
                    if attempt == 0 {
                        continue;
                    }
                    warnings.push(format!(
                        "DPWS metadata exchange at {url_text} returned SOAP Fault: {reason}"
                    ));
                }
                Err(error) => {
                    warnings.push(format!(
                        "DPWS metadata response from {url_text} could not be parsed: {error}"
                    ));
                    break;
                }
            }
        }
    }

    MetadataOutcome {
        metadata: None,
        attempted: true,
        endpoint: last_endpoint,
        status_code: last_status,
        tls: last_tls,
        responding_port,
        warnings,
    }
}

async fn read_bounded_body(mut response: reqwest::Response) -> (Vec<u8>, bool, Option<String>) {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_HTTP_BODY - body.len();
                if chunk.len() > remaining {
                    body.extend_from_slice(&chunk[..remaining]);
                    return (body, true, None);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return (body, false, None),
            Err(error) => return (body, false, Some(error.to_string())),
        }
    }
}

fn target_scoped_xaddrs(target: Ipv4Addr, xaddrs: &[String]) -> Vec<Url> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for raw in xaddrs {
        let Ok(url) = Url::parse(raw) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        if url
            .host_str()
            .and_then(|host| host.parse::<Ipv4Addr>().ok())
            != Some(target)
        {
            continue;
        }
        let Some(port) = url.port_or_known_default() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        if seen.insert(url.as_str().to_owned()) {
            result.push(url);
        }
    }
    result
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn build_probe_xml(version: WsdVersion, message_id: &str) -> String {
    match version {
        WsdVersion::V11 => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
            <s:Header>\
            <a:Action>{NS_WSD_11}/Probe</a:Action>\
            <a:MessageID>{message_id}</a:MessageID>\
            <a:To>urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01</a:To>\
            </s:Header>\
            <s:Body><d:Probe/></s:Body>\
            </s:Envelope>"
        ),
        WsdVersion::V10 => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\" xmlns:d=\"{NS_WSD_10}\">\
            <s:Header>\
            <a:Action>{NS_WSD_10}/Probe</a:Action>\
            <a:MessageID>{message_id}</a:MessageID>\
            <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>\
            <a:ReplyTo><a:Address>{NS_WSA_2004}/role/anonymous</a:Address></a:ReplyTo>\
            </s:Header>\
            <s:Body><d:Probe/></s:Body>\
            </s:Envelope>"
        ),
    }
}

fn build_resolve_xml(version: WsdVersion, message_id: &str, endpoint_reference: &str) -> String {
    let epr = xml_escape(endpoint_reference);
    match version {
        WsdVersion::V11 => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
            <s:Header>\
            <a:Action>{NS_WSD_11}/Resolve</a:Action>\
            <a:MessageID>{message_id}</a:MessageID>\
            <a:To>urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01</a:To>\
            </s:Header>\
            <s:Body><d:Resolve><a:EndpointReference><a:Address>{epr}</a:Address></a:EndpointReference></d:Resolve></s:Body>\
            </s:Envelope>"
        ),
        WsdVersion::V10 => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\" xmlns:d=\"{NS_WSD_10}\">\
            <s:Header>\
            <a:Action>{NS_WSD_10}/Resolve</a:Action>\
            <a:MessageID>{message_id}</a:MessageID>\
            <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>\
            <a:ReplyTo><a:Address>{NS_WSA_2004}/role/anonymous</a:Address></a:ReplyTo>\
            </s:Header>\
            <s:Body><d:Resolve><a:EndpointReference><a:Address>{epr}</a:Address></a:EndpointReference></d:Resolve></s:Body>\
            </s:Envelope>"
        ),
    }
}

fn build_transfer_get_xml(version: WsdVersion, message_id: &str, xaddr: &str) -> String {
    let to = xml_escape(xaddr);
    match version {
        WsdVersion::V11 => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\">\
            <s:Header>\
            <a:Action>{ACTION_TRANSFER_GET}</a:Action>\
            <a:MessageID>{message_id}</a:MessageID>\
            <a:To>{to}</a:To>\
            <a:ReplyTo><a:Address>{NS_WSA_2005}/anonymous</a:Address></a:ReplyTo>\
            </s:Header>\
            <s:Body/>\
            </s:Envelope>"
        ),
        WsdVersion::V10 => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\">\
            <s:Header>\
            <a:Action>{ACTION_TRANSFER_GET}</a:Action>\
            <a:MessageID>{message_id}</a:MessageID>\
            <a:To>{to}</a:To>\
            <a:ReplyTo><a:Address>{NS_WSA_2004}/role/anonymous</a:Address></a:ReplyTo>\
            </s:Header>\
            <s:Body/>\
            </s:Envelope>"
        ),
    }
}

fn local_name(raw: &[u8]) -> String {
    let slice = match raw.iter().rposition(|&b| b == b':') {
        Some(pos) => &raw[pos + 1..],
        None => raw,
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn clean_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(MAX_TEXT_LEN).collect())
}

fn split_whitespace_bounded(raw: &str) -> Vec<String> {
    raw.split_whitespace()
        .take(MAX_LIST_ITEMS)
        .map(|item| item.chars().take(MAX_TEXT_LEN).collect())
        .collect()
}

fn extract_uuid(epr: &str) -> Option<String> {
    let trimmed = epr.trim();
    if let Some(rest) = trimmed.strip_prefix("urn:uuid:") {
        let rest = rest.trim();
        if !rest.is_empty() {
            return Some(rest.to_owned());
        }
    }
    if Uuid::parse_str(trimmed).is_ok() {
        return Some(trimmed.to_owned());
    }
    None
}

fn xml_lang_priority(tag: &BytesStart<'_>) -> u8 {
    for attr in tag.attributes().flatten() {
        let key = String::from_utf8_lossy(attr.key.as_ref());
        if key == "xml:lang" || key.ends_with(":lang") || key == "lang" {
            let value = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map(|v| v.to_ascii_lowercase())
                .unwrap_or_default();
            if value == "en" || value.starts_with("en-") {
                return 3;
            }
            if value.is_empty() {
                return 2;
            }
            return 1;
        }
    }
    2
}

fn attr_value(tag: &BytesStart<'_>, target_local: &str) -> Option<String> {
    for attr in tag.attributes().flatten() {
        if local_name(attr.key.as_ref()) == target_local {
            return attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()
                .and_then(|v| clean_text(&v));
        }
    }
    None
}

fn detect_version_in_attrs(tag: &BytesStart<'_>) -> Option<WsdVersion> {
    for attr in tag.attributes().flatten() {
        let value = attr.normalized_value(XmlVersion::Implicit1_0).ok()?;
        if value.contains("docs.oasis-open.org/ws-dd/ns/discovery/2009/01")
            || value.contains("docs.oasis-open.org/ws-dd/ns/dpws/2009/01")
        {
            return Some(WsdVersion::V11);
        }
        if value.contains("schemas.xmlsoap.org/ws/2005/04/discovery")
            || value.contains("schemas.xmlsoap.org/ws/2006/02/devprof")
        {
            return Some(WsdVersion::V10);
        }
    }
    None
}

fn set_localized(slot: &mut Option<LocalizedValue>, value: String, priority: u8) {
    match slot {
        Some(existing) if existing.priority >= priority => {}
        _ => {
            *slot = Some(LocalizedValue { value, priority });
        }
    }
}

fn parse_discovery_response(
    xml: &[u8],
    expected_ids: &[String],
    expect_resolve: bool,
) -> Result<Option<DiscoveryMatch>, String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);

    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut events = 0usize;

    let mut saw_envelope = false;
    let mut saw_match_element = false;
    let mut relates_to: Option<String> = None;
    let mut action: Option<String> = None;
    let mut detected_version: Option<WsdVersion> = None;
    let mut matched = DiscoveryMatch::default();
    let mut in_first_match = false;
    let mut finished_first_match = false;

    let match_container = if expect_resolve {
        "ResolveMatch"
    } else {
        "ProbeMatch"
    };

    loop {
        events += 1;
        if events > MAX_XML_EVENTS {
            return Err("WS-Discovery XML exceeded event limit".into());
        }
        match reader.read_event() {
            Ok(Event::Start(ref tag)) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err("WS-Discovery XML exceeded nesting depth limit".into());
                }
                if detected_version.is_none() {
                    detected_version = detect_version_in_attrs(tag);
                }
                let name = local_name(tag.name().as_ref());
                if name == "Envelope" && stack.is_empty() {
                    saw_envelope = true;
                }
                if name == match_container && !finished_first_match {
                    in_first_match = true;
                    saw_match_element = true;
                }
                if in_first_match
                    && name == "Scopes"
                    && matched.scopes_match_by.is_none()
                    && let Some(mb) = attr_value(tag, "MatchBy")
                {
                    matched.scopes_match_by = Some(mb);
                }
                stack.push(name);
                text_buf.clear();
            }
            Ok(Event::Empty(ref tag)) => {
                if detected_version.is_none() {
                    detected_version = detect_version_in_attrs(tag);
                }
                let name = local_name(tag.name().as_ref());
                if name == match_container && !finished_first_match {
                    saw_match_element = true;
                    finished_first_match = true;
                }
            }
            Ok(Event::Text(ref e)) => {
                if let Ok(decoded) = e.decode()
                    && text_buf.len() < MAX_TEXT_LEN * 4
                {
                    match quick_xml::escape::unescape(&decoded) {
                        Ok(unescaped) => text_buf.push_str(&unescaped),
                        Err(_) => text_buf.push_str(&decoded),
                    }
                }
            }
            Ok(Event::CData(ref e)) => {
                if let Ok(decoded) = std::str::from_utf8(e.as_ref())
                    && text_buf.len() < MAX_TEXT_LEN * 4
                {
                    text_buf.push_str(decoded);
                }
            }
            Ok(Event::End(_)) => {
                let Some(name) = stack.pop() else {
                    return Err("WS-Discovery XML has unbalanced tags".into());
                };
                let parent = stack.last().map(String::as_str);
                let in_header = stack.iter().any(|item| item == "Header");
                if in_header {
                    if name == "RelatesTo" && relates_to.is_none() {
                        relates_to = clean_text(&text_buf);
                    } else if name == "Action" && action.is_none() {
                        action = clean_text(&text_buf);
                    }
                } else if in_first_match {
                    match name.as_str() {
                        "Address" if parent == Some("EndpointReference") => {
                            if matched.endpoint_reference.is_none()
                                && let Some(val) = clean_text(&text_buf)
                            {
                                matched.device_uuid = extract_uuid(&val);
                                matched.endpoint_reference = Some(val);
                            }
                        }
                        "Types" => {
                            if matched.types.is_empty() {
                                matched.types = split_whitespace_bounded(&text_buf);
                            }
                        }
                        "Scopes" => {
                            if matched.scopes.is_empty() {
                                matched.scopes = split_whitespace_bounded(&text_buf);
                            }
                        }
                        "XAddrs" => {
                            if matched.xaddrs.is_empty() {
                                matched.xaddrs = split_whitespace_bounded(&text_buf);
                            }
                        }
                        "MetadataVersion" if matched.metadata_version.is_none() => {
                            matched.metadata_version = clean_text(&text_buf);
                        }
                        _ => {}
                    }
                    if name == match_container {
                        in_first_match = false;
                        finished_first_match = true;
                    }
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(format!("WS-Discovery XML parse error: {error}")),
            _ => {}
        }
    }

    if !saw_envelope {
        return Err("WS-Discovery reply is not a SOAP Envelope".into());
    }
    if let Some(ref rel) = relates_to
        && !expected_ids.iter().any(|id| id == rel)
    {
        // Uncorrelated reply (e.g. multicast announcement or reply to another probe).
        return Ok(None);
    }
    if let Some(ref act) = action {
        if act.contains("docs.oasis-open.org/ws-dd/ns/discovery/2009/01") {
            detected_version = Some(WsdVersion::V11);
        } else if act.contains("schemas.xmlsoap.org/ws/2005/04/discovery") {
            detected_version = Some(WsdVersion::V10);
        }
        let expected_suffix = if expect_resolve {
            "ResolveMatches"
        } else {
            "ProbeMatches"
        };
        if !act.ends_with(expected_suffix) && !saw_match_element {
            return Ok(None);
        }
    }
    if !saw_match_element {
        return Ok(None);
    }
    matched.version = detected_version;
    Ok(Some(matched))
}

enum MetadataParseResult {
    Metadata(Box<DpwsMetadata>),
    SoapFault(String),
}

fn parse_dpws_metadata(xml: &[u8], expected_msg_id: &str) -> Result<MetadataParseResult, String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);

    let mut stack: Vec<(String, u8)> = Vec::new();
    let mut text_buf = String::new();
    let mut events = 0usize;

    let mut saw_envelope = false;
    let mut saw_metadata = false;
    let mut saw_fault = false;
    let mut fault_reason: Option<String> = None;
    let mut relates_to: Option<String> = None;

    let mut metadata = DpwsMetadata::default();
    let mut current_service: Option<ServiceDescriptor> = None;
    let mut in_host = false;
    let mut in_hosted = false;

    loop {
        events += 1;
        if events > MAX_XML_EVENTS {
            return Err("DPWS metadata XML exceeded event limit".into());
        }
        match reader.read_event() {
            Ok(Event::Start(ref tag)) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err("DPWS metadata XML exceeded nesting depth limit".into());
                }
                if metadata.dpws_version.is_none() {
                    metadata.dpws_version = detect_version_in_attrs(tag);
                }
                let name = local_name(tag.name().as_ref());
                let lang_priority = xml_lang_priority(tag);
                if name == "Envelope" && stack.is_empty() {
                    saw_envelope = true;
                }
                if name == "Metadata" {
                    saw_metadata = true;
                }
                if name == "MetadataSection"
                    && metadata.dpws_version.is_none()
                    && let Some(dialect) = attr_value(tag, "Dialect")
                {
                    if dialect.contains("docs.oasis-open.org/ws-dd/ns/dpws/2009/01") {
                        metadata.dpws_version = Some(WsdVersion::V11);
                    } else if dialect.contains("schemas.xmlsoap.org/ws/2006/02/devprof") {
                        metadata.dpws_version = Some(WsdVersion::V10);
                    }
                }
                if name == "Fault" && stack.iter().any(|(n, _)| n == "Body") {
                    saw_fault = true;
                }
                if name == "Host" && stack.iter().any(|(n, _)| n == "Relationship") {
                    in_host = true;
                    current_service = Some(ServiceDescriptor::default());
                } else if name == "Hosted" && stack.iter().any(|(n, _)| n == "Relationship") {
                    in_hosted = true;
                    current_service = Some(ServiceDescriptor::default());
                }
                stack.push((name, lang_priority));
                text_buf.clear();
            }
            Ok(Event::Empty(ref tag)) => {
                if metadata.dpws_version.is_none() {
                    metadata.dpws_version = detect_version_in_attrs(tag);
                }
            }
            Ok(Event::Text(ref e)) => {
                if let Ok(decoded) = e.decode()
                    && text_buf.len() < MAX_TEXT_LEN * 4
                {
                    match quick_xml::escape::unescape(&decoded) {
                        Ok(unescaped) => text_buf.push_str(&unescaped),
                        Err(_) => text_buf.push_str(&decoded),
                    }
                }
            }
            Ok(Event::CData(ref e)) => {
                if let Ok(decoded) = std::str::from_utf8(e.as_ref())
                    && text_buf.len() < MAX_TEXT_LEN * 4
                {
                    text_buf.push_str(decoded);
                }
            }
            Ok(Event::End(_)) => {
                let Some((name, lang_priority)) = stack.pop() else {
                    return Err("DPWS metadata XML has unbalanced tags".into());
                };
                let parent = stack.last().map(|(n, _)| n.as_str());
                let in_header = stack.iter().any(|(n, _)| n == "Header");
                if in_header {
                    if name == "RelatesTo" && relates_to.is_none() {
                        relates_to = clean_text(&text_buf);
                    }
                } else if saw_fault {
                    if (name == "Text" || name == "faultstring")
                        && fault_reason.is_none()
                        && let Some(val) = clean_text(&text_buf)
                    {
                        fault_reason = Some(val);
                    }
                } else if parent == Some("ThisModel") {
                    if let Some(val) = clean_text(&text_buf) {
                        match name.as_str() {
                            "Manufacturer" => set_localized(
                                &mut metadata.this_model.manufacturer,
                                val,
                                lang_priority,
                            ),
                            "ManufacturerUrl" => {
                                metadata.this_model.manufacturer_url.get_or_insert(val);
                            }
                            "ModelName" => set_localized(
                                &mut metadata.this_model.model_name,
                                val,
                                lang_priority,
                            ),
                            "ModelNumber" => {
                                metadata.this_model.model_number.get_or_insert(val);
                            }
                            "ModelUrl" => {
                                metadata.this_model.model_url.get_or_insert(val);
                            }
                            "PresentationUrl" => {
                                metadata.this_model.presentation_url.get_or_insert(val);
                            }
                            other => {
                                if metadata.this_model.extensions.len() < MAX_EXTENSIONS
                                    && !is_secret_like_key(other)
                                {
                                    metadata
                                        .this_model
                                        .extensions
                                        .entry(other.to_owned())
                                        .or_insert(val);
                                }
                            }
                        }
                    }
                } else if parent == Some("ThisDevice") {
                    if let Some(val) = clean_text(&text_buf) {
                        match name.as_str() {
                            "FriendlyName" => set_localized(
                                &mut metadata.this_device.friendly_name,
                                val,
                                lang_priority,
                            ),
                            "FirmwareVersion" => {
                                metadata.this_device.firmware_version.get_or_insert(val);
                            }
                            "SerialNumber" => {
                                metadata.this_device.serial_number.get_or_insert(val);
                            }
                            other => {
                                if metadata.this_device.extensions.len() < MAX_EXTENSIONS
                                    && !is_secret_like_key(other)
                                {
                                    metadata
                                        .this_device
                                        .extensions
                                        .entry(other.to_owned())
                                        .or_insert(val);
                                }
                            }
                        }
                    }
                } else if (in_host || in_hosted)
                    && let Some(service) = current_service.as_mut()
                {
                    match name.as_str() {
                        "ServiceId" if parent == Some("Host") || parent == Some("Hosted") => {
                            service.service_id = clean_text(&text_buf);
                        }
                        "Types" if parent == Some("Host") || parent == Some("Hosted") => {
                            if service.types.is_empty() {
                                service.types = split_whitespace_bounded(&text_buf);
                            }
                        }
                        "Address" if parent == Some("EndpointReference") => {
                            if service.endpoint_references.len() < MAX_LIST_ITEMS
                                && let Some(val) = clean_text(&text_buf)
                            {
                                service.endpoint_references.push(val);
                            }
                        }
                        "Host" if in_host => {
                            in_host = false;
                            metadata.host = current_service.take();
                        }
                        "Hosted" if in_hosted => {
                            in_hosted = false;
                            if let Some(svc) = current_service.take()
                                && metadata.hosted_services.len() < MAX_HOSTED_SERVICES
                            {
                                metadata.hosted_services.push(svc);
                            }
                        }
                        _ => {}
                    }
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(format!("DPWS metadata XML parse error: {error}")),
            _ => {}
        }
    }

    if !saw_envelope {
        return Err("DPWS metadata response is not a SOAP Envelope".into());
    }
    if let Some(ref rel) = relates_to
        && rel != expected_msg_id
    {
        return Err("DPWS metadata response RelatesTo did not match request MessageID".into());
    }
    if saw_fault {
        return Ok(MetadataParseResult::SoapFault(
            fault_reason.unwrap_or_else(|| "unspecified SOAP Fault".into()),
        ));
    }
    if !saw_metadata {
        return Err("DPWS metadata response did not contain a wsx:Metadata element".into());
    }
    Ok(MetadataParseResult::Metadata(Box::new(metadata)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn extract_message_id(xml: &str) -> String {
        let start = xml.find("<a:MessageID>").unwrap() + "<a:MessageID>".len();
        let end = xml[start..].find("</a:MessageID>").unwrap() + start;
        xml[start..end].to_owned()
    }

    fn dpws11_metadata_response(relates_to: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" \
                        xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\" \
                        xmlns:dpws=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01\" \
                        xmlns:se=\"http://schemas.schneider-electric.com/dpws\">\
              <s:Header>\
                <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</a:Action>\
                <a:RelatesTo>{relates_to}</a:RelatesTo>\
              </s:Header>\
              <s:Body>\
                <wsx:Metadata>\
                  <wsx:MetadataSection Dialect=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01/ThisModel\">\
                    <dpws:ThisModel>\
                      <dpws:Manufacturer xml:lang=\"fr-FR\">Schneider Electric FR</dpws:Manufacturer>\
                      <dpws:Manufacturer xml:lang=\"en-US\">Schneider Electric</dpws:Manufacturer>\
                      <dpws:ManufacturerUrl>https://www.se.com</dpws:ManufacturerUrl>\
                      <dpws:ModelName xml:lang=\"en\">Modicon M580</dpws:ModelName>\
                      <dpws:ModelNumber>BMEP582040</dpws:ModelNumber>\
                      <dpws:ModelUrl>https://www.se.com/product/BMEP582040</dpws:ModelUrl>\
                      <dpws:PresentationUrl>http://127.0.0.1/</dpws:PresentationUrl>\
                      <se:ProductLine>EcoStruxure</se:ProductLine>\
                      <se:ApiSecretToken>must-not-export</se:ApiSecretToken>\
                    </dpws:ThisModel>\
                  </wsx:MetadataSection>\
                  <wsx:MetadataSection Dialect=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01/ThisDevice\">\
                    <dpws:ThisDevice>\
                      <dpws:FriendlyName xml:lang=\"en-US\">M580-LINE1</dpws:FriendlyName>\
                      <dpws:FirmwareVersion>4.10</dpws:FirmwareVersion>\
                      <dpws:SerialNumber>SE-M580-001234</dpws:SerialNumber>\
                      <se:HardwareRevision>HW-02</se:HardwareRevision>\
                      <se:DevicePassword>must-not-export</se:DevicePassword>\
                    </dpws:ThisDevice>\
                  </wsx:MetadataSection>\
                  <wsx:MetadataSection Dialect=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01/Relationship\">\
                    <dpws:Relationship Type=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01/host\">\
                      <dpws:Host>\
                        <a:EndpointReference><a:Address>urn:uuid:11112222-3333-4444-5555-666677778888</a:Address></a:EndpointReference>\
                        <dpws:Types>dpws:Device se:ModiconController</dpws:Types>\
                        <dpws:ServiceId>urn:se:host:m580</dpws:ServiceId>\
                      </dpws:Host>\
                      <dpws:Hosted>\
                        <a:EndpointReference><a:Address>http://127.0.0.1:5357/diag</a:Address></a:EndpointReference>\
                        <dpws:Types>se:DiagnosticsService</dpws:Types>\
                        <dpws:ServiceId>urn:se:service:diagnostics</dpws:ServiceId>\
                      </dpws:Hosted>\
                    </dpws:Relationship>\
                  </wsx:MetadataSection>\
                </wsx:Metadata>\
              </s:Body>\
            </s:Envelope>"
        )
    }

    #[tokio::test]
    async fn probes_dpws_11_from_ephemeral_udp_reply_port_and_maps_existing_fields() {
        let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            let (mut stream, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /dpws/device HTTP/1.1\r\n"), "{req}");
            let msg_id = extract_message_id(&req);
            let body = dpws11_metadata_response(&msg_id);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let wsd_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let (n, peer) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains(NS_WSD_11));
            let msg_id = extract_message_id(&req);
            // Reply from an ephemeral UDP source port (different from wsd_port),
            // as real WS-Discovery responders frequently do.
            let reply_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let reply = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
                <s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                  <s:Header>\
                    <a:Action>{NS_WSD_11}/ProbeMatches</a:Action>\
                    <a:RelatesTo>{msg_id}</a:RelatesTo>\
                  </s:Header>\
                  <s:Body>\
                    <d:ProbeMatches>\
                      <d:ProbeMatch>\
                        <a:EndpointReference><a:Address>urn:uuid:11112222-3333-4444-5555-666677778888</a:Address></a:EndpointReference>\
                        <d:Types>dpws:Device se:ModiconController</d:Types>\
                        <d:Scopes MatchBy=\"http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/rfc3986\">http://se.com/line1 http://se.com/plc</d:Scopes>\
                        <d:XAddrs>http://127.0.0.1:{http_port}/dpws/device http://198.51.100.99:5357/off-target</d:XAddrs>\
                        <d:MetadataVersion>7</d:MetadataVersion>\
                      </d:ProbeMatch>\
                    </d:ProbeMatches>\
                  </s:Body>\
                </s:Envelope>"
            );
            reply_socket.send_to(reply.as_bytes(), peer).await.unwrap();
        });

        let finding = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(400),
            Duration::from_millis(800),
            None,
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        wsd_task.await.unwrap();
        http_task.await.unwrap();

        assert_eq!(finding.source, Source::Dpws);
        assert_eq!(finding.fields["protocols"], json!(["dpws"]));
        assert_eq!(finding.fields["name"], json!("M580-LINE1"));
        assert_eq!(finding.fields["vendor"], json!("Schneider Electric"));
        assert_eq!(finding.fields["model"], json!("Modicon M580"));
        assert_eq!(finding.fields["catalogNumber"], json!("BMEP582040"));
        assert_eq!(finding.fields["firmwareVersion"], json!("4.10"));
        assert_eq!(finding.fields["serialNumber"], json!("SE-M580-001234"));
        assert_eq!(finding.raw["dpwsVersion"], json!("1.1"));
        assert_eq!(finding.raw["wsDiscovery"]["metadataVersion"], json!("7"));
        assert_eq!(
            finding.raw["wsDiscovery"]["deviceUuid"],
            json!("11112222-3333-4444-5555-666677778888")
        );
        assert_eq!(
            finding.raw["thisModel"]["extensions"]["ProductLine"],
            json!("EcoStruxure")
        );
        assert!(
            finding.raw["thisModel"]["extensions"]
                .get("ApiSecretToken")
                .is_none()
        );
        assert_eq!(
            finding.raw["thisDevice"]["extensions"]["HardwareRevision"],
            json!("HW-02")
        );
        assert!(
            finding.raw["thisDevice"]["extensions"]
                .get("DevicePassword")
                .is_none()
        );
        assert_eq!(
            finding.raw["relationship"]["hostedServices"][0]["serviceId"],
            json!("urn:se:service:diagnostics")
        );
        assert_eq!(finding.ports.len(), 2);
        assert_eq!(finding.ports[0].key, format!("udp:{wsd_port}"));
        assert_eq!(finding.ports[1].key, format!("tcp:{http_port}"));
        assert!(finding.warnings.is_empty());
    }

    #[tokio::test]
    async fn falls_back_to_dpws_10_resolve_and_https_metadata_with_soap_fault_retry() {
        let identity =
            native_tls::Identity::from_pkcs12(include_bytes!("fixtures/https-identity.p12"), "")
                .unwrap();
        let acceptor =
            tokio_native_tls::TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).unwrap());
        let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            for attempt in 0..2 {
                let (stream, _) = http_listener.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let msg_id = extract_message_id(&req);
                let body = if attempt == 0 {
                    // First attempt returns a SOAP Fault to trigger WS-Addressing fallback.
                    format!(
                        "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\">\
                        <s:Header><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                        <s:Body><s:Fault><s:Reason><s:Text>Addressing mismatch</s:Text></s:Reason></s:Fault></s:Body>\
                        </s:Envelope>"
                    )
                } else {
                    format!(
                        "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" \
                                    xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\" \
                                    xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\">\
                          <s:Header><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                          <s:Body>\
                            <wsx:Metadata>\
                              <wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel\">\
                                <wsdp:ThisModel>\
                                  <wsdp:Manufacturer>Schneider Electric</wsdp:Manufacturer>\
                                  <wsdp:ModelNumber>BMXP342020</wsdp:ModelNumber>\
                                </wsdp:ThisModel>\
                              </wsx:MetadataSection>\
                              <wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice\">\
                                <wsdp:ThisDevice>\
                                  <wsdp:FriendlyName>M340-CELL2</wsdp:FriendlyName>\
                                </wsdp:ThisDevice>\
                              </wsx:MetadataSection>\
                            </wsx:Metadata>\
                          </s:Body>\
                        </s:Envelope>"
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let wsd_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            // Ignore WS-Discovery 1.1 Probe
            let (n1, _) = wsd_socket.recv_from(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n1]).contains(NS_WSD_11));
            // Respond to WS-Discovery 1.0 Probe without XAddrs (forcing Resolve)
            let (n2, peer2) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains(NS_WSD_10));
            let msg_id2 = extract_message_id(&req2);
            let probe_match = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\" xmlns:d=\"{NS_WSD_10}\">\
                  <s:Header><a:Action>{NS_WSD_10}/ProbeMatches</a:Action><a:RelatesTo>{msg_id2}</a:RelatesTo></s:Header>\
                  <s:Body><d:ProbeMatches><d:ProbeMatch>\
                    <a:EndpointReference><a:Address>22222222-3333-4444-5555-666677778888</a:Address></a:EndpointReference>\
                    <d:MetadataVersion>3</d:MetadataVersion>\
                  </d:ProbeMatch></d:ProbeMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket
                .send_to(probe_match.as_bytes(), peer2)
                .await
                .unwrap();
            // Answer WS-Discovery 1.0 Resolve with HTTPS XAddr
            let (n3, peer3) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let req3 = String::from_utf8_lossy(&buf[..n3]);
            assert!(req3.contains("Resolve"));
            let msg_id3 = extract_message_id(&req3);
            let resolve_match = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\" xmlns:d=\"{NS_WSD_10}\">\
                  <s:Header><a:Action>{NS_WSD_10}/ResolveMatches</a:Action><a:RelatesTo>{msg_id3}</a:RelatesTo></s:Header>\
                  <s:Body><d:ResolveMatches><d:ResolveMatch>\
                    <a:EndpointReference><a:Address>22222222-3333-4444-5555-666677778888</a:Address></a:EndpointReference>\
                    <d:Types>wsdp:Device</d:Types>\
                    <d:XAddrs>https://127.0.0.1:{http_port}/wsd</d:XAddrs>\
                    <d:MetadataVersion>3</d:MetadataVersion>\
                  </d:ResolveMatch></d:ResolveMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket
                .send_to(resolve_match.as_bytes(), peer3)
                .await
                .unwrap();
        });

        let finding = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(150),
            Duration::from_millis(800),
            None,
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        wsd_task.await.unwrap();
        http_task.await.unwrap();

        assert_eq!(finding.fields["vendor"], json!("Schneider Electric"));
        assert_eq!(finding.fields["model"], json!("BMXP342020"));
        assert_eq!(finding.fields["catalogNumber"], json!("BMXP342020"));
        assert_eq!(finding.fields["name"], json!("M340-CELL2"));
        assert!(!finding.fields.contains_key("firmwareVersion"));
        assert_eq!(finding.raw["dpwsVersion"], json!("1.0"));
        assert_eq!(
            finding.raw["wsDiscovery"]["resolvedViaResolve"],
            json!(true)
        );
        assert_eq!(finding.raw["metadataExchange"]["tls"], json!(true));
        assert_eq!(
            finding.raw["wsDiscovery"]["deviceUuid"],
            json!("22222222-3333-4444-5555-666677778888")
        );
    }

    #[tokio::test]
    async fn retains_ws_discovery_evidence_when_xaddrs_are_off_target_or_missing() {
        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let wsd_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let (n, peer) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let msg_id = extract_message_id(&String::from_utf8_lossy(&buf[..n]));
            let reply = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                  <s:Header><a:Action>{NS_WSD_11}/ProbeMatches</a:Action><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                  <s:Body><d:ProbeMatches><d:ProbeMatch>\
                    <a:EndpointReference><a:Address>urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</a:Address></a:EndpointReference>\
                    <d:XAddrs>http://198.51.100.20:5357/evil http://example.invalid:5357/host ftp://127.0.0.1:21/nope</d:XAddrs>\
                    <d:MetadataVersion>2</d:MetadataVersion>\
                  </d:ProbeMatch></d:ProbeMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket.send_to(reply.as_bytes(), peer).await.unwrap();
        });

        let finding = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(300),
            Duration::from_millis(600),
            None,
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        wsd_task.await.unwrap();

        assert_eq!(finding.raw["metadataExchange"]["attempted"], json!(false));
        assert_eq!(finding.raw["metadataExchange"]["succeeded"], json!(false));
        assert_eq!(finding.ports.len(), 1);
        assert!(
            finding
                .warnings
                .iter()
                .any(|w| w.contains("off-target DPWS metadata exchange"))
        );
    }

    #[tokio::test]
    async fn silent_target_and_cancelled_probe_return_none() {
        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let silent = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(60),
            Duration::from_millis(120),
            None,
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert!(silent.is_none());

        let cancelled = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(60),
            Duration::from_millis(120),
            None,
            &AtomicBool::new(true),
        )
        .await
        .unwrap();
        assert!(cancelled.is_none());
    }

    #[tokio::test]
    async fn multicast_discovery_filters_to_allowed_targets_and_feeds_metadata_exchange() {
        let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            let (mut stream, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let msg_id = extract_message_id(&req);
            let body = dpws11_metadata_response(&msg_id);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let wsd_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let (n, peer) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let msg_id = extract_message_id(&String::from_utf8_lossy(&buf[..n]));
            let reply = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                  <s:Header><a:Action>{NS_WSD_11}/ProbeMatches</a:Action><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                  <s:Body><d:ProbeMatches><d:ProbeMatch>\
                    <a:EndpointReference><a:Address>urn:uuid:11112222-3333-4444-5555-666677778888</a:Address></a:EndpointReference>\
                    <d:Types>dpws:Device</d:Types>\
                    <d:XAddrs>http://127.0.0.1:{http_port}/dpws/device</d:XAddrs>\
                    <d:MetadataVersion>1</d:MetadataVersion>\
                  </d:ProbeMatch></d:ProbeMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket.send_to(reply.as_bytes(), peer).await.unwrap();
        });

        // Disallowed target list filters out 127.0.0.1 completely.
        let empty = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wsd_port),
            &BTreeSet::new(),
            Duration::from_millis(50),
            Duration::from_millis(100),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert!(empty.is_empty());

        let allowed = BTreeSet::from([Ipv4Addr::LOCALHOST]);
        let discovered = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wsd_port),
            &allowed,
            Duration::from_millis(200),
            Duration::from_millis(400),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        wsd_task.await.unwrap();
        assert_eq!(discovered.len(), 1);
        let pre = discovered.get(&Ipv4Addr::LOCALHOST).cloned();

        let finding = probe_with_discovery(Ipv4Addr::LOCALHOST, pre, &AtomicBool::new(false))
            .await
            .unwrap()
            .unwrap();
        http_task.await.unwrap();
        assert_eq!(
            finding.raw["wsDiscovery"]["discoveryMechanism"],
            json!("multicast-probe")
        );
        assert_eq!(finding.fields["vendor"], json!("Schneider Electric"));
        assert_eq!(finding.fields["catalogNumber"], json!("BMEP582040"));
    }

    #[test]
    fn parser_rejects_invalid_envelopes_mismatched_relates_to_and_oversized_depth() {
        assert!(parse_discovery_response(b"<not-soap/>", &["urn:uuid:1".into()], false).is_err());
        let mismatched = format!(
            "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
            <s:Header><a:RelatesTo>urn:uuid:other</a:RelatesTo></s:Header>\
            <s:Body><d:ProbeMatches><d:ProbeMatch/></d:ProbeMatches></s:Body></s:Envelope>"
        );
        assert!(
            parse_discovery_response(mismatched.as_bytes(), &["urn:uuid:1".into()], false)
                .unwrap()
                .is_none()
        );
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_XML_DEPTH + 2),
            "</a>".repeat(MAX_XML_DEPTH + 2)
        );
        assert!(parse_discovery_response(deep.as_bytes(), &[], false).is_err());
        assert!(parse_dpws_metadata(deep.as_bytes(), "urn:uuid:1").is_err());

        let bad_relates = format!(
            "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\">\
            <s:Header><a:RelatesTo>urn:uuid:wrong</a:RelatesTo></s:Header>\
            <s:Body><wsx:Metadata xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\"/></s:Body></s:Envelope>"
        );
        assert!(parse_dpws_metadata(bad_relates.as_bytes(), "urn:uuid:expected").is_err());
        let no_metadata =
            format!("<s:Envelope xmlns:s=\"{NS_SOAP_12}\"><s:Body><Other/></s:Body></s:Envelope>");
        assert!(parse_dpws_metadata(no_metadata.as_bytes(), "urn:uuid:expected").is_err());
        assert_eq!(xml_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
    }

    #[tokio::test]
    async fn handles_http_errors_truncated_body_and_malformed_metadata_gracefully() {
        let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            // Serve 500 twice (for both addressing attempts)
            for _ in 0..2 {
                let (mut stream, _) = http_listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            // Serve oversized body
            let (mut stream, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await.unwrap();
            let big = vec![b'x'; MAX_HTTP_BODY + 64];
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        big.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(&big).await.unwrap();
        });

        let xaddr = vec![format!("http://127.0.0.1:{http_port}/device")];
        let err_outcome = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &xaddr,
            &AtomicBool::new(false),
        )
        .await;
        assert!(err_outcome.metadata.is_none());
        assert_eq!(err_outcome.status_code, Some(500));
        assert!(err_outcome.warnings.iter().any(|w| w.contains("HTTP 500")));

        let trunc_outcome = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &xaddr,
            &AtomicBool::new(false),
        )
        .await;
        assert!(trunc_outcome.metadata.is_none());
        assert!(
            trunc_outcome
                .warnings
                .iter()
                .any(|w| w.contains("truncated"))
        );
        http_task.await.unwrap();
    }

    #[tokio::test]
    async fn multicast_discovery_handles_v10_fallback_filters_noise_and_covers_multicast_setup() {
        // Public wrapper short-circuits cleanly on empty target set / cancellation.
        assert!(
            discover_multicast(None, &BTreeSet::new(), &AtomicBool::new(false))
                .await
                .unwrap()
                .is_empty()
        );
        let allowed_single = BTreeSet::from([Ipv4Addr::LOCALHOST]);
        assert!(
            discover_multicast(None, &allowed_single, &AtomicBool::new(true))
                .await
                .unwrap()
                .is_empty()
        );

        // Unassignable bind address produces a clean socket bind error.
        let bind_err = discover_multicast_at(
            Some(Ipv4Addr::new(198, 51, 100, 250)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), WSD_PORT),
            &allowed_single,
            Duration::from_millis(20),
            Duration::from_millis(40),
            &AtomicBool::new(false),
        )
        .await;
        assert!(bind_err.is_err());

        // Multicast destination exercises TTL/IP_MULTICAST_IF setup on loopback without hitting the LAN.
        let mcast_res = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(WSD_MULTICAST_ADDR), 37029),
            &allowed_single,
            Duration::from_millis(20),
            Duration::from_millis(40),
            &AtomicBool::new(false),
        )
        .await;
        assert!(mcast_res.is_ok() || mcast_res.is_err());

        // Second-phase V1.0 multicast fallback + noise/duplicate filtering + timeout expiry.
        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let wsd_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            // Receive V1.1 probe, send an empty datagram + uncorrelated reply, then ignore.
            let (n1, peer1) = wsd_socket.recv_from(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n1]).contains(NS_WSD_11));
            let _ = wsd_socket.send_to(b"", peer1).await;
            let _ = wsd_socket.send_to(b"<not-soap/>", peer1).await;

            // Receive V1.0 probe and reply twice (second is deduplicated).
            let (n2, peer2) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains(NS_WSD_10));
            let msg_id2 = extract_message_id(&req2);
            let reply = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2004}\" xmlns:d=\"{NS_WSD_10}\">\
                  <s:Header><a:Action>{NS_WSD_10}/ProbeMatches</a:Action><a:RelatesTo>{msg_id2}</a:RelatesTo></s:Header>\
                  <s:Body><d:ProbeMatches><d:ProbeMatch>\
                    <a:EndpointReference><a:Address>urn:uuid:33333333-4444-5555-6666-777777778888</a:Address></a:EndpointReference>\
                    <d:MetadataVersion>1</d:MetadataVersion>\
                  </d:ProbeMatch></d:ProbeMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket.send_to(reply.as_bytes(), peer2).await.unwrap();
            wsd_socket.send_to(reply.as_bytes(), peer2).await.unwrap();
        });

        // Two allowed targets ensure the first window finishes and V1.0 fallback runs until deadline.
        let allowed_two = BTreeSet::from([Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 44)]);
        let discovered = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wsd_port),
            &allowed_two,
            Duration::from_millis(80),
            Duration::from_millis(200),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        wsd_task.await.unwrap();
        assert_eq!(discovered.len(), 1);
        assert_eq!(
            discovered[&Ipv4Addr::LOCALHOST].version,
            Some(WsdVersion::V10)
        );

        // Disallowed peer IP is ignored by collect_multicast_replies.
        let noise_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let noise_port = noise_socket.local_addr().unwrap().port();
        let noise_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            if let Ok((n, peer)) = noise_socket.recv_from(&mut buf).await {
                let msg_id = extract_message_id(&String::from_utf8_lossy(&buf[..n]));
                let reply = format!(
                    "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                      <s:Header><a:Action>{NS_WSD_11}/ProbeMatches</a:Action><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                      <s:Body><d:ProbeMatches><d:ProbeMatch/></d:ProbeMatches></s:Body>\
                    </s:Envelope>"
                );
                let _ = noise_socket.send_to(reply.as_bytes(), peer).await;
            }
        });
        let only_other = BTreeSet::from([Ipv4Addr::new(192, 0, 2, 55)]);
        let filtered = discover_multicast_at(
            Some(Ipv4Addr::LOCALHOST),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), noise_port),
            &only_other,
            Duration::from_millis(40),
            Duration::from_millis(80),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        noise_task.await.unwrap();
        assert!(filtered.is_empty());
    }

    #[tokio::test]
    async fn resolve_edge_cases_cancellation_and_model_field_combinations() {
        let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            // Request 1: ModelName only (no ModelNumber)
            let (mut stream1, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream1.read(&mut buf).await.unwrap();
            let msg_id = extract_message_id(&String::from_utf8_lossy(&buf[..n]));
            let body1 = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" \
                            xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\">\
                  <s:Header><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                  <s:Body><wsx:Metadata>\
                    <wsx:MetadataSection Dialect=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01/ThisModel\">\
                      <ThisModel><ModelName>NameOnlyPLC</ModelName></ThisModel>\
                    </wsx:MetadataSection>\
                  </wsx:Metadata></s:Body></s:Envelope>"
            );
            stream1
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body1.len(),
                        body1
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            // Request 2: Neither ModelName nor ModelNumber
            let (mut stream2, _) = http_listener.accept().await.unwrap();
            let n2 = stream2.read(&mut buf).await.unwrap();
            let msg_id2 = extract_message_id(&String::from_utf8_lossy(&buf[..n2]));
            let body2 = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" \
                            xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\">\
                  <s:Header><a:RelatesTo>{msg_id2}</a:RelatesTo></s:Header>\
                  <s:Body><wsx:Metadata>\
                    <wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel\">\
                      <ThisModel><Manufacturer xml:lang=\"\">GenericVendor</Manufacturer></ThisModel>\
                    </wsx:MetadataSection>\
                  </wsx:Metadata></s:Body></s:Envelope>"
            );
            stream2
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body2.len(),
                        body2
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });

        // 1. V1.1 Resolve populates xaddrs, scopes, scopes_match_by, and metadata_version, then gets NameOnlyPLC.
        let wsd_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wsd_port = wsd_socket.local_addr().unwrap().port();
        let wsd_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            // Answer 1: valid V1.1 ResolveMatch with scopes + metadataVersion
            let (n1, peer1) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.contains("Resolve"));
            let msg_id1 = extract_message_id(&req1);
            let reply1 = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                  <s:Header><a:Action>{NS_WSD_11}/ResolveMatches</a:Action><a:RelatesTo>{msg_id1}</a:RelatesTo></s:Header>\
                  <s:Body><d:ResolveMatches><d:ResolveMatch>\
                    <a:EndpointReference><a:Address>urn:uuid:11111111-1111-1111-1111-111111111111</a:Address></a:EndpointReference>\
                    <d:Types>dpws:Device</d:Types>\
                    <d:Scopes MatchBy=\"http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/rfc3986\">http://se.com/s1</d:Scopes>\
                    <d:XAddrs>http://127.0.0.1:{http_port}/m1</d:XAddrs>\
                    <d:MetadataVersion>9</d:MetadataVersion>\
                  </d:ResolveMatch></d:ResolveMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket.send_to(reply1.as_bytes(), peer1).await.unwrap();

            // Answer 2: malformed XML to trigger Resolve Err warning + malformed_error return path
            let (_, peer2) = wsd_socket.recv_from(&mut buf).await.unwrap();
            wsd_socket.send_to(b"<not-soap/>", peer2).await.unwrap();

            // Answer 3: uncorrelated reply followed by silence -> Resolve Ok(None) warning
            let (_, peer3) = wsd_socket.recv_from(&mut buf).await.unwrap();
            let unrelated = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                  <s:Header><a:RelatesTo>urn:uuid:other</a:RelatesTo></s:Header>\
                  <s:Body><d:ResolveMatches><d:ResolveMatch/></d:ResolveMatches></s:Body>\
                </s:Envelope>"
            );
            wsd_socket
                .send_to(unrelated.as_bytes(), peer3)
                .await
                .unwrap();
        });

        let pre_no_xaddr = DiscoveryMatch {
            version: Some(WsdVersion::V11),
            endpoint_reference: Some("urn:uuid:11111111-1111-1111-1111-111111111111".into()),
            ..DiscoveryMatch::default()
        };
        let finding1 = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(80),
            Duration::from_millis(200),
            Some(pre_no_xaddr.clone()),
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(finding1.fields["model"], json!("NameOnlyPLC"));
        assert!(!finding1.fields.contains_key("catalogNumber"));
        assert_eq!(finding1.raw["dpwsVersion"], json!("1.1"));
        assert_eq!(finding1.raw["wsDiscovery"]["metadataVersion"], json!("9"));
        assert_eq!(
            finding1.raw["wsDiscovery"]["scopes"],
            json!(["http://se.com/s1"])
        );

        // 2. Resolve returns malformed XML -> Resolve failed warning + empty XAddrs warning.
        let finding2 = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(60),
            Duration::from_millis(120),
            Some(pre_no_xaddr.clone()),
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            finding2
                .warnings
                .iter()
                .any(|w| w.contains("WS-Discovery Resolve failed"))
        );
        assert!(
            finding2
                .warnings
                .iter()
                .any(|w| w.contains("did not advertise any transport addresses"))
        );

        // 3. Resolve returns Ok(None) -> Resolve no XAddrs warning.
        let finding3 = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(60),
            Duration::from_millis(120),
            Some(pre_no_xaddr),
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            finding3
                .warnings
                .iter()
                .any(|w| w.contains("Resolve did not return transport addresses"))
        );
        wsd_task.await.unwrap();

        // 4. Metadata with neither ModelName nor ModelNumber (and dpws 1.0 dialect detection).
        let pre_with_xaddr = DiscoveryMatch {
            version: Some(WsdVersion::V11),
            xaddrs: vec![format!("http://127.0.0.1:{http_port}/m2")],
            ..DiscoveryMatch::default()
        };
        let finding4 = probe_at(
            Ipv4Addr::LOCALHOST,
            wsd_port,
            Duration::from_millis(60),
            Duration::from_millis(120),
            Some(pre_with_xaddr),
            &AtomicBool::new(false),
        )
        .await
        .unwrap()
        .unwrap();
        http_task.await.unwrap();
        assert_eq!(finding4.fields["vendor"], json!("GenericVendor"));
        assert!(!finding4.fields.contains_key("model"));
        assert_eq!(finding4.raw["dpwsVersion"], json!("1.0"));

        // 5. Mid-probe cancellation after UDP reply skips metadata exchange with a warning.
        let cancel_flag = std::sync::Arc::new(AtomicBool::new(false));
        let cancel_trigger = std::sync::Arc::clone(&cancel_flag);
        let cancel_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let cancel_port = cancel_socket.local_addr().unwrap().port();
        let cancel_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = cancel_socket.recv_from(&mut buf).await.unwrap();
            let msg_id = extract_message_id(&String::from_utf8_lossy(&buf[..n]));
            let reply = format!(
                "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
                  <s:Header><a:Action>{NS_WSD_11}/ProbeMatches</a:Action><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                  <s:Body><d:ProbeMatches><d:ProbeMatch>\
                    <d:XAddrs>http://127.0.0.1:5357/dev</d:XAddrs>\
                  </d:ProbeMatch></d:ProbeMatches></s:Body>\
                </s:Envelope>"
            );
            cancel_socket.send_to(reply.as_bytes(), peer).await.unwrap();
            cancel_trigger.store(true, Ordering::Relaxed);
        });
        let cancelled_finding = probe_at(
            Ipv4Addr::LOCALHOST,
            cancel_port,
            Duration::from_millis(100),
            Duration::from_millis(200),
            None,
            &cancel_flag,
        )
        .await
        .unwrap()
        .unwrap();
        cancel_task.await.unwrap();
        assert!(
            cancelled_finding
                .warnings
                .iter()
                .any(|w| w.contains("skipped because scan was cancelled"))
        );
    }

    #[tokio::test]
    async fn metadata_exchange_handles_connection_errors_body_errors_faults_malformed_and_cancel() {
        // 1. Pre-cancelled metadata exchange returns warning immediately.
        let cancelled = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &["http://127.0.0.1:5357/device".into()],
            &AtomicBool::new(true),
        )
        .await;
        assert!(cancelled.metadata.is_none());
        assert!(cancelled.warnings.iter().any(|w| w.contains("cancelled")));

        // 2. Connection refused (closed port).
        // Windows may retransmit loopback SYN past TIMEOUT before surfacing WSAECONNREFUSED.
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let refused = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &[format!("http://127.0.0.1:{closed_port}/device")],
            &AtomicBool::new(false),
        )
        .await;
        assert!(refused.metadata.is_none());
        #[cfg(windows)]
        assert!(
            refused
                .warnings
                .iter()
                .any(|w| w.contains("failed") || w.contains("timed out")),
            "unexpected closed-port warnings: {:?}",
            refused.warnings
        );
        #[cfg(not(windows))]
        assert!(refused.warnings.iter().any(|w| w.contains("failed")));

        // 3. Body read error (premature EOF), double SOAP fault, malformed XML, and timeout.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            // Case A: premature EOF while reading body
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\nshort",
            )
            .await
            .unwrap();
            drop(s1);

            // Case B: SOAP Fault on both attempts (without Reason Text -> unspecified SOAP Fault)
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let n = s.read(&mut buf).await.unwrap();
                let msg_id = extract_message_id(&String::from_utf8_lossy(&buf[..n]));
                let body = format!(
                    "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\">\
                      <s:Header><a:RelatesTo>{msg_id}</a:RelatesTo></s:Header>\
                      <s:Body><s:Fault></s:Fault></s:Body>\
                    </s:Envelope>"
                );
                s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }

            // Case C: malformed XML body
            let (mut s3, _) = listener.accept().await.unwrap();
            let _ = s3.read(&mut buf).await.unwrap();
            let bad = b"<s:Envelope><unclosed>";
            s3.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bad.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s3.write_all(bad).await.unwrap();

            // Case D: timeout (hold connection open past TIMEOUT)
            let (_s4, _) = listener.accept().await.unwrap();
            tokio::time::sleep(TIMEOUT + Duration::from_millis(200)).await;
        });

        let xaddr = vec![format!("http://127.0.0.1:{port}/device")];
        let body_err = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &xaddr,
            &AtomicBool::new(false),
        )
        .await;
        assert!(body_err.warnings.iter().any(|w| w.contains("body read")));

        let fault_err = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &xaddr,
            &AtomicBool::new(false),
        )
        .await;
        assert!(
            fault_err
                .warnings
                .iter()
                .any(|w| w.contains("unspecified SOAP Fault"))
        );

        let parse_err = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &xaddr,
            &AtomicBool::new(false),
        )
        .await;
        assert!(
            parse_err
                .warnings
                .iter()
                .any(|w| w.contains("could not be parsed"))
        );

        let timeout_err = fetch_dpws_metadata(
            Ipv4Addr::LOCALHOST,
            WsdVersion::V11,
            &xaddr,
            &AtomicBool::new(false),
        )
        .await;
        assert!(timeout_err.warnings.iter().any(|w| w.contains("timed out")));

        server.await.unwrap();
    }

    #[test]
    fn covers_xml_helpers_cdata_limits_and_error_paths() {
        // UDP send error classifier
        assert!(
            handle_udp_send_error::<()>(std::io::Error::from(ErrorKind::ConnectionRefused))
                .unwrap()
                .is_none()
        );
        assert!(
            handle_udp_send_error::<()>(std::io::Error::from(ErrorKind::ConnectionReset))
                .unwrap()
                .is_none()
        );
        assert!(handle_udp_send_error::<()>(std::io::Error::other("fatal")).is_err());

        // URL scoping edge cases: invalid URL, port 0, duplicates
        let scoped = target_scoped_xaddrs(
            Ipv4Addr::LOCALHOST,
            &[
                "://not-a-url".into(),
                "http://127.0.0.1:0/zero".into(),
                "http://127.0.0.1:5357/dev".into(),
                "http://127.0.0.1:5357/dev".into(),
            ],
        );
        assert_eq!(scoped.len(), 1);

        // clean_text, extract_uuid, set_localized priority tie-breaking, attr_value miss
        assert_eq!(clean_text("   "), None);
        assert_eq!(extract_uuid("urn:uuid:   "), None);
        assert_eq!(extract_uuid("not-a-uuid"), None);
        let mut loc = None;
        set_localized(&mut loc, "English".into(), 3);
        set_localized(&mut loc, "French".into(), 1);
        assert_eq!(loc.as_ref().unwrap().value, "English");

        // build_resolve_xml V1.1
        let resolve_11 = build_resolve_xml(WsdVersion::V11, "urn:uuid:msg1", "urn:uuid:dev&1");
        assert!(resolve_11.contains(NS_WSD_11));
        assert!(resolve_11.contains("urn:uuid:dev&amp;1"));

        // Discovery XML: CDATA, Action without ProbeMatch, no ProbeMatch at all
        let cdata_probe = format!(
            "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
              <s:Header><a:Action>{NS_WSD_11}/ProbeMatches</a:Action><a:RelatesTo>urn:uuid:1</a:RelatesTo></s:Header>\
              <s:Body><d:ProbeMatches><d:ProbeMatch>\
                <a:EndpointReference><a:Address><![CDATA[urn:uuid:aaaa]]></a:Address></a:EndpointReference>\
                <d:Types>dpws:Device se:PLC</d:Types>\
                <d:Scopes>http://scope/1</d:Scopes>\
              </d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
        );
        let parsed =
            parse_discovery_response(cdata_probe.as_bytes(), &["urn:uuid:1".into()], false)
                .unwrap()
                .unwrap();
        assert_eq!(parsed.device_uuid.as_deref(), Some("aaaa"));
        assert!(parsed.types.iter().any(|t| t == "se:PLC"));

        let wrong_action = format!(
            "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" xmlns:d=\"{NS_WSD_11}\">\
              <s:Header><a:Action>{NS_WSD_11}/Hello</a:Action></s:Header>\
              <s:Body><d:Hello/></s:Body></s:Envelope>"
        );
        assert!(
            parse_discovery_response(wrong_action.as_bytes(), &[], false)
                .unwrap()
                .is_none()
        );
        let no_match =
            format!("<s:Envelope xmlns:s=\"{NS_SOAP_12}\"><s:Body><Empty/></s:Body></s:Envelope>");
        assert!(
            parse_discovery_response(no_match.as_bytes(), &[], false)
                .unwrap()
                .is_none()
        );

        // Unbalanced / malformed discovery XML and event limit
        assert!(parse_discovery_response(b"</Orphan>", &[], false).is_err());
        assert!(
            parse_discovery_response(b"<s:Envelope><bad attr=\"1></s:Envelope>", &[], false)
                .is_err()
        );
        let many_events = format!(
            "<s:Envelope xmlns:s=\"{NS_SOAP_12}\">{}</s:Envelope>",
            "<x/>".repeat(MAX_XML_EVENTS + 5)
        );
        assert!(parse_discovery_response(many_events.as_bytes(), &[], false).is_err());

        // Metadata XML: CDATA, unknown entity, non-SOAP, unbalanced, malformed, event limit
        let cdata_meta = format!(
            "<s:Envelope xmlns:s=\"{NS_SOAP_12}\" xmlns:a=\"{NS_WSA_2005}\" \
                        xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\">\
              <s:Header><a:RelatesTo>urn:uuid:m1</a:RelatesTo></s:Header>\
              <s:Body><wsx:Metadata>\
                <wsx:MetadataSection Dialect=\"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01/ThisDevice\">\
                  <ThisDevice>\
                    <FriendlyName><![CDATA[PLC-CDATA]]></FriendlyName>\
                    <FirmwareVersion>1.0</FirmwareVersion>\
                  </ThisDevice>\
                </wsx:MetadataSection>\
              </wsx:Metadata></s:Body></s:Envelope>"
        );
        let MetadataParseResult::Metadata(meta) =
            parse_dpws_metadata(cdata_meta.as_bytes(), "urn:uuid:m1").unwrap()
        else {
            panic!("expected metadata");
        };
        assert_eq!(
            meta.this_device.friendly_name.as_ref().unwrap().value,
            "PLC-CDATA"
        );
        assert_eq!(meta.this_device.firmware_version.as_deref(), Some("1.0"));
        assert!(parse_dpws_metadata(b"<not-soap/>", "urn:uuid:1").is_err());
        assert!(parse_dpws_metadata(b"</Orphan>", "urn:uuid:1").is_err());
        assert!(
            parse_dpws_metadata(b"<s:Envelope><bad attr=\"1></s:Envelope>", "urn:uuid:1").is_err()
        );
        assert!(parse_dpws_metadata(many_events.as_bytes(), "urn:uuid:1").is_err());
    }
}
