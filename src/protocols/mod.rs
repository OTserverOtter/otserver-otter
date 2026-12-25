use crate::contract::{Observation, Port, Source, hex};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

mod ads;
mod bacnet;
mod dnp3;
mod dpws;
mod enip;
mod fins;
mod fox;
mod http;
mod iec61850;
mod mdns;
mod melsec;
mod modbus;
mod netbios;
mod ntlm;
mod opcua;
mod rpc;
mod s7;
mod smb;
mod smb1;

pub use ads::ProbeSettings as AdsSettings;
pub use dpws::{
    DiscoveryMatch as DpwsDiscoveryMatch, discover_multicast as discover_dpws_multicast,
};
pub use mdns::{
    DiscoveryMatch as MdnsDiscoveryMatch, discover_multicast as discover_mdns_multicast,
};
pub use opcua::{
    Credential as OpcuaCredential, Credentials as OpcuaCredentials, ProbeSettings as OpcuaSettings,
};

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MelsecEndpoint {
    pub port: u16,
    pub transport: MelsecTransport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MelsecTransport {
    Tcp,
    Udp,
}

pub const MELSEC_DEFAULT_ENDPOINTS: [MelsecEndpoint; 10] = {
    let ports = [5000, 5001, 5002, 1025, 1026];
    let mut endpoints = [MelsecEndpoint {
        port: 0,
        transport: MelsecTransport::Tcp,
    }; 10];
    let mut i = 0;
    while i < ports.len() {
        endpoints[2 * i].port = ports[i];
        endpoints[2 * i + 1] = MelsecEndpoint {
            port: ports[i],
            transport: MelsecTransport::Udp,
        };
        i += 1;
    }
    endpoints
};

pub fn melsec_unicast(target: Ipv4Addr) -> bool {
    !target.is_unspecified() && target.octets()[0] < 224
}

impl MelsecTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

pub struct ProbeResult {
    pub observations: Vec<Observation>,
    pub ports: Vec<Port>,
    pub warnings: Vec<String>,
    pub outcomes: Vec<ProbeOutcome>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeStatus {
    Success,
    Partial,
    NoResponse,
    Failure,
    Cancelled,
}

impl ProbeStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Partial => "PARTIAL",
            Self::NoResponse => "NO_RESPONSE",
            Self::Failure => "FAIL",
            Self::Cancelled => "CANCELLED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub source: Source,
    pub protocol: &'static str,
    pub status: ProbeStatus,
    pub endpoint: String,
    pub timeout: &'static str,
    pub stage: &'static str,
    pub messages: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub s7: bool,
    pub enip: bool,
    pub io_link: bool,
    pub bacnet: bool,
    pub fins: bool,
    pub fox: bool,
    pub dnp3: bool,
    pub dpws: bool,
    pub iec61850: bool,
    pub mdns: bool,
    pub modbus_tcp: bool,
    pub netbios: bool,
    pub smb: bool,
    pub rpc: bool,
    pub http: bool,
    pub opcua: bool,
    pub ads: bool,
}

impl Selection {
    pub fn any(self) -> bool {
        self.s7
            || self.enip
            || self.bacnet
            || self.fins
            || self.fox
            || self.dnp3
            || self.dpws
            || self.iec61850
            || self.mdns
            || self.modbus_tcp
            || self.netbios
            || self.smb
            || self.rpc
            || self.http
            || self.opcua
            || self.ads
    }

    pub fn labels(self) -> Vec<&'static str> {
        [
            (self.s7, "S7"),
            (self.enip, "EtherNet/IP"),
            (self.bacnet, "BACnet"),
            (self.fins, "FINS"),
            (self.fox, "Fox"),
            (self.dnp3, "DNP3"),
            (self.dpws, "DPWS"),
            (self.iec61850, "IEC 61850"),
            (self.mdns, "mDNS"),
            (self.modbus_tcp, "Modbus TCP"),
            (self.netbios, "NetBIOS"),
            (self.smb, "SMB"),
            (self.rpc, "RPC"),
            (self.http, "HTTP"),
            (self.http, "HTTPS"),
            (self.opcua, "OPC UA"),
            (self.ads, "Beckhoff ADS"),
        ]
        .into_iter()
        .filter_map(|(enabled, label)| enabled.then_some(label))
        .collect()
    }
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            s7: true,
            enip: true,
            io_link: true,
            bacnet: true,
            fins: true,
            fox: true,
            dnp3: true,
            dpws: true,
            iec61850: true,
            mdns: true,
            modbus_tcp: true,
            netbios: true,
            smb: true,
            rpc: true,
            http: true,
            opcua: true,
            ads: true,
        }
    }
}

#[derive(Clone)]
struct Finding {
    source: Source,
    fields: BTreeMap<String, Value>,
    raw: Value,
    ports: Vec<Port>,
    warnings: Vec<String>,
}

fn ensure_serial_claim(fields: &BTreeMap<String, Value>, raw: &mut serde_json::Map<String, Value>) {
    if let Some(serial) = fields.get("serialNumber") {
        raw.entry("serialClaim").or_insert_with(|| {
            serde_json::json!({
                "scope": "device",
                "issuer": fields.get("vendor"),
                "original": serial,
                "encoding": "protocol-text",
                "normalizationVersion": 1,
            })
        });
    }
}

pub async fn scan(
    target: Ipv4Addr,
    mac: Option<&str>,
    selection: Selection,
    opcua: &opcua::ProbeSettings,
) -> ProbeResult {
    scan_with_cancellation(
        target,
        mac,
        selection,
        opcua,
        &AdsSettings::default(),
        &AtomicBool::new(false),
    )
    .await
}

pub async fn scan_with_cancellation(
    target: Ipv4Addr,
    mac: Option<&str>,
    selection: Selection,
    opcua: &opcua::ProbeSettings,
    ads_settings: &AdsSettings,
    cancelled: &AtomicBool,
) -> ProbeResult {
    scan_with_melsec(target, mac, selection, opcua, ads_settings, cancelled, None).await
}

pub async fn scan_with_melsec(
    target: Ipv4Addr,
    mac: Option<&str>,
    selection: Selection,
    opcua: &opcua::ProbeSettings,
    ads_settings: &AdsSettings,
    cancelled: &AtomicBool,
    melsec_endpoint: Option<MelsecEndpoint>,
) -> ProbeResult {
    scan_with_melsec_endpoints(
        target,
        mac,
        selection,
        opcua,
        ads_settings,
        cancelled,
        melsec_endpoint.as_slice(),
    )
    .await
}

pub async fn scan_with_melsec_endpoints(
    target: Ipv4Addr,
    mac: Option<&str>,
    selection: Selection,
    opcua: &opcua::ProbeSettings,
    ads_settings: &AdsSettings,
    cancelled: &AtomicBool,
    melsec_endpoints: &[MelsecEndpoint],
) -> ProbeResult {
    scan_with_dpws_and_melsec(
        target,
        mac,
        selection,
        opcua,
        ads_settings,
        cancelled,
        None,
        melsec_endpoints,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn scan_with_dpws_and_melsec(
    target: Ipv4Addr,
    mac: Option<&str>,
    selection: Selection,
    opcua: &opcua::ProbeSettings,
    ads_settings: &AdsSettings,
    cancelled: &AtomicBool,
    dpws_discovery: Option<DpwsDiscoveryMatch>,
    melsec_endpoints: &[MelsecEndpoint],
) -> ProbeResult {
    scan_with_discovery_and_melsec(
        target,
        mac,
        selection,
        opcua,
        ads_settings,
        cancelled,
        dpws_discovery,
        None,
        melsec_endpoints,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn scan_with_discovery_and_melsec(
    target: Ipv4Addr,
    mac: Option<&str>,
    selection: Selection,
    opcua: &opcua::ProbeSettings,
    ads_settings: &AdsSettings,
    cancelled: &AtomicBool,
    dpws_discovery: Option<DpwsDiscoveryMatch>,
    mdns_discovery: Option<MdnsDiscoveryMatch>,
    melsec_endpoints: &[MelsecEndpoint],
) -> ProbeResult {
    const FIRST_MELSEC_PROBE: usize = 17;
    let melsec_endpoints = if melsec_unicast(target) {
        &melsec_endpoints[..melsec_endpoints.len().min(MELSEC_DEFAULT_ENDPOINTS.len())]
    } else {
        &[]
    };
    if selection.any() || !melsec_endpoints.is_empty() {
        crate::traffic::wait().await;
    }
    let completed = Mutex::new(Vec::new());
    let probes = join_probes(build_probes(
        target,
        selection,
        opcua,
        ads_settings,
        cancelled,
        dpws_discovery,
        mdns_discovery,
        melsec_endpoints,
        FIRST_MELSEC_PROBE,
        &completed,
    ));
    let cancellation = async {
        while !cancelled.load(Ordering::Relaxed) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::select! {biased; () = cancellation => {}, () = probes => {}}
    let mut completed = completed
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut take = |index| {
        completed
            .iter()
            .position(|(key, _)| *key == index)
            .map(|position| completed.swap_remove(position).1)
            .unwrap_or(Ok(None))
    };
    let (s7, enip, bacnet, fins, fox, dnp3, iec61850, netbios, smb, rpc, ua) = (
        take(0),
        take(1),
        take(2),
        take(3),
        take(4),
        take(5),
        take(6),
        take(7),
        take(8),
        take(9),
        take(10),
    );
    let mut observations = Vec::new();
    let mut ports = Vec::new();
    let mut warnings = Vec::new();
    if cancelled.load(Ordering::Relaxed) {
        warnings.push("Protocol collection cancelled; completed findings retained.".into());
    }
    let mut outcomes = Vec::new();
    let results = [
        (selection.s7, Source::S7, "s7", s7),
        (selection.enip, Source::EthernetIp, "ethernet-ip", enip),
        (selection.bacnet, Source::Bacnet, "bacnet", bacnet),
        (selection.fins, Source::OmronFins, "omron-fins", fins),
        (selection.fox, Source::NiagaraFox, "niagara-fox", fox),
        (selection.dnp3, Source::Dnp3, "dnp3", dnp3),
        (selection.iec61850, Source::Iec61850, "iec61850", iec61850),
        (selection.netbios, Source::Netbios, "netbios", netbios),
        (selection.smb, Source::OsFingerprint, "smb", smb),
        (selection.rpc, Source::OsFingerprint, "rpc", rpc),
        (selection.opcua, Source::OpcUa, "opc-ua", ua),
        (selection.http, Source::Http, "http", take(11)),
        (selection.http, Source::Https, "https", take(12)),
        (selection.ads, Source::BeckhoffAds, "beckhoff-ads", take(13)),
        (
            selection.modbus_tcp,
            Source::ModbusTcp,
            "modbus-tcp",
            take(14),
        ),
        (selection.dpws, Source::Dpws, "dpws", take(15)),
        (selection.mdns, Source::Mdns, "mdns", take(16)),
    ];
    let native_results = results
        .into_iter()
        .filter(|(enabled, _, _, _)| *enabled)
        .map(|(_, source, protocol, result)| (source, protocol, result, None));
    let melsec_results = melsec_endpoints.iter().enumerate().map(|(index, config)| {
        (
            Source::Melsec,
            "melsec",
            take(FIRST_MELSEC_PROBE + index),
            Some(config),
        )
    });
    for (source, protocol, mut result, melsec_endpoint) in native_results.chain(melsec_results) {
        if protocol == "beckhoff-ads"
            && cancelled.load(Ordering::Relaxed)
            && let Ok(Some(finding)) = &mut result
        {
            ads::mark_cancelled(finding);
        }
        let endpoint = match melsec_endpoint {
            Some(config) => format!("{}/{}", config.transport.as_str(), config.port),
            _ => endpoint(protocol, target, opcua, ads_settings),
        };
        let (status, mut stage, messages) =
            classify_result(protocol, &endpoint, cancelled, &result);
        if protocol == "melsec" && matches!(stage, "probe" | "response") {
            stage = "read-type-name";
        }
        outcomes.push(ProbeOutcome {
            source,
            protocol,
            status,
            endpoint,
            timeout: timeout(protocol),
            stage,
            messages,
        });
        match result {
            Ok(Some(mut finding)) => {
                let observed_at = crate::now();
                finding
                    .fields
                    .insert("ipAddress".into(), serde_json::json!(target));
                finding
                    .fields
                    .insert("lastSeen".into(), serde_json::json!(observed_at));
                if let Some(mac) = mac {
                    finding
                        .fields
                        .insert("macAddress".into(), serde_json::json!(mac));
                }
                finding
                    .fields
                    .entry("status".into())
                    .or_insert_with(|| serde_json::json!("online"));
                if let Value::Object(raw) = &mut finding.raw {
                    raw.insert("acquisition".into(), serde_json::json!({"mechanism": "active-query", "messageRole": "response", "transportPeer": target}));
                    raw.insert(
                        "observationId".into(),
                        serde_json::json!(uuid::Uuid::new_v4().to_string()),
                    );
                    raw.insert(
                        "subject".into(),
                        mac.filter(|_| finding.source != Source::Melsec)
                            .map_or_else(
                                || serde_json::json!({ "kind": "endpoint", "ipAddress": target }),
                                |mac| serde_json::json!({ "kind": "device", "macAddress": mac }),
                            ),
                    );
                    raw.entry("listeners").or_insert_with(|| {
                        Value::Array(
                            finding
                                .ports
                                .iter()
                                .map(|port| {
                                    let (transport, number) = port
                                        .key
                                        .split_once(':')
                                        .unwrap_or((port.source.as_str(), ""));
                                    serde_json::json!({
                                        "address": target,
                                        "transport": transport,
                                        "port": number.parse::<u16>().ok(),
                                        "route": [],
                                    })
                                })
                                .collect(),
                        )
                    });
                    if finding.source != Source::Mdns {
                        ensure_serial_claim(&finding.fields, raw);
                    }
                }
                ports.append(&mut finding.ports);
                observations.push(Observation {
                    source: finding.source,
                    observed_at,
                    ip_address: Some(target.to_string()),
                    mac_address: mac.map(str::to_owned),
                    fields: finding.fields,
                    raw: finding.raw,
                    warnings: finding.warnings,
                });
            }
            Ok(None) => {}
            Err(error) => warnings.push(error),
        }
    }
    ProbeResult {
        observations,
        ports,
        warnings,
        outcomes,
    }
}

fn endpoint(
    protocol: &str,
    target: Ipv4Addr,
    opcua: &opcua::ProbeSettings,
    ads: &AdsSettings,
) -> String {
    match protocol {
        "s7" => "tcp/102 (S7 TSAP candidates)".into(),
        "ethernet-ip" => "tcp+udp/44818".into(),
        "bacnet" => "udp/47808".into(),
        "omron-fins" => "tcp+udp/9600".into(),
        "niagara-fox" => "tcp/1911,4911".into(),
        "dnp3" => "tcp/20000".into(),
        "dpws" => "udp/3702 and advertised HTTP/HTTPS XAddrs".into(),
        "iec61850" => "tcp/102 (MMS)".into(),
        "mdns" => "udp/5353 (mDNS / DNS-SD)".into(),
        "modbus-tcp" => "tcp/502".into(),
        "netbios" => "udp/137".into(),
        "smb" => "tcp/445".into(),
        "rpc" => "tcp/135".into(),
        "opc-ua" => format!(
            "opc.tcp/{}",
            if opcua.ports.is_empty() {
                "4840,4841,48400".to_owned()
            } else {
                opcua
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            }
        ),
        "http" => "tcp/80".into(),
        "https" => "tcp/443".into(),
        "beckhoff-ads" if ads.target_net_ids.contains_key(&target) => {
            "tcp/48898 (AMS; configured target NetID)".into()
        }
        "beckhoff-ads" => "udp/48899 and tcp/48898 (AMS)".into(),
        _ => "configured endpoint".into(),
    }
}

fn timeout(protocol: &str) -> &'static str {
    match protocol {
        "s7" => "2s per TSAP connect; 2s per response; 4s per SZL exchange",
        "dnp3" => "2s connect; up to 4s per response exchange",
        "dpws" => "2s WS-Discovery probe; 2s per DPWS metadata request",
        "mdns" => "2s mDNS / DNS-SD browse and resolve",
        "opc-ua" => "4s endpoint request; 5s session; 4s per service request",
        "beckhoff-ads" => "2s per UDP/TCP exchange",
        _ => "2s",
    }
}

fn informational_warning(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("unencrypted channel") || message.contains("differs from")
}

fn diagnostic_stage(protocol: &str, message: &str) -> &'static str {
    let message = message.to_ascii_lowercase();
    if message.contains("tcp connection")
        || message.contains("connection to tcp")
        || message.contains("connect timed out")
    {
        return "connect";
    }
    match protocol {
        "s7" if message.contains("setup communication") => "setup-communication",
        "s7" if message.contains("szl") => "szl-read",
        "s7" if message.contains("tsap") || message.contains("cotp") => "tsap-negotiate",
        "ethernet-ip" if message.contains("cip") => "cip-read",
        "ethernet-ip" => "list-identity",
        "bacnet" if message.contains("property") => "read-property",
        "bacnet" => "device-instance",
        "omron-fins" if message.contains("node-address") => "node-address-negotiate",
        "omron-fins" => "fins-command",
        "niagara-fox" if message.contains("tls") => "tls-hello",
        "niagara-fox" => "fox-hello",
        "dnp3" => "dnp3-read",
        "dpws" if message.contains("metadata") => "metadata-exchange",
        "dpws" if message.contains("resolve") => "ws-discovery-resolve",
        "dpws" => "ws-discovery-probe",
        "iec61850" if message.contains("directory") => "mms-directory",
        "iec61850" => "mms-read",
        "mdns" => "mdns-discovery",
        "modbus-tcp" if message.contains("report server id") || message.contains("0x11") => {
            "modbus-report-server-id"
        }
        "modbus-tcp" => "modbus-read-device-id",
        "melsec" => "read-type-name",
        "netbios" => "node-status",
        "smb" if message.contains("identity") || message.contains("challenge") => "session-setup",
        "smb" => "negotiate",
        "rpc" => "endpoint-mapper-bind",
        "opc-ua" if message.contains("endpoint") => "get-endpoints",
        "opc-ua" if message.contains("session") || message.contains("authentication") => {
            "activate-session"
        }
        "opc-ua" if message.contains("buildinfo") => "read-build-info",
        "opc-ua" if message.contains("asset") || message.contains("alias") => "asset-discovery",
        "opc-ua" => "opc-ua-service",
        "http" | "https" if message.contains("body") => "read-response-body",
        "http" | "https" => "get-root",
        "beckhoff-ads" if message.contains("readstate") => "read-state",
        "beckhoff-ads" if message.contains("readdeviceinfo") => "read-device-info",
        "beckhoff-ads" => "ams-exchange",
        _ => "probe",
    }
}

fn connection_refused(message: &str) -> bool {
    message.to_ascii_lowercase().contains("connection refused")
}

fn timed_out(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("timed out") || message.contains("timeout")
}

fn peer_closed(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("connection reset")
        || message.contains("connection closed")
        || message.contains("peer closed")
}

fn classify_result(
    protocol: &str,
    endpoint: &str,
    cancelled: &AtomicBool,
    result: &Result<Option<Finding>, String>,
) -> (ProbeStatus, &'static str, Vec<String>) {
    match result {
        Ok(Some(finding)) if protocol == "beckhoff-ads" && cancelled.load(Ordering::Relaxed) => (
            ProbeStatus::Cancelled,
            "collection",
            finding.warnings.clone(),
        ),
        Ok(Some(finding))
            if finding
                .warnings
                .iter()
                .all(|warning| informational_warning(warning)) =>
        {
            (ProbeStatus::Success, "probe", finding.warnings.clone())
        }
        Ok(Some(finding)) => (ProbeStatus::Partial, "collection", finding.warnings.clone()),
        Ok(None) if cancelled.load(Ordering::Relaxed) => (
            ProbeStatus::Cancelled,
            "probe",
            vec!["Probe cancelled before a response was collected.".into()],
        ),
        Ok(None) => (
            ProbeStatus::NoResponse,
            "response",
            vec![format!(
                "No response received from {endpoint} (timeout {}).",
                timeout(protocol)
            )],
        ),
        Err(error) if connection_refused(error) || timed_out(error) || peer_closed(error) => (
            ProbeStatus::NoResponse,
            if connection_refused(error) {
                "connect"
            } else {
                "response"
            },
            vec![error.clone()],
        ),
        Err(error) if cancelled.load(Ordering::Relaxed) && error.contains("cancelled") => (
            ProbeStatus::Cancelled,
            diagnostic_stage(protocol, error),
            vec![error.clone()],
        ),
        Err(error) => (
            ProbeStatus::Failure,
            diagnostic_stage(protocol, error),
            vec![error.clone()],
        ),
    }
}

type CompletedProbes = Mutex<Vec<(usize, Result<Option<Finding>, String>)>>;
type BoxedProbe<'a> = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

#[allow(clippy::too_many_arguments)]
fn build_probes<'a>(
    target: Ipv4Addr,
    selection: Selection,
    opcua: &'a opcua::ProbeSettings,
    ads_settings: &'a AdsSettings,
    cancelled: &'a AtomicBool,
    dpws_discovery: Option<DpwsDiscoveryMatch>,
    mdns_discovery: Option<MdnsDiscoveryMatch>,
    melsec_endpoints: &'a [MelsecEndpoint],
    first_melsec_probe: usize,
    completed: &'a CompletedProbes,
) -> Vec<BoxedProbe<'a>> {
    let mut probes = Vec::new();
    push_probe(
        &mut probes,
        selection.s7,
        0,
        || s7::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.enip,
        1,
        || enip::probe(target, selection.io_link),
        completed,
    );
    push_probe(
        &mut probes,
        selection.bacnet,
        2,
        || bacnet::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.fins,
        3,
        || fins::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.fox,
        4,
        || fox::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.dnp3,
        5,
        || dnp3::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.iec61850,
        6,
        || iec61850::probe(target, iec61850::PORT),
        completed,
    );
    push_probe(
        &mut probes,
        selection.netbios,
        7,
        || netbios::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.smb,
        8,
        || smb::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.rpc,
        9,
        || rpc::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.opcua,
        10,
        || opcua::probe(target, opcua),
        completed,
    );
    push_probe(
        &mut probes,
        selection.http,
        11,
        || http::probe(target, 80, false),
        completed,
    );
    push_probe(
        &mut probes,
        selection.http,
        12,
        || http::probe(target, 443, true),
        completed,
    );
    push_probe(
        &mut probes,
        selection.ads,
        13,
        || async move {
            let mut checkpoint = |finding| store_probe_result(13, Ok(finding), completed);
            ads::probe(target, ads_settings, cancelled, &mut checkpoint).await
        },
        completed,
    );
    push_probe(
        &mut probes,
        selection.modbus_tcp,
        14,
        || modbus::probe(target),
        completed,
    );
    push_probe(
        &mut probes,
        selection.dpws,
        15,
        || dpws::probe_with_discovery(target, dpws_discovery, cancelled),
        completed,
    );
    push_probe(
        &mut probes,
        selection.mdns,
        16,
        || mdns::probe_with_discovery(target, mdns_discovery, cancelled),
        completed,
    );
    let candidate = melsec_endpoints.len() > 1;
    for (index, &endpoint) in melsec_endpoints.iter().enumerate() {
        push_probe(
            &mut probes,
            true,
            first_melsec_probe + index,
            || melsec::probe(target, endpoint, cancelled, candidate),
            completed,
        );
    }
    probes
}

fn push_probe<'a, F>(
    probes: &mut Vec<BoxedProbe<'a>>,
    enabled: bool,
    index: usize,
    make_probe: impl FnOnce() -> F,
    completed: &'a CompletedProbes,
) where
    F: Future<Output = Result<Option<Finding>, String>> + Send + 'a,
{
    if enabled {
        probes.push(Box::pin(collect_probe(index, make_probe(), completed)));
    }
}

async fn join_probes(mut probes: Vec<BoxedProbe<'_>>) {
    std::future::poll_fn(|cx| {
        let mut index = 0;
        while index < probes.len() {
            if probes[index].as_mut().poll(cx).is_ready() {
                drop(probes.swap_remove(index));
            } else {
                index += 1;
            }
        }
        if probes.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

async fn collect_probe(
    index: usize,
    probe: impl Future<Output = Result<Option<Finding>, String>>,
    completed: &CompletedProbes,
) {
    store_probe_result(index, probe.await, completed);
}

fn store_probe_result(
    index: usize,
    result: Result<Option<Finding>, String>,
    completed: &CompletedProbes,
) {
    let mut completed = completed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, current)) = completed.iter_mut().find(|(key, _)| *key == index) {
        *current = result;
    } else {
        completed.push((index, result));
    }
}

fn port(protocol: &str, number: u16, source: Source, raw: Value) -> Port {
    Port {
        key: format!("{protocol}:{number}"),
        source: source.label().into(),
        interface_key: None,
        port_id: Some(number.to_string()),
        description: Some(source.label().into()),
        mac_address: None,
        vlans: vec![],
        raw,
    }
}

fn text(bytes: &[u8]) -> Option<String> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let value = String::from_utf8_lossy(&bytes[..end]).trim().to_owned();
    (!value.is_empty()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    async fn mark_polled(polled: std::sync::Arc<AtomicBool>) -> Result<Option<Finding>, String> {
        polled.store(true, Ordering::Relaxed);
        Ok(None)
    }

    // Windows itself can answer SMB, RPC, and NetBIOS on loopback, so only a
    // Linux loopback target is genuinely empty.
    fn loopback_selection() -> Selection {
        Selection {
            netbios: !cfg!(windows),
            smb: !cfg!(windows),
            rpc: !cfg!(windows),
            http: false,
            ads: false,
            ..Selection::default()
        }
    }

    #[tokio::test]
    async fn empty_loopback_scan_is_safe() {
        let _network = crate::network_test_lock().await;
        let selection = loopback_selection();
        let result = scan(
            Ipv4Addr::LOCALHOST,
            Some("00:11:22:33:44:55"),
            selection,
            &opcua::ProbeSettings::default(),
        )
        .await;
        assert!(result.observations.is_empty());
        assert!(result.ports.is_empty());
        assert_eq!(result.outcomes.len(), selection.labels().len());
        assert_eq!(
            result
                .outcomes
                .iter()
                .any(|outcome| outcome.protocol == "smb"),
            selection.smb
        );
        assert_eq!(
            result
                .outcomes
                .iter()
                .any(|outcome| outcome.protocol == "rpc"),
            selection.rpc
        );
        assert!(result.outcomes.iter().all(|outcome| {
            matches!(
                outcome.status,
                ProbeStatus::NoResponse | ProbeStatus::Failure
            ) && !outcome.messages.is_empty()
        }));
        assert!(
            result
                .outcomes
                .iter()
                .filter(|outcome| outcome.status == ProbeStatus::NoResponse)
                .all(|outcome| {
                    !outcome.messages.is_empty()
                        && (!outcome.messages[0].starts_with("No response received")
                            || outcome.messages[0].contains(&outcome.endpoint)
                                && outcome.messages[0].contains(outcome.timeout))
                })
        );
        assert!(text(b"  value\0ignored").as_deref() == Some("value"));
        assert_eq!(text(b" \0"), None);
        assert_eq!(hex(&[0xaa, 0x01]), "AA01");
    }

    #[tokio::test]
    async fn disabled_protocols_do_not_probe() {
        let selection = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: false,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: false,
        };
        assert!(!selection.any());
        assert!(selection.labels().is_empty());
        let result = scan(
            Ipv4Addr::LOCALHOST,
            Some("00:11:22:33:44:55"),
            selection,
            &opcua::ProbeSettings::default(),
        )
        .await;
        assert!(result.observations.is_empty());
        assert!(result.ports.is_empty());
        assert!(result.warnings.is_empty());
        assert!(result.outcomes.is_empty());
    }

    #[tokio::test]
    async fn cancellation_retains_completed_protocols_while_dropping_silent_ones() {
        let _network = crate::network_test_lock().await;
        let fox = TcpListener::bind((Ipv4Addr::LOCALHOST, 1911))
            .await
            .unwrap();
        let fox_alt = TcpListener::bind((Ipv4Addr::LOCALHOST, 4911))
            .await
            .unwrap();
        let _silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 47808)).await.unwrap();
        let cancelled = AtomicBool::new(false);
        let responder = async {
            for listener in [&fox, &fox_alt] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let hello = b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n";
                let mut request = vec![0; hello.len()];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, hello);
                stream
                    .write_all(b"fox a 0\n{\nhostName=s:PLC\n};;\n")
                    .await
                    .unwrap();
                // Both client connections must close before cancelling: a sent reply
                // or a short sleep does not establish that the whole probe completed.
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
            cancelled.store(true, Ordering::Relaxed);
        };
        let selection = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: true,
            fins: false,
            fox: true,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: false,
        };
        let settings = opcua::ProbeSettings::default();
        let ads_settings = AdsSettings::default();
        let (result, ()) = tokio::time::timeout(TIMEOUT, async {
            tokio::join!(
                scan_with_cancellation(
                    Ipv4Addr::LOCALHOST,
                    None,
                    selection,
                    &settings,
                    &ads_settings,
                    &cancelled,
                ),
                responder
            )
        })
        .await
        .expect("scan did not cancel before the silent probe timeout");
        assert_eq!(result.observations.len(), 1);
        assert_eq!(result.observations[0].source, Source::NiagaraFox);
        assert_eq!(result.observations[0].fields["name"], "PLC");
        assert_eq!(result.ports.len(), 2);
        assert_eq!(result.outcomes[0].status, ProbeStatus::Cancelled);
        assert_eq!(result.outcomes[1].protocol, "niagara-fox");
        assert_eq!(result.outcomes[1].status, ProbeStatus::Success);
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("cancelled"))
        );
    }

    #[tokio::test]
    async fn ads_cancellation_retains_completed_device_info_before_state_reply() {
        let _network = crate::network_test_lock().await;
        const TCP_PORT: u16 = 48_898;
        const UDP_PORT: u16 = 48_899;
        const COOKIE: u32 = 0x7114_6603;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, UDP_PORT))
            .await
            .unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, TCP_PORT))
            .await
            .unwrap();
        let cancelled = AtomicBool::new(false);
        let responder_cancelled = &cancelled;
        let responder = async {
            let mut request = [0; 24];
            let (length, peer) = udp.recv_from(&mut request).await.unwrap();
            assert_eq!(length, request.len());
            let mut discovery = Vec::from(COOKIE.to_le_bytes());
            discovery.extend(0_u32.to_le_bytes());
            discovery.extend(0x8000_0001_u32.to_le_bytes());
            discovery.extend([127, 0, 0, 1, 1, 1]);
            discovery.extend(0_u16.to_le_bytes());
            discovery.extend(0_u32.to_le_bytes());
            udp.send_to(&discovery, peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut prefix = [0; 6];
            stream.read_exact(&mut prefix).await.unwrap();
            let frame_length = u32::from_le_bytes(prefix[2..6].try_into().unwrap()) as usize;
            let mut request = vec![0; frame_length];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(u16::from_le_bytes(request[16..18].try_into().unwrap()), 1);

            let mut data = Vec::from(0_u32.to_le_bytes());
            data.extend([3, 1]);
            data.extend(4021_u16.to_le_bytes());
            data.extend(b"Test PLC".iter().copied());
            data.resize(24, 0);
            let mut frame = prefix.to_vec();
            frame.extend_from_slice(&request);
            let response = ads_test_response(&frame, &data);
            stream.write_all(&response).await.unwrap();

            stream.read_exact(&mut prefix).await.unwrap();
            let frame_length = u32::from_le_bytes(prefix[2..6].try_into().unwrap()) as usize;
            let mut request = vec![0; frame_length];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(u16::from_le_bytes(request[16..18].try_into().unwrap()), 4);
            responder_cancelled.store(true, Ordering::Relaxed);
        };
        let selection = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: false,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: true,
        };
        let settings = opcua::ProbeSettings::default();
        let ads_settings = AdsSettings::from_config(None, &BTreeMap::new(), &[851]).unwrap();
        let (result, ()) = tokio::join!(
            scan_with_cancellation(
                Ipv4Addr::LOCALHOST,
                Some("00:11:22:33:44:55"),
                selection,
                &settings,
                &ads_settings,
                &cancelled,
            ),
            responder,
        );
        assert_eq!(result.observations.len(), 1);
        let observation = &result.observations[0];
        assert_eq!(observation.source, Source::BeckhoffAds);
        assert_eq!(observation.fields["runtimeName"], "Test PLC");
        assert_eq!(observation.fields["runtimeVersion"], "3.1.4021");
        assert_eq!(observation.raw["runtimePrimaryAmsPort"], 851);
        assert_eq!(observation.raw["collectionStatus"], "cancelled");
        assert_eq!(
            observation.raw["endpoints"][0]["readState"]["outcome"],
            "cancelled"
        );
    }

    #[tokio::test]
    async fn ads_read_state_warning_is_reported_as_partial_without_cancellation() {
        let _network = crate::network_test_lock().await;
        const TCP_PORT: u16 = 48_898;
        const UDP_PORT: u16 = 48_899;
        const COOKIE: u32 = 0x7114_6603;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, UDP_PORT))
            .await
            .unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, TCP_PORT))
            .await
            .unwrap();
        let cancelled = AtomicBool::new(false);
        let responder = async {
            let mut request = [0; 24];
            let (length, peer) = udp.recv_from(&mut request).await.unwrap();
            assert_eq!(length, request.len());
            let mut discovery = Vec::from(COOKIE.to_le_bytes());
            discovery.extend(0_u32.to_le_bytes());
            discovery.extend(0x8000_0001_u32.to_le_bytes());
            discovery.extend([127, 0, 0, 1, 1, 1]);
            discovery.extend(0_u16.to_le_bytes());
            discovery.extend(0_u32.to_le_bytes());
            udp.send_to(&discovery, peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            for (expected_command, data) in [
                (1, {
                    let mut data = Vec::from([3, 1]);
                    data.extend(4021_u16.to_le_bytes());
                    data.extend(b"Test PLC".iter().copied());
                    data.resize(24, 0);
                    data
                }),
                (4, Vec::from(0_u32.to_le_bytes())),
            ] {
                let mut prefix = [0; 6];
                stream.read_exact(&mut prefix).await.unwrap();
                let frame_length = u32::from_le_bytes(prefix[2..6].try_into().unwrap()) as usize;
                let mut request = vec![0; frame_length];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(
                    u16::from_le_bytes(request[16..18].try_into().unwrap()),
                    expected_command
                );

                let mut frame = prefix.to_vec();
                frame.extend_from_slice(&request);
                stream
                    .write_all(&ads_test_response(&frame, &data))
                    .await
                    .unwrap();
            }
        };
        let selection = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: false,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: true,
        };
        let settings = opcua::ProbeSettings::default();
        let ads_settings = AdsSettings::from_config(None, &BTreeMap::new(), &[851]).unwrap();
        let (result, ()) = tokio::join!(
            scan_with_cancellation(
                Ipv4Addr::LOCALHOST,
                Some("00:11:22:33:44:55"),
                selection,
                &settings,
                &ads_settings,
                &cancelled,
            ),
            responder,
        );

        assert_eq!(result.observations.len(), 1);
        assert_eq!(result.outcomes[0].status, ProbeStatus::Partial);
        assert_eq!(
            result.observations[0].raw["endpoints"][0]["readState"]["outcome"],
            "invalid-response"
        );
        assert!(!result.outcomes[0].messages.is_empty());
    }

    fn ads_test_response(request: &[u8], data: &[u8]) -> Vec<u8> {
        let request_header = &request[6..38];
        let mut header = Vec::from(&request_header[8..14]);
        header.extend_from_slice(&request_header[14..16]);
        header.extend_from_slice(&request_header[..6]);
        header.extend_from_slice(&request_header[6..8]);
        header.extend_from_slice(&request_header[16..18]);
        header.extend(5_u16.to_le_bytes());
        header.extend((data.len() as u32).to_le_bytes());
        header.extend(0_u32.to_le_bytes());
        header.extend_from_slice(&request_header[28..32]);
        let body_length = header.len() + data.len();
        let mut frame = vec![0, 0];
        frame.extend((body_length as u32).to_le_bytes());
        frame.extend(header);
        frame.extend_from_slice(data);
        frame
    }

    #[tokio::test]
    async fn loopback_scan_collects_findings_and_protocol_errors() {
        let _network = crate::network_test_lock().await;
        let fox = TcpListener::bind((Ipv4Addr::LOCALHOST, 1911))
            .await
            .unwrap();
        let fox_task = tokio::spawn(async move {
            let (mut stream, _) = fox.accept().await.unwrap();
            let mut request = [0; 128];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream
                .write_all(b"fox a 0\n{\nhostName=s:station\n};;\n")
                .await
                .unwrap();
        });
        let bacnet = UdpSocket::bind((Ipv4Addr::LOCALHOST, 47808)).await.unwrap();
        let bacnet_task = tokio::spawn(async move {
            let mut request = [0; 17];
            let (_, peer) = bacnet.recv_from(&mut request).await.unwrap();
            bacnet.send_to(&[0; 9], peer).await.unwrap();
        });
        let result = scan(
            Ipv4Addr::LOCALHOST,
            None,
            loopback_selection(),
            &opcua::ProbeSettings::default(),
        )
        .await;
        assert_eq!(result.observations.len(), 1);
        assert_eq!(result.observations[0].fields["name"], "station");
        assert_eq!(result.observations[0].mac_address, None);
        assert_eq!(result.observations[0].raw["subject"]["kind"], "endpoint");
        assert_eq!(result.observations[0].raw["listeners"][0]["port"], 1911);
        assert_eq!(result.ports.len(), 1);
        let outcomes: std::collections::BTreeMap<&str, ProbeStatus> = result
            .outcomes
            .iter()
            .map(|outcome| (outcome.protocol, outcome.status))
            .collect();
        assert_eq!(outcomes["niagara-fox"], ProbeStatus::Success);
        assert!(matches!(
            outcomes["s7"],
            ProbeStatus::NoResponse | ProbeStatus::Failure
        ));
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("BACnet"))
        );
        fox_task.await.unwrap();
        bacnet_task.await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_fox_reply_is_a_protocol_failure() {
        let _network = crate::network_test_lock().await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 1911))
            .await
            .unwrap();
        let responder = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let selection = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: true,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: false,
        };
        let result = scan(
            Ipv4Addr::LOCALHOST,
            None,
            selection,
            &opcua::ProbeSettings::default(),
        )
        .await;

        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].status, ProbeStatus::NoResponse);
        assert!(!result.outcomes[0].messages.is_empty());
        responder.await.unwrap();
    }

    #[test]
    fn probe_status_labels_match_diagnostic_contract() {
        for (status, expected) in [
            (ProbeStatus::Success, "SUCCESS"),
            (ProbeStatus::Partial, "PARTIAL"),
            (ProbeStatus::NoResponse, "NO_RESPONSE"),
            (ProbeStatus::Failure, "FAIL"),
            (ProbeStatus::Cancelled, "CANCELLED"),
        ] {
            assert_eq!(status.label(), expected);
        }
    }

    #[test]
    fn classifies_protocol_results_by_response_and_cancellation_state() {
        let endpoint = "tcp/44818";
        let active = AtomicBool::new(false);
        let cancelled = AtomicBool::new(true);
        let informational = Finding {
            source: Source::OpcUa,
            fields: BTreeMap::new(),
            raw: serde_json::json!({}),
            ports: Vec::new(),
            warnings: vec!["server value differs from identity".into()],
        };
        let result = Ok(Some(informational));
        assert_eq!(
            classify_result("opc-ua", endpoint, &active, &result).0,
            ProbeStatus::Success
        );

        let partial = Finding {
            source: Source::OpcUa,
            fields: BTreeMap::new(),
            raw: serde_json::json!({}),
            ports: Vec::new(),
            warnings: vec!["malformed property response".into()],
        };
        let result = Ok(Some(partial));
        assert_eq!(
            classify_result("opc-ua", endpoint, &active, &result).0,
            ProbeStatus::Partial
        );

        assert_eq!(
            classify_result("opc-ua", endpoint, &active, &Ok(None)).0,
            ProbeStatus::NoResponse
        );
        assert_eq!(
            classify_result("opc-ua", endpoint, &cancelled, &Ok(None)).0,
            ProbeStatus::Cancelled
        );
        assert_eq!(
            classify_result("s7", endpoint, &active, &Err("connection refused".into())).1,
            "connect"
        );
        assert_eq!(
            classify_result("s7", endpoint, &active, &Err("response timed out".into())).0,
            ProbeStatus::NoResponse
        );
        assert_eq!(
            classify_result("s7", endpoint, &active, &Err("peer closed".into())).0,
            ProbeStatus::NoResponse
        );
        assert_eq!(
            classify_result("s7", endpoint, &active, &Err("malformed response".into())).0,
            ProbeStatus::Failure
        );
        assert_eq!(
            classify_result(
                "s7",
                endpoint,
                &cancelled,
                &Err("operation cancelled".into())
            )
            .0,
            ProbeStatus::Cancelled
        );
        let ads = Ok(Some(Finding {
            source: Source::BeckhoffAds,
            fields: BTreeMap::new(),
            raw: serde_json::json!({}),
            ports: Vec::new(),
            warnings: Vec::new(),
        }));
        assert_eq!(
            classify_result("beckhoff-ads", endpoint, &cancelled, &ads).0,
            ProbeStatus::Cancelled
        );
    }

    #[tokio::test]
    async fn pre_cancelled_ads_scan_does_not_start_a_probe() {
        let selection = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: false,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: true,
        };
        let result = scan_with_cancellation(
            Ipv4Addr::LOCALHOST,
            None,
            selection,
            &opcua::ProbeSettings::default(),
            &AdsSettings::default(),
            &AtomicBool::new(true),
        )
        .await;
        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].status, ProbeStatus::Cancelled);
        assert!(result.ports.is_empty());
    }

    #[test]
    fn diagnostic_endpoints_follow_configured_listener_scope() {
        let target = Ipv4Addr::new(192, 0, 2, 10);
        let opcua = opcua::ProbeSettings {
            ports: vec![4840, 48400],
            ..opcua::ProbeSettings::default()
        };
        let ads = AdsSettings::default();
        assert_eq!(
            endpoint("opc-ua", target, &opcua, &ads),
            "opc.tcp/4840,48400"
        );
        assert_eq!(
            endpoint("beckhoff-ads", target, &opcua, &ads),
            "udp/48899 and tcp/48898 (AMS)"
        );

        let configured_ads = AdsSettings {
            target_net_ids: BTreeMap::from([(target, [10, 0, 0, 1, 1, 1])]),
            ..AdsSettings::default()
        };
        assert_eq!(
            endpoint("beckhoff-ads", target, &opcua, &configured_ads),
            "tcp/48898 (AMS; configured target NetID)"
        );
        assert_eq!(
            endpoint("unknown", target, &opcua, &ads),
            "configured endpoint"
        );
        assert_eq!(timeout("unknown"), "2s");
    }

    #[test]
    fn serial_claims_preserve_protocol_evidence_and_ignore_absent_serials() {
        let mut raw = serde_json::Map::new();
        ensure_serial_claim(&BTreeMap::new(), &mut raw);
        assert!(raw.get("serialClaim").is_none());

        let fields = BTreeMap::from([
            ("serialNumber".into(), serde_json::json!("SN-1")),
            ("vendor".into(), serde_json::json!("Example Vendor")),
        ]);
        ensure_serial_claim(&fields, &mut raw);
        assert_eq!(
            raw["serialClaim"],
            serde_json::json!({
                "scope": "device",
                "issuer": "Example Vendor",
                "original": "SN-1",
                "encoding": "protocol-text",
                "normalizationVersion": 1,
            })
        );

        raw["serialClaim"] = serde_json::json!({"scope": "protocol"});
        ensure_serial_claim(&fields, &mut raw);
        assert_eq!(raw["serialClaim"]["scope"], "protocol");
    }

    #[test]
    fn each_protocol_selection_is_independently_selectable() {
        let disabled = Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: false,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: false,
        };
        assert!(!disabled.any());

        let mut selections = [disabled; 14];
        selections[0].s7 = true;
        selections[1].enip = true;
        selections[2].bacnet = true;
        selections[3].fins = true;
        selections[4].fox = true;
        selections[5].dnp3 = true;
        selections[6].iec61850 = true;
        selections[7].modbus_tcp = true;
        selections[8].netbios = true;
        selections[9].smb = true;
        selections[10].rpc = true;
        selections[11].http = true;
        selections[12].opcua = true;
        selections[13].ads = true;

        for (selection, expected) in selections.into_iter().zip([
            vec!["S7"],
            vec!["EtherNet/IP"],
            vec!["BACnet"],
            vec!["FINS"],
            vec!["Fox"],
            vec!["DNP3"],
            vec!["IEC 61850"],
            vec!["Modbus TCP"],
            vec!["NetBIOS"],
            vec!["SMB"],
            vec!["RPC"],
            vec!["HTTP", "HTTPS"],
            vec!["OPC UA"],
            vec!["Beckhoff ADS"],
        ]) {
            assert!(selection.any());
            assert_eq!(selection.labels(), expected);
        }
    }

    #[test]
    fn warning_and_transport_error_classifiers_cover_protocol_wording() {
        for (message, expected) in [
            ("Unencrypted channel", true),
            ("reported value differs from configured value", true),
            ("property is unavailable", false),
        ] {
            assert_eq!(informational_warning(message), expected);
        }

        for (message, refused, expected_timeout, closed) in [
            ("connection refused", true, false, false),
            ("timed out", false, true, false),
            ("timeout", false, true, false),
            ("connection reset", false, false, true),
            ("connection closed", false, false, true),
            ("peer closed the stream", false, false, true),
            ("malformed response", false, false, false),
        ] {
            assert_eq!(connection_refused(message), refused);
            assert_eq!(timed_out(message), expected_timeout);
            assert_eq!(peer_closed(message), closed);
        }
    }

    #[tokio::test]
    async fn disabled_probe_is_not_polled_and_enabled_probe_is_collected() {
        let polled = std::sync::Arc::new(AtomicBool::new(false));
        let completed = Mutex::new(Vec::new());
        let mut probes = Vec::new();
        push_probe(
            &mut probes,
            false,
            0,
            || mark_polled(std::sync::Arc::clone(&polled)),
            &completed,
        );
        assert!(probes.is_empty());
        join_probes(probes).await;
        assert!(!polled.load(Ordering::Relaxed));

        let mut probes = Vec::new();
        push_probe(
            &mut probes,
            true,
            0,
            || mark_polled(std::sync::Arc::clone(&polled)),
            &completed,
        );
        assert_eq!(probes.len(), 1);
        join_probes(probes).await;
        assert!(polled.load(Ordering::Relaxed));
        assert_eq!(completed.lock().unwrap().len(), 1);
    }

    #[test]
    fn probe_results_replace_duplicate_indices() {
        let completed = Mutex::new(Vec::new());
        store_probe_result(1, Ok(None), &completed);
        store_probe_result(2, Err("other probe".into()), &completed);
        store_probe_result(1, Err("replacement".into()), &completed);

        let completed = completed.lock().unwrap();
        assert_eq!(completed.len(), 2);
        assert_eq!(
            completed[0].1.as_ref().err().map(String::as_str),
            Some("replacement")
        );
        assert_eq!(
            completed[1].1.as_ref().err().map(String::as_str),
            Some("other probe")
        );
    }

    #[test]
    fn diagnostic_stages_identify_each_protocol_exchange() {
        for (protocol, message, expected) in [
            ("s7", "setup communication rejected", "setup-communication"),
            ("s7", "SZL rejected", "szl-read"),
            ("s7", "TSAP rejected", "tsap-negotiate"),
            ("s7", "COTP rejected", "tsap-negotiate"),
            ("s7", "other", "probe"),
            ("ethernet-ip", "CIP rejected", "cip-read"),
            ("ethernet-ip", "other", "list-identity"),
            ("bacnet", "property rejected", "read-property"),
            ("bacnet", "other", "device-instance"),
            (
                "omron-fins",
                "node-address rejected",
                "node-address-negotiate",
            ),
            ("omron-fins", "other", "fins-command"),
            ("niagara-fox", "TLS rejected", "tls-hello"),
            ("niagara-fox", "other", "fox-hello"),
            ("dnp3", "other", "dnp3-read"),
            ("dpws", "DPWS metadata failed", "metadata-exchange"),
            (
                "dpws",
                "WS-Discovery Resolve failed",
                "ws-discovery-resolve",
            ),
            ("dpws", "other", "ws-discovery-probe"),
            ("iec61850", "directory rejected", "mms-directory"),
            ("iec61850", "other", "mms-read"),
            ("mdns", "other", "mdns-discovery"),
            (
                "modbus-tcp",
                "Report Server ID (FC 0x11) failed",
                "modbus-report-server-id",
            ),
            ("modbus-tcp", "other", "modbus-read-device-id"),
            ("melsec", "invalid response", "read-type-name"),
            ("netbios", "other", "node-status"),
            ("smb", "identity rejected", "session-setup"),
            ("smb", "NTLM challenge rejected", "session-setup"),
            ("smb", "other", "negotiate"),
            ("rpc", "other", "endpoint-mapper-bind"),
            ("opc-ua", "endpoint rejected", "get-endpoints"),
            ("opc-ua", "session rejected", "activate-session"),
            ("opc-ua", "authentication rejected", "activate-session"),
            ("opc-ua", "BuildInfo rejected", "read-build-info"),
            ("opc-ua", "asset rejected", "asset-discovery"),
            ("opc-ua", "alias rejected", "asset-discovery"),
            ("opc-ua", "other", "opc-ua-service"),
            ("http", "body rejected", "read-response-body"),
            ("http", "other", "get-root"),
            ("https", "body rejected", "read-response-body"),
            ("https", "other", "get-root"),
            ("beckhoff-ads", "ReadState rejected", "read-state"),
            (
                "beckhoff-ads",
                "ReadDeviceInfo rejected",
                "read-device-info",
            ),
            ("beckhoff-ads", "other", "ams-exchange"),
            ("unknown", "other", "probe"),
            ("unknown", "TCP connection refused", "connect"),
            ("unknown", "connection to TCP endpoint failed", "connect"),
            ("unknown", "connect timed out", "connect"),
        ] {
            assert_eq!(
                diagnostic_stage(protocol, message),
                expected,
                "{protocol}: {message}"
            );
        }
    }

    fn melsec_success_response(model: &[u8; 16], model_code: u16) -> Vec<u8> {
        let mut response = vec![0; 29];
        response[..7].copy_from_slice(&[0xd0, 0x00, 0x00, 0xff, 0xff, 0x03, 0x00]);
        response[7..9].copy_from_slice(&20_u16.to_le_bytes());
        response[11..27].copy_from_slice(model);
        response[27..29].copy_from_slice(&model_code.to_le_bytes());
        response
    }

    fn no_native_selection() -> Selection {
        Selection {
            s7: false,
            enip: false,
            io_link: false,
            bacnet: false,
            fins: false,
            fox: false,
            dnp3: false,
            dpws: false,
            iec61850: false,
            mdns: false,
            modbus_tcp: false,
            netbios: false,
            smb: false,
            rpc: false,
            http: false,
            opcua: false,
            ads: false,
        }
    }

    #[tokio::test]
    async fn scan_with_melsec_collects_endpoint_scoped_observation_and_diagnostic_stage() {
        let _network = crate::network_test_lock().await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 15];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&melsec_success_response(b"Q02UCPU         ", 0x0263))
                .await
                .unwrap();
        });

        let result = scan_with_melsec(
            Ipv4Addr::LOCALHOST,
            Some("00:11:22:33:44:55"),
            no_native_selection(),
            &opcua::ProbeSettings::default(),
            &AdsSettings::default(),
            &AtomicBool::new(false),
            Some(MelsecEndpoint {
                port,
                transport: MelsecTransport::Tcp,
            }),
        )
        .await;
        server.await.unwrap();

        assert_eq!(result.observations.len(), 1);
        let observation = &result.observations[0];
        assert_eq!(observation.source, Source::Melsec);
        assert_eq!(observation.raw["modelName"], "Q02UCPU");
        assert_eq!(observation.raw["family"], "MELSEC-Q");
        assert_eq!(observation.raw["subject"]["kind"], "endpoint");
        assert_eq!(observation.raw["subject"]["ipAddress"], "127.0.0.1");
        assert_eq!(result.ports.len(), 1);
        assert_eq!(result.ports[0].key, format!("tcp:{port}"));
        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].source, Source::Melsec);
        assert_eq!(result.outcomes[0].protocol, "melsec");
        assert_eq!(result.outcomes[0].status, ProbeStatus::Success);
        assert_eq!(result.outcomes[0].endpoint, format!("tcp/{port}"));
        assert_eq!(result.outcomes[0].stage, "read-type-name");
    }

    #[tokio::test]
    async fn scan_with_melsec_endpoints_handles_multi_endpoint_udp_and_non_unicast_targets() {
        let _network = crate::network_test_lock().await;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let udp_server = tokio::spawn(async move {
            let mut request = [0; 15];
            let (len, peer) = udp.recv_from(&mut request).await.unwrap();
            assert_eq!(len, request.len());
            udp.send_to(&melsec_success_response(b"L02CPU          ", 0x0541), peer)
                .await
                .unwrap();
        });
        let unrelated = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let unrelated_port = unrelated.local_addr().unwrap().port();
        let unrelated_server = tokio::spawn(async move {
            let (mut stream, _) = unrelated.accept().await.unwrap();
            let mut request = [0; 15];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(b"HTTP/1.1 400 Bad Request").await.unwrap();
        });

        let endpoints = [
            MelsecEndpoint {
                port: udp_port,
                transport: MelsecTransport::Udp,
            },
            MelsecEndpoint {
                port: unrelated_port,
                transport: MelsecTransport::Tcp,
            },
        ];
        let result = scan_with_melsec_endpoints(
            Ipv4Addr::LOCALHOST,
            None,
            no_native_selection(),
            &opcua::ProbeSettings::default(),
            &AdsSettings::default(),
            &AtomicBool::new(false),
            &endpoints,
        )
        .await;
        udp_server.await.unwrap();
        unrelated_server.await.unwrap();

        assert_eq!(result.observations.len(), 1);
        assert_eq!(result.observations[0].raw["family"], "MELSEC-L");
        assert_eq!(result.outcomes.len(), 2);
        assert_eq!(result.outcomes[0].endpoint, format!("udp/{udp_port}"));
        assert_eq!(result.outcomes[0].status, ProbeStatus::Success);
        assert_eq!(result.outcomes[0].stage, "read-type-name");
        assert_eq!(result.outcomes[1].endpoint, format!("tcp/{unrelated_port}"));
        assert_eq!(result.outcomes[1].status, ProbeStatus::NoResponse);
        assert_eq!(result.outcomes[1].stage, "read-type-name");

        let multicast = scan_with_melsec_endpoints(
            Ipv4Addr::new(224, 0, 0, 1),
            None,
            no_native_selection(),
            &opcua::ProbeSettings::default(),
            &AdsSettings::default(),
            &AtomicBool::new(false),
            &MELSEC_DEFAULT_ENDPOINTS,
        )
        .await;
        assert!(multicast.observations.is_empty());
        assert!(multicast.outcomes.is_empty());
        assert!(!melsec_unicast(Ipv4Addr::UNSPECIFIED));
        assert!(!melsec_unicast(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(melsec_unicast(Ipv4Addr::LOCALHOST));
        assert_eq!(MelsecTransport::Tcp.as_str(), "tcp");
        assert_eq!(MelsecTransport::Udp.as_str(), "udp");
    }

    #[tokio::test]
    async fn scan_with_discovery_omits_serial_claim_for_mdns_findings() {
        let mut selection = no_native_selection();
        selection.mdns = true;
        let pre = mdns::fixture_match_for_target(Ipv4Addr::LOCALHOST, "MDNS-SN-42");
        let result = scan_with_discovery_and_melsec(
            Ipv4Addr::LOCALHOST,
            Some("02:00:00:00:00:42"),
            selection,
            &opcua::ProbeSettings::default(),
            &AdsSettings::default(),
            &AtomicBool::new(false),
            None,
            Some(pre),
            &[],
        )
        .await;
        assert_eq!(result.observations.len(), 1);
        let obs = &result.observations[0];
        assert_eq!(obs.source, Source::Mdns);
        assert_eq!(obs.fields["serialNumber"], "MDNS-SN-42");
        assert!(obs.raw.get("serialClaim").is_none());
    }
}
