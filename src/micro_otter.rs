//! Micro-Otter host inventory projection and mandatory Post-Quantum TLS 1.3 discovery client.
//!
//! Shared by both local scanner host self-reporting (`source: "self-report"`) and active remote
//! Micro-Otter endpoint queries (`source: "micro-otter"` over PQ-TLS 1.3 `GET /api/v1/all`).
//! Every embedded `raw.microOtterInventory` payload is validated directly against the canonical
//! `micro-otter/contracts/inventory-v1.schema.json` schema and sanitized to ensure no secret-like
//! object keys leak into Otter scan exports.

use crate::contract::{
    Device, NetworkInterface, Observation, Port, Source, is_secret_like_key, mac_bytes,
    normalize_mac, validate_micro_otter_inventory_json,
};
use crate::discovery::expand_targets;
use crate::profinet::CaptureInterface;
use crate::protocols::ProbeStatus;
use micro_otter::client::{
    ClientAuth, ClientError, ClientTrustPolicy, DEFAULT_CLIENT_PORT, FetchOutcome,
    MicroOtterClient, MicroOtterClientConfig,
};
use micro_otter::config::{AuthMode as AdvertisedAuthMode, DEFAULT_AUTH_USERNAME};
use micro_otter::inventory::{
    CollectorState, InventoryDocument, InventorySection, NetworkInterface as MicroNetworkInterface,
    OsFamily, RootIdentification,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_PORT: u16 = DEFAULT_CLIENT_PORT;
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 10;
pub const MAX_TIMEOUT_SECONDS: u64 = 120;
pub const MAX_CREDENTIALS: usize = 8;
pub const MAX_PEM_BYTES: usize = 65_536;
pub const MAX_USERNAME_BYTES: usize = 512;
pub const MAX_PASSWORD_BYTES: usize = 4_096;
pub const MAX_PINNED_FINGERPRINTS: usize = 1_024;
pub const MAX_TARGETS: usize = 1_024;
const MAX_TEXT_LEN: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    None,
    Password,
    MtlsPq,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Password => "password",
            Self::MtlsPq => "mtls_pq",
        }
    }
}

impl fmt::Display for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "password" => Ok(Self::Password),
            "mtls_pq" | "mtls-pq" => Ok(Self::MtlsPq),
            other => Err(format!(
                "Invalid Micro-Otter auth mode {other:?}. Expected none, password, or mtls_pq."
            )),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Credential {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<AuthMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_key_pem: Option<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicroOtterCredential")
            .field("auth_mode", &self.auth_mode)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "client_cert_pem_len",
                &self.client_cert_pem.as_ref().map(String::len),
            )
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

pub type Credentials = crate::OneOrMany<Credential>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSettings {
    pub enabled: bool,
    pub port: u16,
    pub auth_mode: Option<AuthMode>,
    pub targets: Vec<String>,
    pub timeout_seconds: u64,
    pub ca_pem: Option<String>,
    pub pinned_fingerprints: BTreeMap<String, String>,
    pub credentials: Vec<Credential>,
}

impl Default for ProbeSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: DEFAULT_PORT,
            auth_mode: None,
            targets: Vec::new(),
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            ca_pem: None,
            pinned_fingerprints: BTreeMap::new(),
            credentials: Vec::new(),
        }
    }
}

impl ProbeSettings {
    /// Returns all configured secret values (passwords and client private keys) for export leak checks.
    pub fn secret_values(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for cred in &self.credentials {
            if let Some(password) = cred.password.as_deref().filter(|v| !v.is_empty()) {
                secrets.push(password.to_owned());
            }
            if let Some(key) = cred.client_key_pem.as_deref().filter(|v| !v.is_empty()) {
                secrets.push(key.to_owned());
            }
        }
        secrets
    }

    pub fn has_trust_config(&self) -> bool {
        self.ca_pem
            .as_deref()
            .is_some_and(|pem| !pem.trim().is_empty())
            || !self.pinned_fingerprints.is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_settings(self)
    }
}

pub fn validate_fingerprint(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(
            "Micro-Otter pinned SHA-256 fingerprint must be 64 hexadecimal characters (optional ':' separators)."
                .into(),
        );
    }
    let mut hex = String::with_capacity(64);
    for ch in trimmed.chars() {
        if ch == ':' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return Err(
                "Micro-Otter pinned SHA-256 fingerprint contains non-hexadecimal characters."
                    .into(),
            );
        }
        hex.push(ch.to_ascii_lowercase());
    }
    if hex.len() != 64 {
        return Err(
            "Micro-Otter pinned SHA-256 fingerprint must contain exactly 64 hexadecimal characters."
                .into(),
        );
    }
    Ok(hex)
}

pub fn validate_pem(label: &str, pem: &str, expected_marker: &str) -> Result<(), String> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty."));
    }
    if pem.len() > MAX_PEM_BYTES {
        return Err(format!("{label} exceeds the {MAX_PEM_BYTES}-byte limit."));
    }
    if pem.contains('\0') {
        return Err(format!("{label} must not contain NUL bytes."));
    }
    if !trimmed.contains(expected_marker) {
        return Err(format!("{label} must be PEM-encoded ({expected_marker})."));
    }
    Ok(())
}

pub fn validate_pinned_fingerprints(map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_PINNED_FINGERPRINTS {
        return Err(format!(
            "Micro-Otter pinned fingerprint map exceeds the {MAX_PINNED_FINGERPRINTS}-entry limit."
        ));
    }
    for (target, fingerprint) in map {
        if target != "*" && target.parse::<Ipv4Addr>().is_err() {
            return Err(format!(
                "Invalid Micro-Otter pinned fingerprint key {target:?}. Expected an IPv4 address or \"*\"."
            ));
        }
        validate_fingerprint(fingerprint)?;
    }
    Ok(())
}

pub fn resolve_credential_mode(
    cred: &Credential,
    explicit_mode: Option<AuthMode>,
) -> Result<AuthMode, String> {
    let inferred = if cred.client_cert_pem.is_some() || cred.client_key_pem.is_some() {
        AuthMode::MtlsPq
    } else if cred.password.is_some() || cred.username.is_some() {
        AuthMode::Password
    } else {
        AuthMode::None
    };

    let mode = cred.auth_mode.or(explicit_mode).unwrap_or(inferred);

    if let Some(explicit) = explicit_mode
        && let Some(cred_mode) = cred.auth_mode
        && cred_mode != explicit
    {
        return Err(format!(
            "Micro-Otter credential authMode {cred_mode} does not match configured microOtterAuthMode {explicit}."
        ));
    }
    Ok(mode)
}

pub fn validate_credential(
    cred: &Credential,
    explicit_mode: Option<AuthMode>,
) -> Result<AuthMode, String> {
    if let Some(username) = cred.username.as_deref()
        && (username.len() > MAX_USERNAME_BYTES
            || username.contains(':')
            || username.chars().any(char::is_control))
    {
        return Err(
            "Micro-Otter username must be at most 512 printable characters and must not contain ':'."
                .into(),
        );
    }
    if let Some(password) = cred.password.as_deref()
        && (password.len() > MAX_PASSWORD_BYTES || password.contains('\0'))
    {
        return Err(format!(
            "Micro-Otter password must be at most {MAX_PASSWORD_BYTES} bytes without NUL bytes."
        ));
    }
    if let Some(cert) = cred.client_cert_pem.as_deref() {
        validate_pem(
            "Micro-Otter client certificate PEM",
            cert,
            "-----BEGIN CERTIFICATE-----",
        )?;
    }
    if let Some(key) = cred.client_key_pem.as_deref() {
        validate_pem(
            "Micro-Otter client private key PEM",
            key,
            "-----BEGIN PRIVATE KEY-----",
        )?;
    }

    let mode = resolve_credential_mode(cred, explicit_mode)?;
    match mode {
        AuthMode::None => Ok(AuthMode::None),
        AuthMode::Password => {
            if cred.password.as_deref().is_none_or(str::is_empty) {
                return Err(
                    "Micro-Otter password authentication requires a non-empty password.".into(),
                );
            }
            Ok(AuthMode::Password)
        }
        AuthMode::MtlsPq => {
            if cred.client_cert_pem.is_none() || cred.client_key_pem.is_none() {
                return Err(
                    "Micro-Otter mtls_pq authentication requires both clientCertPem and clientKeyPem."
                        .into(),
                );
            }
            Ok(AuthMode::MtlsPq)
        }
    }
}

pub fn validate_settings(settings: &ProbeSettings) -> Result<(), String> {
    if settings.port == 0 {
        return Err("Micro-Otter port must be between 1 and 65535.".into());
    }
    if settings.timeout_seconds == 0 || settings.timeout_seconds > MAX_TIMEOUT_SECONDS {
        return Err(format!(
            "Micro-Otter timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds."
        ));
    }
    if settings.targets.len() > MAX_TARGETS || settings.targets.iter().any(|t| t.len() > 64) {
        return Err(format!(
            "Micro-Otter targets must contain at most {MAX_TARGETS} IPv4 addresses or CIDR ranges."
        ));
    }
    if !settings.targets.is_empty() {
        expand_targets(&settings.targets)?;
    }
    if let Some(ca_pem) = settings.ca_pem.as_deref() {
        validate_pem(
            "Micro-Otter CA bundle PEM",
            ca_pem,
            "-----BEGIN CERTIFICATE-----",
        )?;
    }
    validate_pinned_fingerprints(&settings.pinned_fingerprints)?;
    if settings.credentials.len() > MAX_CREDENTIALS {
        return Err(format!(
            "Micro-Otter credentials must contain at most {MAX_CREDENTIALS} entries."
        ));
    }
    for cred in &settings.credentials {
        validate_credential(cred, settings.auth_mode)?;
    }

    if settings.enabled {
        match settings.auth_mode {
            Some(AuthMode::Password) => {
                let has_password = settings.credentials.iter().any(|c| {
                    resolve_credential_mode(c, settings.auth_mode) == Ok(AuthMode::Password)
                });
                if !has_password {
                    return Err(
                        "Micro-Otter authMode \"password\" requires at least one password credential in microOtterCredentials."
                            .into(),
                    );
                }
            }
            Some(AuthMode::MtlsPq) => {
                let has_mtls = settings.credentials.iter().any(|c| {
                    resolve_credential_mode(c, settings.auth_mode) == Ok(AuthMode::MtlsPq)
                });
                if !has_mtls {
                    return Err(
                        "Micro-Otter authMode \"mtls_pq\" requires at least one clientCertPem/clientKeyPem credential in microOtterCredentials."
                            .into(),
                    );
                }
            }
            Some(AuthMode::None) | None => {}
        }
    }
    Ok(())
}

/// Resolves the target IPv4 addresses to query for Micro-Otter.
///
/// When explicit `settings.targets` are configured, returns their expanded IPv4 addresses.
/// Otherwise reuses the scan's resolved `probe_targets`.
pub fn resolve_targets(
    settings: &ProbeSettings,
    probe_targets: &BTreeSet<Ipv4Addr>,
) -> Result<BTreeSet<Ipv4Addr>, String> {
    if settings.targets.is_empty() {
        Ok(probe_targets.clone())
    } else {
        Ok(expand_targets(&settings.targets)?.into_iter().collect())
    }
}

pub struct ProjectionContext<'a> {
    pub source: Source,
    pub observed_at: &'a str,
    pub target_ip: Option<Ipv4Addr>,
    pub known_mac: Option<&'a str>,
    pub preferred_interface: Option<&'a str>,
    pub fallback_source_mac: Option<&'a str>,
    pub capture_interfaces: &'a [CaptureInterface],
    pub local_time_zone: Option<&'a str>,
    pub extra_raw: Map<String, Value>,
    pub ports: Vec<Port>,
}

#[derive(Clone, Debug, Default)]
pub struct ProjectedInventory {
    pub device: Option<Device>,
    pub unresolved: Option<Observation>,
    pub primary_mac: Option<String>,
    pub warnings: Vec<String>,
}

pub(crate) fn inventory_last_success(status: &micro_otter::StatusResponse) -> Value {
    Value::Object(
        status
            .collectors
            .iter()
            .filter_map(|(section, detail)| {
                detail
                    .last_success
                    .map(|time| (section.to_string(), json!(time)))
            })
            .collect(),
    )
}

/// Recursively removes the secret-like keys rejected by the scan export contract.
pub fn sanitize_inventory_value(value: &mut Value) -> Vec<String> {
    let mut removed = Vec::new();
    sanitize_value_recursive(value, "", &mut removed);
    removed
}

fn sanitize_value_recursive(value: &mut Value, path: &str, removed: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            let bad_keys: Vec<String> = map
                .keys()
                .filter(|key| is_secret_like_key(key))
                .cloned()
                .collect();
            for key in bad_keys {
                map.remove(&key);
                removed.push(format!("{path}/{key}"));
            }
            for (key, child) in map.iter_mut() {
                sanitize_value_recursive(child, &format!("{path}/{key}"), removed);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                sanitize_value_recursive(item, &format!("{path}/{index}"), removed);
            }
        }
        _ => {}
    }
}

/// Projects a Micro-Otter `InventoryDocument` into Otter's canonical `Device` / `Observation`
/// structure, validating the embedded `raw.microOtterInventory` against
/// `micro-otter/contracts/inventory-v1.schema.json`.
pub fn project_inventory(
    document: &InventoryDocument,
    ctx: ProjectionContext<'_>,
) -> Result<ProjectedInventory, String> {
    let mut normalized = document.clone();
    normalized.normalize();

    let mut inventory_value = serde_json::to_value(&normalized)
        .map_err(|error| format!("Failed to serialize Micro-Otter inventory document: {error}"))?;
    let stripped_paths = sanitize_inventory_value(&mut inventory_value);
    validate_micro_otter_inventory_json(&inventory_value)?;

    // Keep retained values in the raw document, but only project current collector values.
    let current = |section| {
        matches!(
            normalized.status.get(&section),
            None | Some(CollectorState::Ok | CollectorState::Partial)
        )
    };
    let network_current = current(InventorySection::Network);
    let identity_current = current(InventorySection::Identity);
    let hardware_current = current(InventorySection::Hardware);
    let os_current = current(InventorySection::Os);
    if !network_current {
        normalized.network = None;
    }
    if !identity_current {
        normalized.identity = None;
    }
    if !hardware_current {
        normalized.hardware = None;
    }
    if !os_current {
        normalized.os = None;
    }

    let mut warnings = Vec::new();
    if !stripped_paths.is_empty() {
        warnings.push(format!(
            "Stripped {} secret-like key(s) from embedded Micro-Otter inventory before export.",
            stripped_paths.len()
        ));
    }

    let raw_interfaces = normalized
        .network
        .as_ref()
        .map(|net| net.interfaces.as_slice())
        .unwrap_or(&[]);
    let non_loopback: Vec<&MicroNetworkInterface> = raw_interfaces
        .iter()
        .filter(|iface| !is_loopback_interface(iface))
        .collect();

    let (primary_iface, primary_mac) = if let Some(target) = ctx.target_ip {
        let mut matches = non_loopback.iter().copied().filter(|iface| {
            iface
                .addresses
                .iter()
                .any(|addr| addr.ip.parse() == Ok(target))
        });
        let known_mac = ctx.known_mac.and_then(valid_unicast_mac);
        let primary = matches.next().filter(|iface| {
            matches.next().is_none()
                && known_mac.as_ref().is_none_or(|known| {
                    iface.mac.as_deref().and_then(valid_unicast_mac).as_ref() == Some(known)
                })
        });
        let mac = primary.and_then(|iface| iface.mac.as_deref().and_then(valid_unicast_mac));
        if mac.is_none() {
            warnings.push(format!(
                "Micro-Otter target {target} has no unique current interface with a matching unicast MAC."
            ));
        }
        (primary, mac)
    } else {
        let fallback_mac = ctx.fallback_source_mac.and_then(valid_unicast_mac);
        let primary = select_primary_interface(
            &non_loopback,
            ctx.preferred_interface,
            fallback_mac.as_deref(),
        );
        let mac = primary
            .and_then(|iface| iface.mac.as_deref().and_then(valid_unicast_mac))
            .or(fallback_mac);
        (primary, mac)
    };

    let mut address_counts = BTreeMap::new();
    for iface in &non_loopback {
        let addresses: BTreeSet<IpAddr> = iface
            .addresses
            .iter()
            .filter_map(|addr| addr.ip.parse().ok())
            .collect();
        for address in addresses {
            *address_counts.entry(address).or_insert(0_u32) += 1;
        }
    }
    let unique_address = |ip: IpAddr| address_counts.get(&ip) == Some(&1);
    let (mut primary_ip, mut primary_netmask) = resolve_primary_ipv4(primary_iface, ctx.target_ip);
    if ctx.target_ip.is_none()
        && primary_ip
            .as_deref()
            .and_then(|ip| ip.parse().ok())
            .is_some_and(|ip| !unique_address(ip))
    {
        primary_ip = None;
        primary_netmask = None;
    }
    let primary_gateway = normalized
        .network
        .as_ref()
        .and_then(|net| net.default_gateways.as_ref())
        .and_then(|gws| {
            let ip = primary_ip.as_deref()?.parse::<Ipv4Addr>().ok()?;
            let mask = u32::from(primary_netmask.as_deref()?.parse::<Ipv4Addr>().ok()?);
            gws.iter()
                .find(|gw| {
                    gw.parse::<Ipv4Addr>()
                        .is_ok_and(|gw| u32::from(gw) & mask == u32::from(ip) & mask)
                })
                .cloned()
        });
    let adapter_vendor = primary_mac
        .as_deref()
        .and_then(|mac| oui_data::lookup(mac).map(|entry| entry.organization().to_owned()));

    let mut fields = BTreeMap::new();
    fields.insert("protocols".into(), json!([ctx.source.label()]));
    fields.insert("status".into(), json!("online"));
    fields.insert("lastSeen".into(), json!(ctx.observed_at));

    if let Some(mac) = &primary_mac {
        fields.insert("macAddress".into(), json!(mac));
    }
    if let Some(ip) = &primary_ip {
        fields.insert("ipAddress".into(), json!(ip));
    }
    if let Some(mask) = &primary_netmask {
        fields.insert("networkMask".into(), json!(mask));
    }
    if let Some(gateway) = &primary_gateway {
        fields.insert("gatewayAddress".into(), json!(gateway));
    }
    if let Some(vendor) = &adapter_vendor {
        insert_opt_field(&mut fields, "networkAdapterVendor", Some(vendor));
    }

    let hostname = normalized
        .identity
        .as_ref()
        .and_then(|id| id.hostname.as_deref().or(id.fqdn.as_deref()))
        .and_then(clean_text);
    if let Some(name) = &hostname {
        fields.insert("name".into(), json!(name));
        fields.insert("hostname".into(), json!(name));
    }

    if let Some(summary) = host_summary(&normalized) {
        fields.insert("description".into(), json!(summary));
    }

    if let Some(identity) = &normalized.identity {
        insert_opt_field(&mut fields, "vendor", identity.manufacturer.as_deref());
        insert_opt_field(&mut fields, "model", identity.model.as_deref());
        insert_opt_field(&mut fields, "partNumber", identity.sku.as_deref());
        insert_opt_field(
            &mut fields,
            "serialNumber",
            identity.serial_number.as_deref(),
        );
        insert_opt_field(&mut fields, "hypervisor", identity.hypervisor.as_deref());
    }

    if let Some(bios_ver) = normalized
        .hardware
        .as_ref()
        .and_then(|hw| hw.bios.as_ref())
        .and_then(|bios| bios.version.as_deref())
    {
        insert_opt_field(&mut fields, "firmwareVersion", Some(bios_ver));
    }

    if let Some(os) = &normalized.os {
        let os_name = os
            .name
            .as_deref()
            .or(os.distribution.as_deref())
            .or(os.family.map(|f| match f {
                OsFamily::Windows => "Windows",
                OsFamily::Linux => "Linux",
            }))
            .and_then(clean_text);
        if let Some(name) = os_name {
            fields.insert("operatingSystem".into(), json!(name));
            fields.insert("osAccuracy".into(), json!(100));
        }
        let os_ver = format_os_version(os);
        insert_opt_field(&mut fields, "operatingSystemVersion", os_ver.as_deref());
        let os_vendor = infer_os_vendor(os);
        insert_opt_field(&mut fields, "operatingSystemVendor", os_vendor.as_deref());
    }

    insert_opt_field(&mut fields, "localTimeZone", ctx.local_time_zone);

    let mut raw = Map::new();
    raw.insert("observationId".into(), json!(Uuid::new_v4().to_string()));
    if let Some(mac) = &primary_mac {
        raw.insert(
            "subject".into(),
            json!({ "kind": "device", "macAddress": mac }),
        );
    } else if let Some(ip) = &primary_ip {
        raw.insert(
            "subject".into(),
            json!({ "kind": "endpoint", "ipAddress": ip }),
        );
    }

    // Preserve self-report-v1 top-level raw summary fields for backward compatibility.
    if ctx.source == Source::SelfReport {
        let arch = normalized
            .os
            .as_ref()
            .and_then(|os| os.architecture.as_deref())
            .or_else(|| {
                normalized
                    .hardware
                    .as_ref()
                    .and_then(|hw| hw.cpu.as_ref())
                    .and_then(|cpu| cpu.architecture.as_deref())
            })
            .unwrap_or(std::env::consts::ARCH);
        raw.insert("architecture".into(), json!(arch));
        if network_current {
            raw.insert("adapterCount".into(), json!(non_loopback.len()));
        }
        if let Some(identity) = &normalized.identity {
            insert_opt_raw(&mut raw, "fqdn", identity.fqdn.as_deref());
            insert_opt_raw(&mut raw, "productUuid", identity.smbios_uuid.as_deref());
        }
        if let Some(os) = &normalized.os {
            insert_opt_raw(&mut raw, "kernelVersion", os.kernel_version.as_deref());
        }
        if let Some(hw) = &normalized.hardware {
            if let Some(cpu) = &hw.cpu {
                insert_opt_raw(&mut raw, "cpuModel", cpu.model.as_deref());
            }
            if let Some(bios) = &hw.bios {
                insert_opt_raw(&mut raw, "biosVendor", bios.manufacturer.as_deref());
                insert_opt_raw(&mut raw, "biosDate", bios.release_date.as_deref());
            }
            if let Some(board) = &hw.motherboard {
                insert_opt_raw(&mut raw, "boardVendor", board.manufacturer.as_deref());
                insert_opt_raw(&mut raw, "boardName", board.model.as_deref());
            }
        }
    }

    for (key, value) in ctx.extra_raw {
        // Never allow serialClaim to be injected into self-report or micro-otter observations.
        if key != "serialClaim" {
            raw.insert(key, value);
        }
    }

    raw.insert("microOtterInventory".into(), inventory_value);

    let observation = Observation {
        source: ctx.source,
        observed_at: ctx.observed_at.to_owned(),
        ip_address: primary_ip.clone(),
        mac_address: primary_mac.clone(),
        fields,
        raw: Value::Object(raw),
        warnings: warnings.clone(),
    };

    let Some(mac_address) = primary_mac.clone() else {
        let mut unresolved_warnings = warnings;
        if ctx.target_ip.is_none() {
            unresolved_warnings.push(format!(
                "{} could not determine a non-loopback unicast MAC address; recorded host observation as unresolved.",
                ctx.source.label()
            ));
        }
        return Ok(ProjectedInventory {
            device: None,
            unresolved: Some(observation),
            primary_mac: None,
            warnings: unresolved_warnings,
        });
    };

    let mut mac_addresses = BTreeSet::new();
    mac_addresses.insert(mac_address.clone());
    let bound_interfaces: Vec<_> = non_loopback
        .iter()
        .copied()
        .filter(|iface| iface.mac.as_deref().and_then(valid_unicast_mac).is_some())
        .collect();
    for iface in &bound_interfaces {
        if let Some(mac) = iface.mac.as_deref().and_then(valid_unicast_mac) {
            mac_addresses.insert(mac);
        }
    }

    let mut ip_addresses = BTreeSet::new();
    if let Some(ip) = &primary_ip {
        ip_addresses.insert(ip.clone());
    }
    for iface in &bound_interfaces {
        for addr in &iface.addresses {
            if let Ok(parsed) = addr.ip.parse::<IpAddr>()
                && !parsed.is_loopback()
                && unique_address(parsed)
            {
                ip_addresses.insert(parsed.to_string());
            }
        }
    }

    let interfaces = bound_interfaces
        .iter()
        .map(|iface| {
            micro_iface_to_otter_interface(
                iface,
                ctx.source.label(),
                ctx.capture_interfaces,
                unique_address,
            )
        })
        .collect();

    Ok(ProjectedInventory {
        device: Some(Device {
            mac_address,
            mac_addresses: mac_addresses.into_iter().collect(),
            ip_addresses: ip_addresses.into_iter().collect(),
            observations: vec![observation],
            interfaces,
            ports: ctx.ports,
        }),
        unresolved: None,
        primary_mac,
        warnings,
    })
}

fn is_loopback_interface(iface: &MicroNetworkInterface) -> bool {
    if iface
        .interface_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("loopback"))
    {
        return true;
    }
    if iface.name.eq_ignore_ascii_case("lo") || iface.name.starts_with("lo:") {
        return true;
    }
    if !iface.addresses.is_empty()
        && iface
            .addresses
            .iter()
            .all(|addr| addr.ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
    {
        return true;
    }
    false
}

fn select_primary_interface<'a>(
    non_loopback: &[&'a MicroNetworkInterface],
    preferred_interface: Option<&str>,
    known_mac: Option<&str>,
) -> Option<&'a MicroNetworkInterface> {
    if let Some(known) = known_mac {
        return non_loopback.iter().copied().find(|iface| {
            iface.mac.as_deref().and_then(valid_unicast_mac).as_deref() == Some(known)
        });
    }
    if let Some(preferred) = preferred_interface
        && let Some(found) = non_loopback.iter().find(|iface| {
            iface.name == preferred && iface.mac.as_deref().and_then(valid_unicast_mac).is_some()
        })
    {
        return Some(*found);
    }
    non_loopback
        .iter()
        .copied()
        .find(|iface| {
            iface.status.as_deref() == Some("up")
                && iface.mac.as_deref().and_then(valid_unicast_mac).is_some()
                && first_ipv4(iface).is_some()
        })
        .or_else(|| {
            non_loopback
                .iter()
                .copied()
                .find(|iface| iface.mac.as_deref().and_then(valid_unicast_mac).is_some())
        })
}

fn resolve_primary_ipv4(
    primary: Option<&MicroNetworkInterface>,
    target_ip: Option<Ipv4Addr>,
) -> (Option<String>, Option<String>) {
    if let Some(target) = target_ip {
        let mask = primary
            .into_iter()
            .flat_map(|iface| iface.addresses.iter())
            .find(|addr| addr.ip.parse() == Ok(target))
            .and_then(|addr| prefix_len_to_netmask(addr.prefix));
        return (Some(target.to_string()), mask);
    }
    primary
        .and_then(first_ipv4)
        .map_or((None, None), |(ip, mask)| (Some(ip), mask))
}

fn first_ipv4(iface: &MicroNetworkInterface) -> Option<(String, Option<String>)> {
    iface.addresses.iter().find_map(|addr| {
        let ip = addr.ip.parse::<Ipv4Addr>().ok()?;
        (!ip.is_loopback()).then(|| (ip.to_string(), prefix_len_to_netmask(addr.prefix)))
    })
}

fn micro_iface_to_otter_interface(
    iface: &MicroNetworkInterface,
    source_label: &str,
    capture_interfaces: &[CaptureInterface],
    unique_address: impl Fn(IpAddr) -> bool,
) -> NetworkInterface {
    let normalized_mac = iface.mac.as_deref().and_then(normalize_mac);
    let mut ip_addresses = Vec::new();
    let mut seen_ips = BTreeSet::new();
    let mut ipv4_netmask = None;
    for addr in &iface.addresses {
        if let Ok(ip) = addr.ip.parse::<IpAddr>()
            && !ip.is_loopback()
            && unique_address(ip)
        {
            if let IpAddr::V4(_) = ip
                && ipv4_netmask.is_none()
            {
                ipv4_netmask = prefix_len_to_netmask(addr.prefix);
            }
            let text = ip.to_string();
            if seen_ips.insert(text.clone()) {
                ip_addresses.push(text);
            }
        }
    }

    let matched_capture = capture_interfaces.iter().find(|cap| {
        cap.name == iface.name
            || normalized_mac
                .as_deref()
                .is_some_and(|mac| crate::profinet::interface_mac(cap).as_deref() == Some(mac))
    });

    let mut raw = Map::new();
    if let Some(iface_type) = &iface.interface_type {
        raw.insert("type".into(), json!(iface_type));
    }
    if let Some(is_virtual) = iface.is_virtual {
        raw.insert("virtual".into(), json!(is_virtual));
    }
    if let Some(vlan_id) = iface.vlan_id {
        raw.insert("vlanId".into(), json!(vlan_id));
    }
    if let Some(mac) = &normalized_mac
        && let Some(entry) = oui_data::lookup(mac)
    {
        raw.insert("ouiVendor".into(), json!(entry.organization()));
    }
    if let Some(mask) = ipv4_netmask {
        raw.insert("networkMask".into(), json!(mask));
    }
    if let Some(cap) = matched_capture
        && !cap.friendly_name.is_empty()
        && cap.friendly_name != iface.name
    {
        raw.insert("friendlyName".into(), json!(cap.friendly_name));
    }

    let description = iface
        .description
        .as_deref()
        .and_then(clean_text)
        .or_else(|| {
            matched_capture
                .filter(|cap| !cap.description.is_empty() && cap.description != iface.name)
                .map(|cap| cap.description.clone())
        });

    NetworkInterface {
        key: format!("{source_label}:{}", iface.name),
        source: source_label.to_owned(),
        name: Some(iface.name.clone()),
        description,
        mac_address: normalized_mac,
        ip_addresses,
        admin_status: None,
        oper_status: iface.status.clone(),
        speed: iface.speed_mbps.map(|mbps| mbps.saturating_mul(1_000_000)),
        mtu: None,
        raw: if raw.is_empty() {
            Value::Null
        } else {
            Value::Object(raw)
        },
    }
}

pub(crate) fn valid_unicast_mac(value: &str) -> Option<String> {
    let normalized = normalize_mac(value)?;
    let bytes = mac_bytes(&normalized)?;
    if bytes == [0; 6] || bytes == [0xFF; 6] || (bytes[0] & 1) != 0 {
        return None;
    }
    Some(normalized)
}

fn prefix_len_to_netmask(prefix: u8) -> Option<String> {
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0_u32
    } else {
        !0_u32 << (32 - prefix)
    };
    Some(Ipv4Addr::from(mask).to_string())
}

fn format_os_version(os: &micro_otter::inventory::OsInfo) -> Option<String> {
    let base = match (
        os.version.as_deref(),
        os.build.as_deref(),
        os.revision.as_deref(),
    ) {
        (Some(ver), Some(build), Some(rev)) => Some(format!("{ver} (build {build}.{rev})")),
        (Some(ver), Some(build), None) => Some(format!("{ver} (build {build})")),
        (Some(ver), None, _) => Some(ver.to_owned()),
        (None, Some(build), Some(rev)) => Some(format!("{build}.{rev}")),
        (None, Some(build), None) => Some(build.to_owned()),
        (None, None, Some(rev)) => Some(rev.to_owned()),
        (None, None, None) => None,
    };
    let combined = match (base, os.kernel_version.as_deref()) {
        (Some(ver), Some(kernel)) if !ver.contains(kernel) => {
            Some(format!("{ver} (kernel {kernel})"))
        }
        (Some(ver), _) => Some(ver),
        (None, Some(kernel)) => Some(format!("kernel {kernel}")),
        (None, None) => None,
    };
    combined.as_deref().and_then(clean_text)
}

fn infer_os_vendor(os: &micro_otter::inventory::OsInfo) -> Option<String> {
    if os.family == Some(OsFamily::Windows) {
        return Some("Microsoft".into());
    }
    let haystack = [
        os.distribution.as_deref().unwrap_or(""),
        os.name.as_deref().unwrap_or(""),
    ]
    .join(" ")
    .to_ascii_lowercase();
    let vendor = if haystack.contains("ubuntu") {
        "Canonical"
    } else if haystack.contains("debian") || haystack.contains("raspbian") {
        "Debian"
    } else if haystack.contains("red hat")
        || haystack.contains("rhel")
        || haystack.contains("fedora")
    {
        "Red Hat"
    } else if haystack.contains("suse") || haystack.contains("sles") {
        "SUSE"
    } else if haystack.contains("alpine") {
        "Alpine Linux"
    } else if haystack.contains("arch") {
        "Arch Linux"
    } else if haystack.contains("rocky") {
        "Rocky Enterprise Software Foundation"
    } else if haystack.contains("alma") {
        "AlmaLinux OS Foundation"
    } else {
        return None;
    };
    Some(vendor.into())
}

fn host_summary(doc: &InventoryDocument) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(os_name) = doc
        .os
        .as_ref()
        .and_then(|os| os.name.as_deref().or(os.distribution.as_deref()))
        .and_then(clean_text)
    {
        parts.push(os_name);
    }
    if let Some(arch) = doc
        .os
        .as_ref()
        .and_then(|os| os.architecture.as_deref())
        .or_else(|| {
            doc.hardware
                .as_ref()
                .and_then(|hw| hw.cpu.as_ref())
                .and_then(|cpu| cpu.architecture.as_deref())
        })
        .and_then(clean_text)
    {
        parts.push(arch);
    }
    if let Some(hypervisor) = doc
        .identity
        .as_ref()
        .and_then(|id| id.hypervisor.as_deref())
        .and_then(clean_text)
    {
        parts.push(format!("({hypervisor})"));
    }
    if parts.is_empty() {
        None
    } else {
        parts.push("host".into());
        clean_text(&parts.join(" "))
    }
}

fn insert_opt_field(fields: &mut BTreeMap<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value.and_then(clean_text) {
        fields.insert(key.into(), json!(value));
    }
}

fn insert_opt_raw(raw: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value.and_then(clean_text) {
        raw.insert(key.into(), json!(value));
    }
}

fn clean_text(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control() || *ch == ' ')
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed.chars().take(MAX_TEXT_LEN).collect())
    }
}

#[derive(Clone, Debug)]
pub struct QueryOutcome {
    pub status: ProbeStatus,
    pub endpoint: String,
    pub timeout: String,
    pub stage: &'static str,
    pub detail: String,
    pub device: Option<Device>,
    pub unresolved: Option<Observation>,
    pub primary_mac: Option<String>,
    pub warnings: Vec<String>,
}

fn resolve_trust_for_target(
    target: Ipv4Addr,
    settings: &ProbeSettings,
) -> (&'static str, ClientTrustPolicy) {
    let ip_key = target.to_string();
    if let Some(pin) = settings
        .pinned_fingerprints
        .get(&ip_key)
        .or_else(|| settings.pinned_fingerprints.get("*"))
    {
        return (
            "pin",
            ClientTrustPolicy::PinnedFingerprint {
                sha256_hex: pin.clone(),
            },
        );
    }
    if let Some(ca_pem) = settings
        .ca_pem
        .as_deref()
        .filter(|pem| !pem.trim().is_empty())
    {
        return (
            "ca",
            ClientTrustPolicy::CaBundlePem(ca_pem.as_bytes().to_vec()),
        );
    }
    ("unpinned", ClientTrustPolicy::AcceptAnyMlDsa65)
}

fn resolve_auth_attempts(settings: &ProbeSettings) -> Result<Vec<(AuthMode, ClientAuth)>, String> {
    let mut attempts = Vec::new();
    match settings.auth_mode {
        Some(AuthMode::None) => {
            attempts.push((AuthMode::None, ClientAuth::None));
        }
        Some(AuthMode::Password) => {
            for cred in &settings.credentials {
                if resolve_credential_mode(cred, settings.auth_mode)? == AuthMode::Password {
                    let password = cred
                        .password
                        .clone()
                        .filter(|p| !p.is_empty())
                        .ok_or("Micro-Otter password credential is missing password.")?;
                    let username = cred
                        .username
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .unwrap_or(DEFAULT_AUTH_USERNAME)
                        .to_owned();
                    attempts.push((
                        AuthMode::Password,
                        ClientAuth::Password { username, password },
                    ));
                }
            }
            if attempts.is_empty() {
                return Err(
                    "Micro-Otter authMode \"password\" requires at least one configured password credential."
                        .into(),
                );
            }
        }
        Some(AuthMode::MtlsPq) => {
            for cred in &settings.credentials {
                if resolve_credential_mode(cred, settings.auth_mode)? == AuthMode::MtlsPq {
                    let cert_pem = cred
                        .client_cert_pem
                        .as_ref()
                        .ok_or("Micro-Otter mtls_pq credential is missing clientCertPem.")?
                        .as_bytes()
                        .to_vec();
                    let key_pem = cred
                        .client_key_pem
                        .as_ref()
                        .ok_or("Micro-Otter mtls_pq credential is missing clientKeyPem.")?
                        .as_bytes()
                        .to_vec();
                    attempts.push((AuthMode::MtlsPq, ClientAuth::MtlsPq { cert_pem, key_pem }));
                }
            }
            if attempts.is_empty() {
                return Err(
                    "Micro-Otter authMode \"mtls_pq\" requires at least one configured clientCertPem/clientKeyPem credential."
                        .into(),
                );
            }
        }
        None => {
            if settings.credentials.is_empty() {
                attempts.push((AuthMode::None, ClientAuth::None));
            } else {
                for cred in &settings.credentials {
                    let mode = resolve_credential_mode(cred, None)?;
                    match mode {
                        AuthMode::None => attempts.push((AuthMode::None, ClientAuth::None)),
                        AuthMode::Password => {
                            let password =
                                cred.password.clone().filter(|p| !p.is_empty()).ok_or(
                                    "Micro-Otter password credential is missing password.",
                                )?;
                            let username = cred
                                .username
                                .as_deref()
                                .map(str::trim)
                                .filter(|u| !u.is_empty())
                                .unwrap_or(DEFAULT_AUTH_USERNAME)
                                .to_owned();
                            attempts.push((
                                AuthMode::Password,
                                ClientAuth::Password { username, password },
                            ));
                        }
                        AuthMode::MtlsPq => {
                            let cert_pem = cred
                                .client_cert_pem
                                .as_ref()
                                .ok_or("Micro-Otter mtls_pq credential is missing clientCertPem.")?
                                .as_bytes()
                                .to_vec();
                            let key_pem = cred
                                .client_key_pem
                                .as_ref()
                                .ok_or("Micro-Otter mtls_pq credential is missing clientKeyPem.")?
                                .as_bytes()
                                .to_vec();
                            attempts
                                .push((AuthMode::MtlsPq, ClientAuth::MtlsPq { cert_pem, key_pem }));
                        }
                    }
                }
                if !attempts.iter().any(|(mode, _)| *mode == AuthMode::None) {
                    attempts.push((AuthMode::None, ClientAuth::None));
                }
            }
        }
    }
    Ok(attempts)
}

/// Queries a remote Micro-Otter agent over mandatory PQ-TLS 1.3 (`GET /api/v1/all`),
/// validates the returned `inventory-v1` document, and projects it into an Otter observation.
pub async fn query_target(
    target: Ipv4Addr,
    known_mac: Option<&str>,
    settings: &ProbeSettings,
) -> QueryOutcome {
    let port = settings.port;
    let endpoint_label = format!("tcp/{port} (https://{target}:{port}/api/v1/all)");
    let timeout_secs = settings.timeout_seconds.clamp(1, MAX_TIMEOUT_SECONDS);
    let connect_secs = timeout_secs.min(10);
    let timeout_label = format!("connect {connect_secs}s; request {timeout_secs}s");

    let (trust_mode, trust_policy) = resolve_trust_for_target(target, settings);

    let mut attempts = match resolve_auth_attempts(settings) {
        Ok(attempts) => attempts,
        Err(detail) => {
            return QueryOutcome {
                status: ProbeStatus::Failure,
                endpoint: endpoint_label,
                timeout: timeout_label,
                stage: "configure",
                detail,
                device: None,
                unresolved: None,
                primary_mac: known_mac.and_then(valid_unicast_mac),
                warnings: Vec::new(),
            };
        }
    };

    // A server requiring mTLS cannot serve even its root document before client authentication.
    let legacy_mode = attempts.first().map(|(mode, _)| *mode);
    if settings.auth_mode.is_none() {
        attempts.sort_by_key(|(mode, _)| *mode != AuthMode::MtlsPq);
    }
    let available_modes: Vec<_> = attempts.iter().map(|(mode, _)| *mode).collect();
    let mut required_mode = None;
    let mut advertised_mode = None;
    let mut discovered_root: Option<RootIdentification> = None;
    let mut verified_root = false;
    let mut last_failure: Option<(&'static str, String)> = None;

    for (auth_mode, client_auth) in attempts {
        if required_mode.is_some_and(|required| auth_mode != required) {
            continue;
        }
        crate::traffic::wait().await;
        let mut config = MicroOtterClientConfig::new(
            target.to_string(),
            port,
            trust_policy.clone(),
            client_auth,
        );
        config.connect_timeout = Duration::from_secs(connect_secs);
        config.request_timeout = Duration::from_secs(timeout_secs);
        config.max_response_bytes = crate::scan_size::LIMITS.host_inventory_bytes;
        config.accept_gzip = true;
        config.validate_schema = true;

        let client = match MicroOtterClient::new(config) {
            Ok(client) => client,
            Err(error) => {
                let (device, unresolved) = discovered_root
                    .as_ref()
                    .map(|root| {
                        project_root_discovery(
                            root,
                            target,
                            port,
                            known_mac,
                            trust_mode,
                            advertised_mode,
                        )
                    })
                    .unwrap_or((None, None));
                return QueryOutcome {
                    status: ProbeStatus::Failure,
                    endpoint: endpoint_label,
                    timeout: timeout_label,
                    stage: "configure",
                    detail: sanitize_error_detail(&error.to_string()),
                    device,
                    unresolved,
                    primary_mac: known_mac.and_then(valid_unicast_mac),
                    warnings: Vec::new(),
                };
            }
        };

        if !verified_root {
            let discovery = match client.fetch_root_discovery().await {
                Ok(discovery) => discovery,
                Err(error) if is_no_response_error(&error) => {
                    return QueryOutcome {
                        status: ProbeStatus::NoResponse,
                        endpoint: endpoint_label,
                        timeout: timeout_label,
                        stage: "connect",
                        detail: sanitize_error_detail(&error.to_string()),
                        device: None,
                        unresolved: None,
                        primary_mac: known_mac.and_then(valid_unicast_mac),
                        warnings: Vec::new(),
                    };
                }
                Err(error) => {
                    let (stage, detail, retryable) = classify_client_error(&error, auth_mode);
                    last_failure = Some((stage, detail));
                    if retryable && auth_mode == AuthMode::MtlsPq {
                        required_mode = Some(AuthMode::MtlsPq);
                    } else {
                        break;
                    }
                    continue;
                }
            };
            let advertised = discovery.auth_mode.map(|mode| match mode {
                AdvertisedAuthMode::None => AuthMode::None,
                AdvertisedAuthMode::Password => AuthMode::Password,
                AdvertisedAuthMode::MtlsPq => AuthMode::MtlsPq,
            });
            discovered_root = Some(discovery.root);
            advertised_mode = advertised;
            verified_root = true;
            required_mode = advertised.or(required_mode).or(legacy_mode);
            if let Some(advertised) = advertised
                && (settings.auth_mode.is_some_and(|mode| mode != advertised)
                    || !available_modes.contains(&advertised))
            {
                last_failure = Some((
                    "authenticate",
                    format!(
                        "Micro-Otter requires {advertised} authentication, which is not configured for this target."
                    ),
                ));
                break;
            }
            if required_mode != Some(auth_mode) {
                continue;
            }
            crate::traffic::wait().await;
        }

        match client.fetch_all(None, None).await {
            Ok(FetchOutcome::Modified { data, etag }) => {
                let observed_at = crate::now();
                let endpoint_url = format!("https://{target}:{port}/api/v1/all");
                let mut extra_raw = Map::new();
                extra_raw.insert(
                    "acquisition".into(),
                    json!({
                        "mechanism": "active-query",
                        "messageRole": "response",
                        "transportPeer": target,
                    }),
                );
                extra_raw.insert(
                    "listeners".into(),
                    json!([{
                        "address": target,
                        "transport": "tcp",
                        "port": port,
                        "route": [],
                    }]),
                );
                extra_raw.insert("endpoint".into(), json!(endpoint_url));
                extra_raw.insert("port".into(), json!(port));
                extra_raw.insert("authMode".into(), json!(auth_mode.as_str()));
                extra_raw.insert("trustMode".into(), json!(trust_mode));
                if let Some(etag) = etag.as_deref().and_then(clean_text) {
                    extra_raw.insert("etag".into(), json!(etag));
                }
                if let Some(etag) = etag.as_deref() {
                    crate::traffic::wait().await;
                    if let Ok(status) = client.fetch_status().await
                        && status.etag == etag
                        && status.agent.id == data.agent.id
                    {
                        extra_raw.insert(
                            "microOtterLastSuccess".into(),
                            inventory_last_success(&status),
                        );
                    }
                }

                let service_port = Port {
                    key: format!("tcp:{port}"),
                    source: Source::MicroOtter.label().into(),
                    interface_key: None,
                    port_id: Some(port.to_string()),
                    description: Some("Micro-Otter PQ-TLS inventory API".into()),
                    mac_address: None,
                    vlans: Vec::new(),
                    raw: json!({
                        "transport": "tcp",
                        "port": port,
                        "scheme": "https",
                        "path": "/api/v1/all",
                    }),
                };

                match project_inventory(
                    &data,
                    ProjectionContext {
                        source: Source::MicroOtter,
                        observed_at: &observed_at,
                        target_ip: Some(target),
                        known_mac,
                        preferred_interface: None,
                        fallback_source_mac: None,
                        capture_interfaces: &[],
                        local_time_zone: None,
                        extra_raw,
                        ports: vec![service_port],
                    },
                ) {
                    Ok(projected) => {
                        return QueryOutcome {
                            status: ProbeStatus::Success,
                            endpoint: endpoint_label,
                            timeout: timeout_label,
                            stage: "inventory",
                            detail: format!(
                                "Collected Micro-Otter inventory-v1 document (auth={}, trust={}).",
                                auth_mode.as_str(),
                                trust_mode
                            ),
                            device: projected.device,
                            unresolved: projected.unresolved,
                            primary_mac: projected.primary_mac,
                            warnings: projected.warnings,
                        };
                    }
                    Err(error) => {
                        last_failure = Some(("validate", sanitize_error_detail(&error)));
                        break;
                    }
                }
            }
            Ok(FetchOutcome::NotModified { .. }) => {
                last_failure = Some((
                    "http",
                    "Micro-Otter returned unexpected HTTP 304 Not Modified without If-None-Match."
                        .into(),
                ));
                break;
            }
            Err(error) => {
                if is_no_response_error(&error) && discovered_root.is_none() {
                    return QueryOutcome {
                        status: ProbeStatus::NoResponse,
                        endpoint: endpoint_label,
                        timeout: timeout_label,
                        stage: "connect",
                        detail: sanitize_error_detail(&error.to_string()),
                        device: None,
                        unresolved: None,
                        primary_mac: known_mac.and_then(valid_unicast_mac),
                        warnings: Vec::new(),
                    };
                }
                let (stage, detail, retryable) = classify_client_error(&error, auth_mode);
                last_failure = Some((stage, detail));
                if !retryable {
                    break;
                }
            }
        }
    }

    let (stage, detail) = last_failure.unwrap_or((
        "inventory",
        "Micro-Otter query did not complete.".to_owned(),
    ));
    let (device, unresolved) = discovered_root
        .as_ref()
        .map(|root| {
            project_root_discovery(root, target, port, known_mac, trust_mode, advertised_mode)
        })
        .unwrap_or((None, None));
    QueryOutcome {
        status: ProbeStatus::Failure,
        endpoint: endpoint_label,
        timeout: timeout_label,
        stage,
        detail,
        device,
        unresolved,
        primary_mac: known_mac.and_then(valid_unicast_mac),
        warnings: Vec::new(),
    }
}

/// Projects a validated `GET /` Micro-Otter root response into endpoint discovery evidence when
/// full `/api/v1/all` inventory collection cannot complete (for example when authentication is
/// required or rejected).
fn project_root_discovery(
    root: &RootIdentification,
    target: Ipv4Addr,
    port: u16,
    known_mac: Option<&str>,
    trust_mode: &str,
    advertised_auth: Option<AuthMode>,
) -> (Option<Device>, Option<Observation>) {
    let observed_at = crate::now();
    let target_ip = target.to_string();
    let primary_mac = known_mac.and_then(valid_unicast_mac);
    let version = clean_text(&root.agent.version);

    let mut fields = BTreeMap::new();
    fields.insert("protocols".into(), json!([Source::MicroOtter.label()]));
    fields.insert("status".into(), json!("online"));
    fields.insert("lastSeen".into(), json!(observed_at));
    fields.insert("ipAddress".into(), json!(target_ip));
    if let Some(mac) = &primary_mac {
        fields.insert("macAddress".into(), json!(mac));
        if let Some(vendor) = oui_data::lookup(mac).map(|entry| entry.organization().to_owned()) {
            insert_opt_field(&mut fields, "networkAdapterVendor", Some(&vendor));
        }
    }
    let summary = match (version.as_deref(), advertised_auth) {
        (Some(ver), Some(mode)) => {
            format!("Micro-Otter agent v{ver} ({mode} authentication required)")
        }
        (Some(ver), None) => format!("Micro-Otter agent v{ver}"),
        (None, Some(mode)) => format!("Micro-Otter agent ({mode} authentication required)"),
        (None, None) => "Micro-Otter agent".to_owned(),
    };
    fields.insert("summary".into(), json!(summary));

    let mut raw = Map::new();
    raw.insert("observationId".into(), json!(Uuid::new_v4().to_string()));
    if let Some(mac) = &primary_mac {
        raw.insert(
            "subject".into(),
            json!({ "kind": "device", "macAddress": mac }),
        );
    } else {
        raw.insert(
            "subject".into(),
            json!({ "kind": "endpoint", "ipAddress": target_ip }),
        );
    }
    raw.insert(
        "acquisition".into(),
        json!({
            "mechanism": "active-query",
            "messageRole": "response",
            "transportPeer": target,
        }),
    );
    raw.insert(
        "listeners".into(),
        json!([{
            "address": target,
            "transport": "tcp",
            "port": port,
            "route": [],
        }]),
    );
    raw.insert(
        "endpoint".into(),
        json!(format!("https://{target}:{port}/")),
    );
    raw.insert("port".into(), json!(port));
    raw.insert("trustMode".into(), json!(trust_mode));
    if let Some(mode) = advertised_auth {
        raw.insert("authMode".into(), json!(mode.as_str()));
    }
    raw.insert("authenticated".into(), json!(false));
    raw.insert("inventoryCollected".into(), json!(false));
    raw.insert("microOtterAgentId".into(), json!(root.agent.id.to_string()));
    if let Some(ver) = version {
        raw.insert("microOtterAgentVersion".into(), json!(ver));
    }
    let endpoints: Vec<String> = root
        .endpoints
        .iter()
        .filter_map(|ep| clean_text(ep))
        .take(32)
        .collect();
    if !endpoints.is_empty() {
        raw.insert("microOtterEndpoints".into(), json!(endpoints));
    }

    let observation = Observation {
        source: Source::MicroOtter,
        observed_at,
        ip_address: Some(target_ip.clone()),
        mac_address: primary_mac.clone(),
        fields,
        raw: Value::Object(raw),
        warnings: Vec::new(),
    };

    let service_port = Port {
        key: format!("tcp:{port}"),
        source: Source::MicroOtter.label().into(),
        interface_key: None,
        port_id: Some(port.to_string()),
        description: Some("Micro-Otter PQ-TLS inventory API".into()),
        mac_address: None,
        vlans: Vec::new(),
        raw: json!({
            "transport": "tcp",
            "port": port,
            "scheme": "https",
            "path": "/",
        }),
    };

    if let Some(mac_address) = primary_mac {
        (
            Some(Device {
                mac_address: mac_address.clone(),
                mac_addresses: vec![mac_address],
                ip_addresses: vec![target_ip],
                observations: vec![observation],
                interfaces: Vec::new(),
                ports: vec![service_port],
            }),
            None,
        )
    } else {
        (None, Some(observation))
    }
}

fn is_no_response_error(error: &ClientError) -> bool {
    match error {
        ClientError::Timeout => true,
        ClientError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::AddrNotAvailable
        ),
        _ => false,
    }
}

fn classify_client_error(error: &ClientError, auth_mode: AuthMode) -> (&'static str, String, bool) {
    match error {
        ClientError::Unauthorized => (
            "authenticate",
            "Micro-Otter rejected credentials (HTTP 401 Unauthorized).".into(),
            auth_mode == AuthMode::Password,
        ),
        ClientError::RateLimited { retry_after_secs } => {
            let detail = match retry_after_secs {
                Some(secs) => format!(
                    "Micro-Otter rate limited authentication attempts (HTTP 429; retry after {secs}s)."
                ),
                None => "Micro-Otter rate limited authentication attempts (HTTP 429).".into(),
            };
            ("authenticate", detail, false)
        }
        ClientError::Tls(msg) => {
            let lower = msg.to_ascii_lowercase();
            let retryable = auth_mode == AuthMode::MtlsPq
                && (lower.contains("certificate") || lower.contains("alert"));
            (
                "tls",
                sanitize_error_detail(&format!("PQ-TLS 1.3 handshake failed: {msg}")),
                retryable,
            )
        }
        ClientError::Certificate(err) => (
            "tls",
            sanitize_error_detail(&format!("Certificate validation failed: {err}")),
            false,
        ),
        ClientError::SchemaValidation(msg) => (
            "validate",
            sanitize_error_detail(&format!("Inventory v1 schema validation failed: {msg}")),
            false,
        ),
        ClientError::Json(err) => (
            "validate",
            sanitize_error_detail(&format!("Invalid JSON payload from Micro-Otter: {err}")),
            false,
        ),
        ClientError::UnexpectedStatus { status, .. } => (
            "http",
            format!("Micro-Otter returned unexpected HTTP status {status}."),
            false,
        ),
        ClientError::ResponseTooLarge { limit } => (
            "http",
            format!("Micro-Otter response exceeded the {limit}-byte safety limit."),
            false,
        ),
        ClientError::Decompression(msg) => (
            "http",
            sanitize_error_detail(&format!("Micro-Otter gzip decompression failed: {msg}")),
            false,
        ),
        ClientError::Http(msg) => (
            "http",
            sanitize_error_detail(&format!("Micro-Otter HTTP error: {msg}")),
            false,
        ),
        ClientError::InvalidConfig(msg) => ("configure", sanitize_error_detail(msg), false),
        ClientError::Io(err) => (
            "connect",
            sanitize_error_detail(&format!("I/O error communicating with Micro-Otter: {err}")),
            false,
        ),
        ClientError::Timeout => ("connect", "Micro-Otter request timed out.".into(), false),
    }
}

fn sanitize_error_detail(raw: &str) -> String {
    clean_text(raw).unwrap_or_else(|| "Micro-Otter request failed.".into())
}

/// Default validity period (in days) for scanner-generated ML-DSA-65 client CA certificates.
pub const MANAGED_CLIENT_CA_VALIDITY_DAYS: i64 = 3650;
/// Default validity period (in days) for scanner-generated ML-DSA-65 client leaf certificates.
pub const MANAGED_CLIENT_CERT_VALIDITY_DAYS: i64 = 365;

/// Credential-safe status of a scanner's locally generated ML-DSA-65 client certificate material.
/// Private keys (`ca.key.pem`, `client.key.pem`) never leave the scanner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedClientCertificateStatus {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ManagedClientCertificateStatus {
    pub fn uninitialized() -> Self {
        Self {
            state: "uninitialized".to_string(),
            ca_cert_pem: None,
            client_cert_pem: None,
            ca_fingerprint: None,
            client_fingerprint: None,
            expires_at: None,
            request_id: None,
            error: None,
        }
    }

    pub fn error(message: impl Into<String>, request_id: Option<String>) -> Self {
        Self {
            state: "error".to_string(),
            request_id,
            error: Some(message.into()),
            ..Self::uninitialized()
        }
    }
}

/// Returns the directory holding a scanner's managed ML-DSA-65 Micro-Otter client certificates.
pub fn client_tls_dir(base_dir: &std::path::Path) -> std::path::PathBuf {
    base_dir.join("micro-otter").join("client-tls")
}

fn client_tls_paths(
    base_dir: &std::path::Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let dir = client_tls_dir(base_dir);
    (
        dir.join("ca.crt.pem"),
        dir.join("ca.key.pem"),
        dir.join("client.crt.pem"),
        dir.join("client.key.pem"),
    )
}

fn write_managed_pem(
    path: &std::path::Path,
    contents: &[u8],
    is_secret: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Could not create client TLS directory: {err}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if is_secret { 0o600 } else { 0o644 });
    }
    let mut file = opts
        .open(path)
        .map_err(|err| format!("Could not write client TLS file: {err}"))?;
    std::io::Write::write_all(&mut file, contents)
        .map_err(|err| format!("Could not write client TLS file: {err}"))?;
    file.sync_all()
        .map_err(|err| format!("Could not sync client TLS file: {err}"))?;
    #[cfg(unix)]
    if is_secret {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("Could not restrict client TLS key permissions: {err}"))?;
    }
    #[cfg(not(unix))]
    let _ = is_secret;
    Ok(())
}

fn inspect_pem_cert(
    path: &std::path::Path,
) -> Result<(String, micro_otter::pq_tls::CertificateInfo), String> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let pem = std::fs::read_to_string(path)
        .map_err(|err| format!("Could not read certificate PEM: {err}"))?;
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|err| format!("Could not parse certificate PEM: {err}"))?;
    let info = micro_otter::pq_tls::inspect_and_validate_der(der.as_ref(), path)
        .map_err(|err| format!("Certificate validation failed: {err}"))?;
    Ok((pem, info))
}

/// Inspects existing scanner-managed ML-DSA-65 client certificates without mutating disk state.
pub fn inspect_managed_client_cert(base_dir: &std::path::Path) -> ManagedClientCertificateStatus {
    let (ca_cert_path, _ca_key_path, client_cert_path, client_key_path) =
        client_tls_paths(base_dir);
    if !ca_cert_path.exists() && !client_cert_path.exists() && !client_key_path.exists() {
        return ManagedClientCertificateStatus::uninitialized();
    }
    if !client_key_path.exists() {
        return ManagedClientCertificateStatus::error(
            "Managed Micro-Otter client private key is missing.",
            None,
        );
    }
    let (ca_pem, ca_info) = match inspect_pem_cert(&ca_cert_path) {
        Ok(pair) => pair,
        Err(err) => return ManagedClientCertificateStatus::error(err, None),
    };
    let (client_pem, client_info) = match inspect_pem_cert(&client_cert_path) {
        Ok(pair) => pair,
        Err(err) => return ManagedClientCertificateStatus::error(err, None),
    };
    if let Err(err) = std::fs::read_to_string(&client_key_path)
        .map_err(|err| format!("Could not read client private key: {err}"))
        .and_then(|key_pem| {
            validate_pem(
                "Managed Micro-Otter client private key",
                &key_pem,
                "-----BEGIN PRIVATE KEY-----",
            )
        })
    {
        return ManagedClientCertificateStatus::error(err, None);
    }
    let ca_fingerprint =
        validate_fingerprint(&ca_info.sha256_fingerprint).unwrap_or(ca_info.sha256_fingerprint);
    let client_fingerprint = validate_fingerprint(&client_info.sha256_fingerprint)
        .unwrap_or(client_info.sha256_fingerprint);
    ManagedClientCertificateStatus {
        state: "ready".to_string(),
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: Some(client_pem),
        ca_fingerprint: Some(ca_fingerprint),
        client_fingerprint: Some(client_fingerprint),
        expires_at: Some(client_info.not_after),
        request_id: None,
        error: None,
    }
}

/// Ensures a scanner-local ML-DSA-65 client CA and client leaf certificate exist on disk.
/// When `force_regenerate` is `false` and valid material is already present, reuses it.
pub fn ensure_managed_client_cert(
    base_dir: &std::path::Path,
    common_name: &str,
    force_regenerate: bool,
) -> Result<ManagedClientCertificateStatus, String> {
    if !force_regenerate {
        let existing = inspect_managed_client_cert(base_dir);
        if existing.state == "ready" {
            return Ok(existing);
        }
    }

    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65,
    };

    let sanitized_cn = common_name
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(64)
        .collect::<String>();
    let client_cn = if sanitized_cn.is_empty() {
        "otserver-otter".to_string()
    } else {
        sanitized_cn
    };
    let ca_cn = format!("{client_cn} Micro-Otter Client CA");

    let now = time::OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, ca_cn);
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = now - time::Duration::minutes(5);
    ca_params.not_after = now + time::Duration::days(MANAGED_CLIENT_CA_VALIDITY_DAYS);

    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|err| format!("Could not generate ML-DSA-65 client CA key: {err}"))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|err| format!("Could not self-sign ML-DSA-65 client CA: {err}"))?;
    let issuer = Issuer::new(ca_params, &ca_key);

    let mut client_params = CertificateParams::default();
    let mut client_dn = DistinguishedName::new();
    client_dn.push(DnType::CommonName, client_cn);
    client_params.distinguished_name = client_dn;
    client_params.is_ca = IsCa::NoCa;
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.not_before = now - time::Duration::minutes(5);
    client_params.not_after = now + time::Duration::days(MANAGED_CLIENT_CERT_VALIDITY_DAYS);

    let client_key = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|err| format!("Could not generate ML-DSA-65 client key: {err}"))?;
    let client_cert = client_params
        .signed_by(&client_key, &issuer)
        .map_err(|err| format!("Could not sign ML-DSA-65 client certificate: {err}"))?;

    let (ca_cert_path, ca_key_path, client_cert_path, client_key_path) = client_tls_paths(base_dir);
    write_managed_pem(&ca_cert_path, ca_cert.pem().as_bytes(), false)?;
    write_managed_pem(&ca_key_path, ca_key.serialize_pem().as_bytes(), true)?;
    write_managed_pem(&client_cert_path, client_cert.pem().as_bytes(), false)?;
    write_managed_pem(
        &client_key_path,
        client_key.serialize_pem().as_bytes(),
        true,
    )?;

    let status = inspect_managed_client_cert(base_dir);
    if status.state != "ready" {
        return Err(status
            .error
            .unwrap_or_else(|| "Generated client certificate failed validation.".into()));
    }
    Ok(status)
}

/// Loads the scanner's managed ML-DSA-65 client certificate and private key as a [`Credential`].
pub fn load_managed_client_credential(base_dir: &std::path::Path) -> Result<Credential, String> {
    let (_ca_cert_path, _ca_key_path, client_cert_path, client_key_path) =
        client_tls_paths(base_dir);
    let client_cert_pem = std::fs::read_to_string(&client_cert_path)
        .map_err(|err| format!("Could not read managed client certificate: {err}"))?;
    let client_key_pem = std::fs::read_to_string(&client_key_path)
        .map_err(|err| format!("Could not read managed client private key: {err}"))?;
    let credential = Credential {
        auth_mode: Some(AuthMode::MtlsPq),
        client_cert_pem: Some(client_cert_pem),
        client_key_pem: Some(client_key_pem),
        ..Credential::default()
    };
    validate_credential(&credential, Some(AuthMode::MtlsPq))?;
    Ok(credential)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{InterfaceRef, ScanExport, ScanInfo, ScannerInfo, validate};
    use micro_otter::inventory::{
        AgentInfo, BiosInfo, CollectorState, CpuInfo, DiskEncryptionInfo, DiskEncryptionVolume,
        FirewallInfo, FirewallProfile, HardwareInfo, IdentityInfo, IpAddress, MotherboardInfo,
        NetworkInfo, OsInfo, OverrideRecord, OverrideSourceKind, SecurityInfo,
        SecuritySoftwareRecord, SoftwareRecord,
    };

    fn sample_inventory_document() -> InventoryDocument {
        let mut doc = InventoryDocument::new(AgentInfo {
            version: "0.1.0".into(),
            id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
        });
        doc.identity = Some(IdentityInfo {
            hostname: Some("hmi-node-01".into()),
            fqdn: Some("hmi-node-01.plant.local".into()),
            manufacturer: Some("Siemens AG".into()),
            model: Some("SIMATIC IPC627E".into()),
            serial_number: Some("SN-IPC-99".into()),
            smbios_uuid: Some("00112233-4455-6677-8899-aabbccddeeff".into()),
            sku: Some("6ES7647-8BD30".into()),
            hypervisor: Some("kvm".into()),
            ..IdentityInfo::default()
        });
        doc.hardware = Some(HardwareInfo {
            cpu: Some(CpuInfo {
                manufacturer: Some("Intel".into()),
                model: Some("Xeon E-2278GE".into()),
                architecture: Some("x86_64".into()),
                cores: Some(8),
                threads: Some(16),
            }),
            memory_bytes: Some(16 * 1024 * 1024 * 1024),
            motherboard: Some(MotherboardInfo {
                manufacturer: Some("Siemens AG".into()),
                model: Some("A5E123456".into()),
                serial_number: None,
            }),
            bios: Some(BiosInfo {
                manufacturer: Some("American Megatrends".into()),
                version: Some("V24.01".into()),
                release_date: Some("2026-01-15".into()),
            }),
            ..HardwareInfo::default()
        });
        doc.os = Some(OsInfo {
            family: Some(OsFamily::Linux),
            name: Some("Ubuntu 24.04.1 LTS".into()),
            distribution: Some("ubuntu".into()),
            version: Some("24.04".into()),
            kernel_version: Some("6.8.0".into()),
            architecture: Some("x86_64".into()),
            ..OsInfo::default()
        });
        doc.network = Some(NetworkInfo {
            interfaces: vec![
                MicroNetworkInterface {
                    name: "lo".into(),
                    interface_type: Some("loopback".into()),
                    addresses: vec![IpAddress {
                        ip: "127.0.0.1".into(),
                        prefix: 8,
                    }],
                    status: Some("up".into()),
                    ..MicroNetworkInterface::default()
                },
                MicroNetworkInterface {
                    name: "eth0".into(),
                    description: Some("Intel I210".into()),
                    interface_type: Some("ethernet".into()),
                    mac: Some("00:1b:1b:01:02:03".into()),
                    addresses: vec![IpAddress {
                        ip: "192.168.10.25".into(),
                        prefix: 24,
                    }],
                    status: Some("up".into()),
                    is_virtual: Some(false),
                    speed_mbps: Some(1000),
                    vlan_id: Some(10),
                },
            ],
            default_gateways: Some(vec!["192.168.10.1".into()]),
            dns_servers: Some(vec!["192.168.10.53".into()]),
        });
        doc.software = Some(vec![SoftwareRecord {
            name: "openssl".into(),
            version: Some("3.0.13".into()),
            manager: Some("dpkg".into()),
            ..SoftwareRecord::default()
        }]);
        doc.security = Some(SecurityInfo {
            secure_boot: Some(true),
            firewall: Some(FirewallInfo {
                enabled: Some(true),
                status: Some("active".into()),
                profiles: Some(vec![FirewallProfile {
                    name: "default".into(),
                    enabled: Some(true),
                    status: Some("active".into()),
                }]),
            }),
            disk_encryption: Some(DiskEncryptionInfo {
                enabled: Some(true),
                status: Some("encrypted".into()),
                volumes: Some(vec![DiskEncryptionVolume {
                    device: Some("/dev/nvme0n1p2".into()),
                    mount_point: Some("/".into()),
                    status: Some("encrypted".into()),
                    method: Some("luks".into()),
                }]),
            }),
            security_software: Some(vec![SecuritySoftwareRecord {
                name: "ClamAV".into(),
                enabled: Some(true),
                ..SecuritySoftwareRecord::default()
            }]),
            ..SecurityInfo::default()
        });
        doc.status
            .insert(micro_otter::InventorySection::Identity, CollectorState::Ok);
        doc.status
            .insert(micro_otter::InventorySection::Hardware, CollectorState::Ok);
        doc.status
            .insert(micro_otter::InventorySection::Os, CollectorState::Ok);
        doc.status
            .insert(micro_otter::InventorySection::Network, CollectorState::Ok);
        doc.status
            .insert(micro_otter::InventorySection::Software, CollectorState::Ok);
        doc.status
            .insert(micro_otter::InventorySection::Security, CollectorState::Ok);
        doc
    }

    #[test]
    fn projects_inventory_for_self_report_and_micro_otter_and_sanitizes_secret_keys() {
        let mut doc = sample_inventory_document();
        doc.custom = Some(BTreeMap::from([
            ("plant_zone".into(), json!("line-a")),
            ("api_secret_token".into(), json!("should-be-stripped")),
            (
                "nested".into(),
                json!({ "ok": 1, "snmpCommunity": "private", "dbPassword": "x" }),
            ),
        ]));
        doc.overrides = Some(BTreeMap::from([(
            "custom.secret_field".into(),
            OverrideRecord {
                source: OverrideSourceKind::Static,
                original_value: Some(json!({ "oldPassword": "y", "keep": true })),
            },
        )]));

        let projected = project_inventory(
            &doc,
            ProjectionContext {
                source: Source::SelfReport,
                observed_at: "2026-12-12T12:00:00Z",
                target_ip: None,
                known_mac: None,
                preferred_interface: Some("eth0"),
                fallback_source_mac: None,
                capture_interfaces: &[],
                local_time_zone: Some("Europe/Berlin"),
                extra_raw: Map::new(),
                ports: Vec::new(),
            },
        )
        .unwrap();

        assert!(!projected.warnings.is_empty());
        let device = projected.device.expect("device");
        assert_eq!(device.mac_address, "00:1B:1B:01:02:03");
        assert_eq!(device.interfaces.len(), 1);
        assert_eq!(device.interfaces[0].speed, Some(1_000_000_000));
        let obs = &device.observations[0];
        assert_eq!(obs.source, Source::SelfReport);
        assert_eq!(obs.fields["hostname"], json!("hmi-node-01"));
        assert_eq!(obs.fields["vendor"], json!("Siemens AG"));
        assert_eq!(obs.fields["model"], json!("SIMATIC IPC627E"));
        assert_eq!(obs.fields["partNumber"], json!("6ES7647-8BD30"));
        assert_eq!(obs.fields["serialNumber"], json!("SN-IPC-99"));
        assert_eq!(obs.fields["firmwareVersion"], json!("V24.01"));
        assert_eq!(obs.fields["operatingSystem"], json!("Ubuntu 24.04.1 LTS"));
        assert_eq!(obs.fields["operatingSystemVendor"], json!("Canonical"));
        assert_eq!(obs.fields["osAccuracy"], json!(100));
        assert_eq!(obs.fields["networkMask"], json!("255.255.255.0"));
        assert_eq!(obs.fields["gatewayAddress"], json!("192.168.10.1"));
        assert_eq!(obs.fields["localTimeZone"], json!("Europe/Berlin"));
        assert!(obs.raw.get("serialClaim").is_none());
        assert_eq!(obs.raw["architecture"], json!("x86_64"));
        assert_eq!(
            obs.raw["microOtterInventory"]["schema"],
            json!("micro-otter.inventory")
        );
        assert_eq!(
            obs.raw["microOtterInventory"]["custom"]["plant_zone"],
            json!("line-a")
        );
        assert!(
            obs.raw["microOtterInventory"]["custom"]
                .get("api_secret_token")
                .is_none()
        );
        assert!(
            obs.raw["microOtterInventory"]["custom"]["nested"]
                .get("snmpCommunity")
                .is_none()
        );
        assert!(
            obs.raw["microOtterInventory"]["overrides"]
                .get("custom.secret_field")
                .is_none()
        );

        let export = ScanExport {
            format: "otserver-scan".into(),
            schema_version: 2,
            scanner: ScannerInfo {
                name: "OTserver Otter".into(),
                version: "0.4.0".into(),
                npcap_version: None,
            },
            scan: ScanInfo {
                id: Uuid::new_v4().to_string(),
                started_at: "2026-12-12T12:00:00Z".into(),
                finished_at: "2026-12-12T12:00:01Z".into(),
                targets: vec!["192.168.10.0/24".into()],
                interface: InterfaceRef {
                    id: "eth0".into(),
                    name: "eth0".into(),
                    mac_address: Some("00:1B:1B:01:02:03".into()),
                    addresses: vec!["192.168.10.25".into()],
                    ip_route_policy: Some("operating-system".into()),
                },
                partial: false,
            },
            devices: vec![device],
            links: Vec::new(),
            unresolved: Vec::new(),
            warnings: Vec::new(),
            errors: Vec::new(),
        };
        validate(&export).unwrap();
    }

    #[test]
    fn validates_settings_fail_closed_and_redacts_credential_debug() {
        let mut settings = ProbeSettings {
            enabled: true,
            ..ProbeSettings::default()
        };
        // Missing CA/pin trust config is allowed and uses unpinned PQ-TLS ML-DSA-65 verification.
        assert!(settings.validate().is_ok());

        // Invalid fingerprint rejected.
        settings
            .pinned_fingerprints
            .insert("192.0.2.1".into(), "not-hex".into());
        assert!(settings.validate().is_err());

        // Valid fingerprint passes for authMode = None.
        settings.pinned_fingerprints.insert(
            "192.0.2.1".into(),
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                .into(),
        );
        assert!(settings.validate().is_ok());

        // Password mode requires password credential.
        settings.auth_mode = Some(AuthMode::Password);
        assert!(settings.validate().is_err());

        let cred = Credential {
            auth_mode: Some(AuthMode::Password),
            username: Some("otter".into()),
            password: Some("super-secret-password".into()),
            client_cert_pem: None,
            client_key_pem: None,
        };
        let debug_text = format!("{cred:?}");
        assert!(!debug_text.contains("super-secret-password"));
        assert!(debug_text.contains("[REDACTED]"));

        settings.credentials.push(cred);
        assert!(settings.validate().is_ok());
        assert_eq!(settings.secret_values(), vec!["super-secret-password"]);

        // mTLS mode requires cert + key PEM.
        settings.auth_mode = Some(AuthMode::MtlsPq);
        settings.credentials = vec![Credential {
            auth_mode: Some(AuthMode::MtlsPq),
            client_cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".into(),
            ),
            client_key_pem: Some(
                "-----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----".into(),
            ),
            ..Credential::default()
        }];
        assert!(settings.validate().is_ok());
        assert_eq!(
            settings.secret_values(),
            vec!["-----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----"]
        );
    }

    #[tokio::test]
    async fn queries_live_pq_tls_micro_otter_agent_across_auth_and_trust_modes() {
        use chrono::Utc;
        use micro_otter::cache::InventoryCache;
        use micro_otter::collectors::{CollectorOutput, CollectorPayload};
        use micro_otter::config::{
            AuthMode as ServerAuthMode, AuthenticationConfig, Config as AgentConfig,
            TlsConfig as AgentTlsConfig,
        };
        use micro_otter::overrides::OverrideEngine;
        use micro_otter::server::HttpsServer;
        use micro_otter::sources::SourceEvaluator;
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65,
            SanType,
        };
        use std::sync::Arc;

        async fn build_seeded_cache(
            cfg: Arc<AgentConfig>,
            sample_doc: &InventoryDocument,
        ) -> Arc<InventoryCache> {
            let evaluator = SourceEvaluator::new(cfg.commands.clone());
            let override_engine = Arc::new(OverrideEngine::new(evaluator).unwrap());
            let cache = Arc::new(InventoryCache::new(
                sample_doc.agent.clone(),
                Arc::clone(&cfg),
                override_engine,
            ));
            let now = Utc::now();
            cache
                .record_collector_success(
                    micro_otter::InventorySection::Identity,
                    CollectorOutput::ok(CollectorPayload::Identity(
                        sample_doc.identity.clone().unwrap(),
                    )),
                    now,
                    1,
                )
                .await;
            cache
                .record_collector_success(
                    micro_otter::InventorySection::Network,
                    CollectorOutput::ok(CollectorPayload::Network(
                        sample_doc.network.clone().unwrap(),
                    )),
                    now,
                    1,
                )
                .await;
            cache.refresh_overrides().await;
            cache
        }

        let sample_doc = sample_inventory_document();
        let temp = std::env::temp_dir().join(format!("otter-micro-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp).unwrap();

        // --- Test A: auth_mode = "none" with pinned fingerprint ---
        let none_dir = temp.join("none");
        std::fs::create_dir_all(&none_dir).unwrap();
        let mut none_cfg = AgentConfig::default();
        none_cfg.server.listen_addresses = vec!["127.0.0.1".into()];
        none_cfg.server.allowed_networks = vec!["127.0.0.0/8".into()];
        none_cfg.authentication.mode = ServerAuthMode::None;
        let none_cfg = Arc::new(none_cfg);
        let none_cache = build_seeded_cache(Arc::clone(&none_cfg), &sample_doc).await;
        let none_server =
            HttpsServer::bind_with_port_override(none_cfg, none_cache, &none_dir, Some(0))
                .await
                .unwrap();
        let none_port = none_server.local_addrs()[0].port();
        let none_fp = none_server.cert_info().sha256_fingerprint.clone();
        let none_handle = none_server.start();

        let none_settings = ProbeSettings {
            enabled: true,
            port: none_port,
            auth_mode: Some(AuthMode::None),
            timeout_seconds: 5,
            pinned_fingerprints: BTreeMap::from([("127.0.0.1".into(), none_fp)]),
            ..ProbeSettings::default()
        };
        let outcome = query_target(Ipv4Addr::LOCALHOST, None, &none_settings).await;
        assert_eq!(outcome.status, ProbeStatus::Success, "{}", outcome.detail);
        let obs = outcome.unresolved.expect("none-mode loopback observation");
        assert_eq!(obs.raw["authMode"], json!("none"));
        assert_eq!(obs.raw["trustMode"], json!("pin"));

        let auto_with_full_credential_list = ProbeSettings {
            auth_mode: None,
            credentials: vec![
                Credential {
                    auth_mode: Some(AuthMode::Password),
                    password: Some("unused-password".into()),
                    ..Credential::default()
                };
                MAX_CREDENTIALS
            ],
            ..none_settings.clone()
        };
        let outcome =
            query_target(Ipv4Addr::LOCALHOST, None, &auto_with_full_credential_list).await;
        assert_eq!(outcome.status, ProbeStatus::Success, "{}", outcome.detail);
        assert_eq!(outcome.unresolved.unwrap().raw["authMode"], json!("none"));

        // Unpinned PQ-TLS discovery works without pre-configured CA PEM or fingerprint pins.
        let unpinned_none_settings = ProbeSettings {
            pinned_fingerprints: BTreeMap::new(),
            ca_pem: None,
            ..none_settings.clone()
        };
        let unpinned_outcome =
            query_target(Ipv4Addr::LOCALHOST, None, &unpinned_none_settings).await;
        assert_eq!(
            unpinned_outcome.status,
            ProbeStatus::Success,
            "{}",
            unpinned_outcome.detail
        );
        let unpinned_obs = unpinned_outcome
            .unresolved
            .expect("unpinned none-mode loopback observation");
        assert_eq!(unpinned_obs.raw["authMode"], json!("none"));
        assert_eq!(unpinned_obs.raw["trustMode"], json!("unpinned"));
        let strict_password = ProbeSettings {
            auth_mode: Some(AuthMode::Password),
            credentials: vec![Credential {
                password: Some("configured-password".into()),
                ..Credential::default()
            }],
            ..none_settings.clone()
        };
        let mismatch = query_target(Ipv4Addr::LOCALHOST, None, &strict_password).await;
        assert_eq!(mismatch.status, ProbeStatus::Failure);
        assert_eq!(mismatch.stage, "authenticate");
        none_handle.shutdown().await;

        // Closed port produces NoResponse (never fails scan).
        let closed = query_target(Ipv4Addr::LOCALHOST, None, &none_settings).await;
        assert_eq!(closed.status, ProbeStatus::NoResponse);

        // --- Test B: auth_mode = "password" with pinned fingerprint ---
        let pw_dir = temp.join("pw");
        std::fs::create_dir_all(&pw_dir).unwrap();
        let password_path = pw_dir.join("agent.password");
        let password = "pq-test-password-123456";
        std::fs::write(&password_path, format!("{password}\n")).unwrap();

        let mut pw_cfg = AgentConfig::default();
        pw_cfg.server.listen_addresses = vec!["127.0.0.1".into()];
        pw_cfg.server.allowed_networks = vec!["127.0.0.0/8".into()];
        pw_cfg.authentication = AuthenticationConfig {
            mode: ServerAuthMode::Password,
            password_file: Some(password_path),
            username: "otter".into(),
        };
        let pw_cfg = Arc::new(pw_cfg);
        let pw_cache = build_seeded_cache(Arc::clone(&pw_cfg), &sample_doc).await;
        let pw_server = HttpsServer::bind_with_port_override(pw_cfg, pw_cache, &pw_dir, Some(0))
            .await
            .unwrap();
        let pw_port = pw_server.local_addrs()[0].port();
        let pw_fp = pw_server.cert_info().sha256_fingerprint.clone();
        let pw_handle = pw_server.start();

        // No password configured -> still retains discovered root endpoint evidence on device.
        let unauth_pw_settings = ProbeSettings {
            enabled: true,
            port: pw_port,
            timeout_seconds: 5,
            ..ProbeSettings::default()
        };
        let unauth = query_target(
            Ipv4Addr::LOCALHOST,
            Some("00:11:22:33:44:55"),
            &unauth_pw_settings,
        )
        .await;
        assert_eq!(unauth.status, ProbeStatus::Failure);
        assert_eq!(unauth.stage, "authenticate");
        let discovered_dev = unauth
            .device
            .expect("discovered Micro-Otter root attached to known MAC device");
        assert_eq!(discovered_dev.mac_address, "00:11:22:33:44:55");
        assert_eq!(discovered_dev.ports.len(), 1);
        assert_eq!(discovered_dev.ports[0].key, format!("tcp:{pw_port}"));
        assert_eq!(discovered_dev.observations.len(), 1);
        let root_obs = &discovered_dev.observations[0];
        assert_eq!(root_obs.source, Source::MicroOtter);
        assert_eq!(root_obs.fields["protocols"], json!(["micro-otter"]));
        assert_eq!(root_obs.raw["authMode"], json!("password"));
        assert_eq!(root_obs.raw["trustMode"], json!("unpinned"));
        assert_eq!(root_obs.raw["authenticated"], json!(false));
        assert_eq!(root_obs.raw["inventoryCollected"], json!(false));
        assert!(root_obs.raw.get("microOtterAgentId").is_some());
        assert!(root_obs.raw.get("microOtterInventory").is_none());
        let mut scan = crate::contract::ScanExport {
            format: "otserver-scan".into(),
            schema_version: 2,
            scanner: crate::contract::ScannerInfo {
                name: "OTserver Otter".into(),
                version: "0.4.0".into(),
                npcap_version: None,
            },
            scan: crate::contract::ScanInfo {
                id: "550e8400-e29b-41d4-a716-446655440000".into(),
                started_at: "2026-12-13T15:00:00Z".into(),
                finished_at: "2026-12-13T15:00:01Z".into(),
                targets: vec!["127.0.0.1".into()],
                interface: crate::contract::InterfaceRef {
                    id: "eth0".into(),
                    name: "eth0".into(),
                    mac_address: Some("02:00:00:00:00:01".into()),
                    addresses: vec!["127.0.0.1".into()],
                    ip_route_policy: Some("operating-system".into()),
                },
                partial: true,
            },
            devices: vec![discovered_dev],
            links: Vec::new(),
            unresolved: Vec::new(),
            warnings: Vec::new(),
            errors: Vec::new(),
        };
        crate::contract::validate(&scan).unwrap();
        scan.devices.clear();

        // Wrong password -> explicit HTTP 401 failure without leaking password, retaining root discovery.
        let wrong_settings = ProbeSettings {
            enabled: true,
            port: pw_port,
            auth_mode: Some(AuthMode::Password),
            timeout_seconds: 5,
            pinned_fingerprints: BTreeMap::from([("127.0.0.1".into(), pw_fp.clone())]),
            credentials: vec![Credential {
                auth_mode: Some(AuthMode::Password),
                username: Some("otter".into()),
                password: Some("wrong-password-12345".into()),
                ..Credential::default()
            }],
            ..ProbeSettings::default()
        };
        let failed = query_target(Ipv4Addr::LOCALHOST, None, &wrong_settings).await;
        assert_eq!(failed.status, ProbeStatus::Failure);
        assert_eq!(failed.stage, "authenticate");
        assert!(!failed.detail.contains("wrong-password-12345"));
        let failed_obs = failed
            .unresolved
            .expect("root discovery retained as unresolved when MAC unknown");
        assert_eq!(failed_obs.source, Source::MicroOtter);
        assert_eq!(failed_obs.raw["authenticated"], json!(false));
        assert_eq!(failed_obs.raw["authMode"], json!("password"));
        scan.unresolved.push(failed_obs);
        crate::contract::validate(&scan).unwrap();

        // Correct password -> full Micro-Otter observation.
        let ok_settings = ProbeSettings {
            credentials: vec![Credential {
                auth_mode: Some(AuthMode::Password),
                username: Some("otter".into()),
                password: Some(password.into()),
                ..Credential::default()
            }],
            ..wrong_settings.clone()
        };
        let outcome = query_target(Ipv4Addr::LOCALHOST, None, &ok_settings).await;
        assert_eq!(outcome.status, ProbeStatus::Success, "{}", outcome.detail);
        let obs = outcome
            .unresolved
            .expect("password-mode loopback observation");
        assert_eq!(obs.raw["listeners"][0]["port"], json!(pw_port));
        assert_eq!(obs.source, Source::MicroOtter);
        assert_eq!(obs.fields["hostname"], json!("hmi-node-01"));
        assert_eq!(obs.raw["authMode"], json!("password"));
        assert_eq!(obs.raw["trustMode"], json!("pin"));
        assert_eq!(
            obs.raw["microOtterInventory"]["schema"],
            json!("micro-otter.inventory")
        );
        assert!(obs.raw.get("serialClaim").is_none());

        // Mismatched fingerprint pin -> fail closed TLS error.
        let bad_pin_settings = ProbeSettings {
            pinned_fingerprints: BTreeMap::from([("*".into(), "00".repeat(32))]),
            ..ok_settings
        };
        let pin_fail = query_target(Ipv4Addr::LOCALHOST, None, &bad_pin_settings).await;
        assert_eq!(pin_fail.status, ProbeStatus::Failure);
        assert_eq!(pin_fail.stage, "tls");

        // --- Test C: auth_mode = "mtls_pq" with ML-DSA-65 CA bundle trust ---
        let mtls_dir = temp.join("mtls");
        std::fs::create_dir_all(&mtls_dir).unwrap();
        let mut ca_params = CertificateParams::default();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "otter-test-ca");
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, &ca_key);

        let mut srv_params = CertificateParams::default();
        srv_params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let mut cli_params = CertificateParams::default();
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let ca_path = mtls_dir.join("ca.pem");
        let srv_cert_path = mtls_dir.join("server.crt.pem");
        let srv_key_path = mtls_dir.join("server.key.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();

        let mut mtls_cfg = AgentConfig::default();
        mtls_cfg.server.listen_addresses = vec!["127.0.0.1".into()];
        mtls_cfg.server.allowed_networks = vec!["127.0.0.0/8".into()];
        mtls_cfg.tls = AgentTlsConfig {
            certificate_file: Some(srv_cert_path),
            private_key_file: Some(srv_key_path),
            client_ca_file: Some(ca_path),
        };
        mtls_cfg.authentication.mode = ServerAuthMode::MtlsPq;
        let mtls_cfg = Arc::new(mtls_cfg);
        let mtls_cache = build_seeded_cache(Arc::clone(&mtls_cfg), &sample_doc).await;
        let mtls_server =
            HttpsServer::bind_with_port_override(mtls_cfg, mtls_cache, &mtls_dir, Some(0))
                .await
                .unwrap();
        let mtls_port = mtls_server.local_addrs()[0].port();
        let mtls_handle = mtls_server.start();

        let mtls_settings = ProbeSettings {
            enabled: true,
            port: mtls_port,
            auth_mode: Some(AuthMode::MtlsPq),
            timeout_seconds: 5,
            ca_pem: Some(ca_cert.pem()),
            credentials: vec![Credential {
                auth_mode: Some(AuthMode::MtlsPq),
                client_cert_pem: Some(cli_cert.pem()),
                client_key_pem: Some(cli_key.serialize_pem()),
                ..Credential::default()
            }],
            ..ProbeSettings::default()
        };
        let mtls_outcome = query_target(Ipv4Addr::LOCALHOST, None, &mtls_settings).await;
        assert_eq!(
            mtls_outcome.status,
            ProbeStatus::Success,
            "{}",
            mtls_outcome.detail
        );
        let obs = mtls_outcome.unresolved.expect("mTLS loopback observation");
        assert_eq!(obs.raw["authMode"], json!("mtls_pq"));
        assert_eq!(obs.raw["trustMode"], json!("ca"));

        let mixed_credentials = vec![
            Credential {
                auth_mode: Some(AuthMode::Password),
                password: Some(password.into()),
                ..Credential::default()
            },
            mtls_settings.credentials[0].clone(),
        ];
        let mixed_password = ProbeSettings {
            auth_mode: None,
            credentials: mixed_credentials.clone(),
            ..wrong_settings
        };
        let outcome = query_target(Ipv4Addr::LOCALHOST, None, &mixed_password).await;
        assert_eq!(outcome.status, ProbeStatus::Success, "{}", outcome.detail);
        assert_eq!(
            outcome.unresolved.unwrap().raw["authMode"],
            json!("password")
        );
        pw_handle.shutdown().await;

        let mixed_mtls = ProbeSettings {
            auth_mode: None,
            credentials: mixed_credentials,
            ..mtls_settings
        };
        let outcome = query_target(Ipv4Addr::LOCALHOST, None, &mixed_mtls).await;
        assert_eq!(outcome.status, ProbeStatus::Success, "{}", outcome.detail);
        assert_eq!(
            outcome.unresolved.unwrap().raw["authMode"],
            json!("mtls_pq")
        );
        let no_mtls = ProbeSettings {
            auth_mode: Some(AuthMode::None),
            ..mixed_mtls
        };
        let outcome = query_target(Ipv4Addr::LOCALHOST, None, &no_mtls).await;
        assert_ne!(outcome.status, ProbeStatus::Success);
        mtls_handle.shutdown().await;

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn covers_auth_mode_parsing_validation_errors_and_os_helpers() {
        assert_eq!("none".parse::<AuthMode>().unwrap(), AuthMode::None);
        assert_eq!("password".parse::<AuthMode>().unwrap(), AuthMode::Password);
        assert_eq!("mtls_pq".parse::<AuthMode>().unwrap(), AuthMode::MtlsPq);
        assert_eq!("mtls-pq".parse::<AuthMode>().unwrap(), AuthMode::MtlsPq);
        assert!("bogus".parse::<AuthMode>().is_err());
        assert_eq!(AuthMode::MtlsPq.to_string(), "mtls_pq");

        // Port, timeout, targets, CA PEM, fingerprint key, credential count & conflicts.
        let base = ProbeSettings::default();
        assert!(
            ProbeSettings {
                port: 0,
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProbeSettings {
                timeout_seconds: 0,
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProbeSettings {
                timeout_seconds: 121,
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProbeSettings {
                targets: vec!["not-an-ip".into()],
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProbeSettings {
                ca_pem: Some("not-a-pem".into()),
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProbeSettings {
                pinned_fingerprints: BTreeMap::from([("bad-host".into(), "aa".repeat(32))]),
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            validate_credential(
                &Credential {
                    username: Some("bad:user".into()),
                    password: Some("pw".into()),
                    ..Credential::default()
                },
                Some(AuthMode::Password),
            )
            .is_err()
        );
        assert!(
            validate_credential(
                &Credential {
                    auth_mode: Some(AuthMode::None),
                    ..Credential::default()
                },
                Some(AuthMode::Password),
            )
            .is_err()
        );
        assert!(
            validate_credential(
                &Credential {
                    auth_mode: Some(AuthMode::MtlsPq),
                    client_cert_pem: Some(
                        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".into()
                    ),
                    ..Credential::default()
                },
                Some(AuthMode::MtlsPq),
            )
            .is_err()
        );

        // Target resolution: explicit targets vs fallback probe_targets.
        let fallback = BTreeSet::from([Ipv4Addr::new(192, 0, 2, 5)]);
        assert_eq!(resolve_targets(&base, &fallback).unwrap(), fallback);
        let explicit = ProbeSettings {
            targets: vec!["192.0.2.10".into()],
            ..base.clone()
        };
        assert_eq!(
            resolve_targets(&explicit, &fallback).unwrap(),
            BTreeSet::from([Ipv4Addr::new(192, 0, 2, 10)])
        );

        // OS version & vendor helpers.
        let win = OsInfo {
            family: Some(OsFamily::Windows),
            name: Some("Windows 11 Pro".into()),
            version: Some("10.0".into()),
            build: Some("22631".into()),
            revision: Some("4169".into()),
            ..OsInfo::default()
        };
        assert_eq!(
            format_os_version(&win).as_deref(),
            Some("10.0 (build 22631.4169)")
        );
        assert_eq!(infer_os_vendor(&win).as_deref(), Some("Microsoft"));
        for (distro, expected) in [
            ("ubuntu", Some("Canonical")),
            ("debian", Some("Debian")),
            ("rhel", Some("Red Hat")),
            ("sles", Some("SUSE")),
            ("alpine", Some("Alpine Linux")),
            ("arch", Some("Arch Linux")),
            ("rocky", Some("Rocky Enterprise Software Foundation")),
            ("alma", Some("AlmaLinux OS Foundation")),
            ("custom-os", None),
        ] {
            let os = OsInfo {
                family: Some(OsFamily::Linux),
                distribution: Some(distro.into()),
                ..OsInfo::default()
            };
            assert_eq!(infer_os_vendor(&os).as_deref(), expected);
        }

        // Error classification coverage.
        assert_eq!(
            classify_client_error(
                &ClientError::RateLimited {
                    retry_after_secs: Some(30)
                },
                AuthMode::Password
            )
            .0,
            "authenticate"
        );
        assert_eq!(
            classify_client_error(&ClientError::SchemaValidation("bad".into()), AuthMode::None).0,
            "validate"
        );
        assert_eq!(
            classify_client_error(
                &ClientError::ResponseTooLarge { limit: 1024 },
                AuthMode::None
            )
            .0,
            "http"
        );
        assert_eq!(
            classify_client_error(
                &ClientError::UnexpectedStatus {
                    status: 500,
                    body: "err".into()
                },
                AuthMode::None
            )
            .0,
            "http"
        );
        assert_eq!(
            classify_client_error(
                &ClientError::Decompression("bad gzip".into()),
                AuthMode::None
            )
            .0,
            "http"
        );
        assert_eq!(
            classify_client_error(&ClientError::Http("bad header".into()), AuthMode::None).0,
            "http"
        );
        assert_eq!(
            classify_client_error(
                &ClientError::InvalidConfig("bad cfg".into()),
                AuthMode::None
            )
            .0,
            "configure"
        );
        assert!(is_no_response_error(&ClientError::Timeout));
        assert!(is_no_response_error(&ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused"
        ))));
        assert!(!is_no_response_error(&ClientError::Unauthorized));
    }

    #[tokio::test]
    async fn managed_client_cert_generates_reuses_regenerates_and_authenticates_mtls() {
        use micro_otter::cache::InventoryCache;
        use micro_otter::collectors::{CollectorOutput, CollectorPayload};
        use micro_otter::config::{
            AuthMode as ServerAuthMode, AuthenticationConfig, Config as AgentConfig,
            TlsConfig as AgentTlsConfig,
        };
        use micro_otter::overrides::OverrideEngine;
        use micro_otter::server::HttpsServer;
        use micro_otter::sources::SourceEvaluator;
        use std::sync::Arc;

        let dir =
            std::env::temp_dir().join(format!("otter-managed-client-cert-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(inspect_managed_client_cert(&dir).state, "uninitialized");

        let first = ensure_managed_client_cert(&dir, "plant-scanner-01", false).unwrap();
        assert_eq!(first.state, "ready");
        assert!(
            first
                .ca_cert_pem
                .as_deref()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        assert!(
            first
                .client_cert_pem
                .as_deref()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        assert_eq!(first.ca_fingerprint.as_deref().unwrap().len(), 64);
        assert_eq!(first.client_fingerprint.as_deref().unwrap().len(), 64);
        assert!(first.expires_at.is_some());

        // Reuses existing valid certificates when force_regenerate is false.
        let reused = ensure_managed_client_cert(&dir, "plant-scanner-01", false).unwrap();
        assert_eq!(reused.ca_fingerprint, first.ca_fingerprint);
        assert_eq!(reused.client_fingerprint, first.client_fingerprint);

        // Regenerates fresh CA and client certificates when force_regenerate is true.
        let rotated = ensure_managed_client_cert(&dir, "plant-scanner-01", true).unwrap();
        assert_eq!(rotated.state, "ready");
        assert_ne!(rotated.ca_fingerprint, first.ca_fingerprint);
        assert_ne!(rotated.client_fingerprint, first.client_fingerprint);

        // Verify live PQ-TLS 1.3 mTLS handshake against a Micro-Otter server trusting the generated CA.
        let server_dir = dir.join("server");
        std::fs::create_dir_all(&server_dir).unwrap();
        let ca_path = server_dir.join("client-ca.pem");
        std::fs::write(&ca_path, rotated.ca_cert_pem.as_deref().unwrap()).unwrap();

        let mut cfg = AgentConfig::default();
        cfg.server.listen_addresses = vec!["127.0.0.1".into()];
        cfg.server.allowed_networks = vec!["127.0.0.0/8".into()];
        cfg.server.port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        cfg.authentication = AuthenticationConfig {
            mode: ServerAuthMode::MtlsPq,
            username: DEFAULT_AUTH_USERNAME.into(),
            password_file: None,
        };
        cfg.tls = AgentTlsConfig {
            certificate_file: None,
            private_key_file: None,
            client_ca_file: Some(ca_path),
        };
        let cfg = Arc::new(cfg);
        let sample = sample_inventory_document();
        let evaluator = SourceEvaluator::new(cfg.commands.clone());
        let override_engine = Arc::new(OverrideEngine::new(evaluator).unwrap());
        let cache = Arc::new(InventoryCache::new(
            sample.agent.clone(),
            cfg.clone(),
            override_engine,
        ));
        cache
            .record_collector_success(
                micro_otter::InventorySection::Identity,
                CollectorOutput::ok(CollectorPayload::Identity(sample.identity.clone().unwrap())),
                chrono::Utc::now(),
                1,
            )
            .await;

        let server = HttpsServer::bind(cfg, cache, &server_dir).await.unwrap();
        let port = server.local_addrs()[0].port();
        let handle = server.start();

        let cred = load_managed_client_credential(&dir).unwrap();
        let settings = ProbeSettings {
            enabled: true,
            port,
            auth_mode: Some(AuthMode::MtlsPq),
            timeout_seconds: 5,
            credentials: vec![cred],
            ..ProbeSettings::default()
        };
        let outcome = query_target(Ipv4Addr::LOCALHOST, None, &settings).await;
        handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(outcome.status, ProbeStatus::Success, "{}", outcome.detail);
        let obs = outcome.unresolved.expect("loopback mTLS observation");
        assert_eq!(obs.raw["authMode"], json!("mtls_pq"));
        assert_eq!(obs.raw["trustMode"], json!("unpinned"));
    }
}
