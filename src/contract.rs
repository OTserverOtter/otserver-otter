use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanExport {
    pub format: String,
    pub schema_version: u8,
    pub scanner: ScannerInfo,
    pub scan: ScanInfo,
    pub devices: Vec<Device>,
    pub links: Vec<TopologyLink>,
    pub unresolved: Vec<Observation>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerInfo {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub npcap_version: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanInfo {
    pub id: String,
    pub started_at: String,
    pub finished_at: String,
    pub targets: Vec<String>,
    pub interface: InterfaceRef,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceRef {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_route_policy: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub mac_address: String,
    #[serde(default)]
    pub mac_addresses: Vec<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub observations: Vec<Observation>,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
    #[serde(default)]
    pub ports: Vec<Port>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub source: Source,
    pub observed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, Value>,
    #[serde(default)]
    pub raw: Value,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Arp,
    Bacnet,
    BeckhoffAds,
    Cdp,
    Dnp3,
    Dpws,
    EthernetIp,
    Http,
    Https,
    Iec61850,
    Lldp,
    Mdns,
    Melsec,
    MicroOtter,
    ModbusTcp,
    Netbios,
    NiagaraFox,
    OmronFins,
    OpcUa,
    OsFingerprint,
    ProfinetDcp,
    S7,
    SelfReport,
    Snmp,
    Unknown,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::Arp => "arp",
            Self::Bacnet => "bacnet",
            Self::BeckhoffAds => "beckhoff-ads",
            Self::Cdp => "cdp",
            Self::Dnp3 => "dnp3",
            Self::Dpws => "dpws",
            Self::EthernetIp => "ethernet-ip",
            Self::Http => "http",
            Self::Https => "https",
            Self::Iec61850 => "iec61850",
            Self::Lldp => "lldp",
            Self::Mdns => "mdns",
            Self::Melsec => "melsec",
            Self::MicroOtter => "micro-otter",
            Self::ModbusTcp => "modbus-tcp",
            Self::Netbios => "netbios",
            Self::NiagaraFox => "niagara-fox",
            Self::OmronFins => "omron-fins",
            Self::OpcUa => "opc-ua",
            Self::OsFingerprint => "os-fingerprint",
            Self::ProfinetDcp => "profinet-dcp",
            Self::S7 => "s7",
            Self::SelfReport => "self-report",
            Self::Snmp => "snmp",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterface {
    pub key: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oper_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u64>,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Port {
    pub key: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub vlans: Vec<u16>,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyLink {
    pub source: Source,
    pub observed_at: String,
    pub local: Endpoint,
    pub remote: Endpoint,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    pub mac_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub station_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_mac: Option<String>,
}

pub fn normalize_mac(value: &str) -> Option<String> {
    let hex: String = value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if hex.len() != 12 {
        return None;
    }
    Some(
        hex.as_bytes()
            .chunks(2)
            .map(|part| std::str::from_utf8(part).unwrap().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn mac_bytes(value: &str) -> Option<[u8; 6]> {
    let normalized = normalize_mac(value)?;
    let mut bytes = [0; 6];
    for (index, part) in normalized.split(':').enumerate() {
        bytes[index] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(bytes)
}

pub fn format_mac(value: &[u8]) -> String {
    value
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

pub(crate) fn normalize_device_macs(device: &mut Device) {
    let Some(mac) = normalize_mac(&device.mac_address) else {
        return;
    };
    device.mac_address = mac.clone();
    device.mac_addresses = device
        .mac_addresses
        .iter()
        .filter_map(|value| normalize_mac(value))
        .chain(std::iter::once(mac))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
}

pub fn merge_devices(devices: Vec<Device>) -> Vec<Device> {
    let mut merged = BTreeMap::<String, Device>::new();
    let mut retained = Vec::new();
    for mut device in devices {
        let Some(mac) = normalize_mac(&device.mac_address) else {
            // Retain it so validate reports the malformed MAC instead of the
            // export silently losing a discovered device.
            retained.push(device);
            continue;
        };
        device.mac_address = mac.clone();
        let target = merged.entry(mac.clone()).or_insert_with(|| Device {
            mac_address: mac,
            ..Device::default()
        });
        target.mac_addresses.append(&mut device.mac_addresses);
        target.ip_addresses.append(&mut device.ip_addresses);
        target.observations.append(&mut device.observations);
        target.interfaces.append(&mut device.interfaces);
        target.ports.append(&mut device.ports);
    }
    for device in merged.values_mut() {
        normalize_device_macs(device);
        device.ip_addresses.sort();
        device.ip_addresses.dedup();
    }
    merged.into_values().chain(retained).collect()
}

pub fn unique_ip_identities(devices: &[Device]) -> BTreeMap<String, String> {
    let mut values = BTreeMap::<String, BTreeSet<String>>::new();
    for device in devices {
        for ip in &device.ip_addresses {
            values
                .entry(ip.clone())
                .or_default()
                .insert(device.mac_address.clone());
        }
    }
    values
        .into_iter()
        .filter_map(|(ip, macs)| (macs.len() == 1).then(|| (ip, macs.into_iter().next().unwrap())))
        .collect()
}

pub fn validate(scan: &ScanExport) -> Result<(), String> {
    if scan.format != "otserver-scan" || scan.schema_version != 2 {
        return Err("Unsupported scanner file. Expected otserver-scan schemaVersion 2.".into());
    }
    if scan.scan.targets.is_empty() {
        return Err("At least one scan target is required.".into());
    }
    let mut identities = BTreeSet::new();
    for device in &scan.devices {
        let Some(mac) = normalize_mac(&device.mac_address) else {
            return Err(format!(
                "Invalid device MAC address: {}",
                device.mac_address
            ));
        };
        if mac != device.mac_address || !identities.insert(mac) {
            return Err(format!(
                "Duplicate or non-normalized device MAC: {}",
                device.mac_address
            ));
        }
        if device.observations.is_empty() {
            return Err(format!(
                "Device {} has no observations.",
                device.mac_address
            ));
        }
    }
    let value = serde_json::to_value(scan).map_err(|error| error.to_string())?;
    validate_json(&value)
}

pub fn validate_micro_otter_inventory_json(value: &Value) -> Result<(), String> {
    micro_otter::validate_inventory_value(value).map_err(|error| {
        format!("Embedded microOtterInventory does not match inventory-v1.schema.json: {error}")
    })
}

pub fn validate_json(value: &Value) -> Result<(), String> {
    static SCAN_VALIDATOR: std::sync::OnceLock<Result<jsonschema::Validator, String>> =
        std::sync::OnceLock::new();
    let validator = SCAN_VALIDATOR
        .get_or_init(|| {
            let schema: Value =
                serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
                    .map_err(|error| format!("Invalid canonical scan schema: {error}"))?;
            jsonschema::draft202012::options()
                .should_validate_formats(true)
                .build(&schema)
                .map_err(|error| format!("Invalid canonical scan schema: {error}"))
        })
        .as_ref()
        .map_err(Clone::clone)?;
    validator
        .validate(value)
        .map_err(|error| format!("Scan export does not match the canonical schema: {error}"))?;
    validate_embedded_micro_otter_inventories(value)?;
    reject_secrets(value, "")
}

fn validate_embedded_micro_otter_inventories(value: &Value) -> Result<(), String> {
    if let Some(devices) = value.get("devices").and_then(Value::as_array) {
        for device in devices {
            if let Some(observations) = device.get("observations").and_then(Value::as_array) {
                for observation in observations {
                    if let Some(inventory) = observation
                        .get("raw")
                        .and_then(Value::as_object)
                        .and_then(|raw| raw.get("microOtterInventory"))
                    {
                        validate_micro_otter_inventory_json(inventory)?;
                    }
                }
            }
        }
    }
    if let Some(unresolved) = value.get("unresolved").and_then(Value::as_array) {
        for observation in unresolved {
            if let Some(inventory) = observation
                .get("raw")
                .and_then(Value::as_object)
                .and_then(|raw| raw.get("microOtterInventory"))
            {
                validate_micro_otter_inventory_json(inventory)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn is_secret_like_key(key: &str) -> bool {
    // SMB challenge bytes and OPC UA policy metadata are discovery evidence.
    if matches!(
        key,
        "sessionResponseHex" | "userTokenPolicies" | "userTokenTypes"
    ) {
        return false;
    }
    let normalized = key.replace(['-', '_', '.', ' '], "").to_ascii_lowercase();
    [
        "apikey",
        "clientkey",
        "community",
        "credential",
        "hash",
        "password",
        "privatekey",
        "salt",
        "secret",
        "session",
        "token",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

fn reject_secrets(value: &Value, path: &str) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if is_secret_like_key(key) {
                    return Err(format!(
                        "Export contains a secret-like field at {path}/{key}."
                    ));
                }
                reject_secrets(value, &format!("{path}/{key}"))?;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                reject_secrets(value, &format!("{path}/{index}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Defense in depth beyond key-name matching: a configured credential value
/// must not appear anywhere in the export. Only values of at least 8 bytes are
/// checked, so harmless words such as the default community "public" cannot
/// fail an export.
pub fn reject_credential_values(scan: &ScanExport, secrets: &[String]) -> Result<(), String> {
    let value = serde_json::to_value(scan).map_err(|error| error.to_string())?;
    reject_secret_values(&value, secrets, "")
}

fn reject_secret_values(value: &Value, secrets: &[String], path: &str) -> Result<(), String> {
    match value {
        Value::String(text) => {
            if secrets.iter().any(|secret| {
                secret.len() >= 8 && !secret.is_empty() && text.contains(secret.as_str())
            }) {
                return Err(format!(
                    "Export contains a configured credential value at {path}."
                ));
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                reject_secret_values(value, secrets, &format!("{path}/{key}"))?;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                reject_secret_values(value, secrets, &format!("{path}/{index}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn observation() -> Observation {
        Observation {
            source: Source::Arp,
            observed_at: "2026-08-11T00:00:00Z".into(),
            ip_address: None,
            mac_address: None,
            fields: BTreeMap::new(),
            raw: Value::Null,
            warnings: vec![],
        }
    }

    fn export(devices: Vec<Device>) -> ScanExport {
        ScanExport {
            format: "otserver-scan".into(),
            schema_version: 2,
            scanner: ScannerInfo {
                name: "OTserver Otter".into(),
                version: "0.2.0".into(),
                npcap_version: None,
            },
            scan: ScanInfo {
                id: uuid::Uuid::new_v4().to_string(),
                started_at: "2026-08-11T00:00:00Z".into(),
                finished_at: "2026-08-11T00:01:00Z".into(),
                targets: vec!["192.0.2.0/24".into()],
                interface: InterfaceRef {
                    id: "test".into(),
                    name: "test".into(),
                    mac_address: None,
                    addresses: vec![],
                    ip_route_policy: None,
                },
                partial: false,
            },
            devices,
            links: vec![],
            unresolved: vec![],
            warnings: vec![],
            errors: vec![],
        }
    }

    #[test]
    fn normalizes_and_merges_only_by_mac() {
        assert_eq!(
            normalize_mac("00-1a-2b-3c-4d-5e").as_deref(),
            Some("00:1A:2B:3C:4D:5E")
        );
        assert!(normalize_mac("192.0.2.1").is_none());
        let devices = merge_devices(vec![
            Device {
                mac_address: "00-1a-2b-3c-4d-5e".into(),
                ip_addresses: vec!["192.0.2.1".into()],
                ..Device::default()
            },
            Device {
                mac_address: "00:1A:2B:3C:4D:5E".into(),
                ip_addresses: vec!["192.0.2.2".into()],
                ..Device::default()
            },
        ]);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ip_addresses.len(), 2);

        // A malformed MAC is retained so validate reports it loudly instead of
        // the export silently losing a discovered device.
        let retained = merge_devices(vec![Device {
            mac_address: "not-a-mac".into(),
            ..Device::default()
        }]);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].mac_address, "not-a-mac");
    }

    #[test]
    fn converts_between_mac_text_and_bytes() {
        let bytes = mac_bytes("00-1a-2b-3c-4d-5e").unwrap();
        assert_eq!(bytes, [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        assert_eq!(format_mac(&bytes), "00:1A:2B:3C:4D:5E");
        assert!(mac_bytes("192.0.2.1").is_none());
    }

    #[test]
    fn validates_contract_and_rejects_secret_material() {
        let valid_device = || Device {
            mac_address: "00:1A:2B:3C:4D:5E".into(),
            observations: vec![observation()],
            ..Device::default()
        };
        assert!(validate(&export(vec![valid_device()])).is_ok());

        let mut invalid = export(vec![valid_device()]);
        invalid.format = "other".into();
        assert!(validate(&invalid).unwrap_err().contains("schemaVersion"));
        invalid = export(vec![valid_device()]);
        invalid.scan.targets.clear();
        assert!(validate(&invalid).unwrap_err().contains("target"));
        invalid = export(vec![Device {
            mac_address: "invalid".into(),
            observations: vec![observation()],
            ..Device::default()
        }]);
        assert!(
            validate(&invalid)
                .unwrap_err()
                .contains("Invalid device MAC")
        );
        invalid = export(vec![Device {
            mac_address: "00-1A-2B-3C-4D-5E".into(),
            observations: vec![observation()],
            ..Device::default()
        }]);
        assert!(validate(&invalid).unwrap_err().contains("non-normalized"));
        invalid = export(vec![valid_device(), valid_device()]);
        assert!(validate(&invalid).unwrap_err().contains("Duplicate"));
        invalid = export(vec![Device {
            mac_address: "00:1A:2B:3C:4D:5E".into(),
            ..Device::default()
        }]);
        assert!(validate(&invalid).unwrap_err().contains("no observations"));

        assert!(reject_secrets(&json!({ "nested": [{ "password": "secret" }] }), "").is_err());
        assert!(reject_secrets(&json!([1, "safe"]), "").is_ok());
        assert_eq!(hex(&[0xaa, 0x01]), "AA01");
    }

    #[test]
    fn shared_secret_fields_are_stripped_before_export_and_rejected_on_validation() {
        let keys: Value = serde_json::from_str(include_str!(
            "../contracts/otserver-scan-v2-secret-keys.json"
        ))
        .unwrap();
        for (kind, names) in keys.as_object().unwrap() {
            for name in names.as_array().unwrap() {
                let name = name.as_str().unwrap();
                let mut value = json!({"nested": [{(name): "sample"}]});
                let original = value.clone();
                let removed = crate::micro_otter::sanitize_inventory_value(&mut value);
                assert!(reject_secrets(&value, "").is_ok());
                if kind == "secret" {
                    assert!(reject_secrets(&original, "").is_err(), "{name}");
                    assert_eq!(removed, [format!("/nested/0/{name}")]);
                } else {
                    assert_eq!(value, original, "{name}");
                    assert!(removed.is_empty());
                }
            }
        }
    }

    #[test]
    fn rejects_configured_credential_values_under_benign_keys() {
        let mut scan = export(vec![Device {
            mac_address: "00:1A:2B:3C:4D:5E".into(),
            ..Device::default()
        }]);
        scan.warnings.push("note: using s3cr3t-passphrase".into());
        let secrets = vec!["s3cr3t-passphrase".to_string()];
        let error = reject_credential_values(&scan, &secrets).unwrap_err();
        assert!(error.contains("configured credential value"));
        // The 8-byte floor keeps harmless words such as the default community
        // from failing an export.
        scan.warnings.clear();
        scan.warnings.push("public interface".into());
        assert!(reject_credential_values(&scan, &["public".to_string()]).is_ok());
        scan.warnings.clear();
        assert!(reject_credential_values(&scan, &[]).is_ok());
    }

    #[test]
    fn validates_shared_nonempty_fixtures_against_the_canonical_schema() {
        let fixture: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2-valid.json")).unwrap();
        let valid: ScanExport = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(serde_json::to_value(&valid).unwrap(), fixture);
        assert!(validate(&valid).is_ok());
        assert_eq!(valid.devices.len(), 2);
        assert_eq!(valid.links.len(), 2);

        let invalid: ScanExport =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2-invalid.json"))
                .unwrap();
        let error = validate(&invalid).unwrap_err();
        assert!(error.contains("canonical schema") && error.contains("uuid"));
    }

    #[test]
    fn validates_original_json_before_deserialization_can_drop_unknown_fields() {
        let mut raw: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2-valid.json")).unwrap();
        raw["unexpected"] = json!(true);
        let lossy: ScanExport = serde_json::from_value(raw.clone()).unwrap();

        assert!(validate(&lossy).is_ok());
        assert!(
            validate_json(&raw)
                .unwrap_err()
                .contains("canonical schema")
        );
    }

    #[test]
    fn netbios_observation_roundtrips_with_the_canonical_source() {
        let mut scan = export(vec![]);
        scan.unresolved.push(Observation {
            source: Source::Netbios,
            fields: BTreeMap::from([("name".into(), json!("ENGINEERING"))]),
            raw: json!({ "unitId": "00:11:22:33:44:55" }),
            ..observation()
        });
        validate(&scan).unwrap();
        let value = serde_json::to_value(scan).unwrap();
        let source = &value["unresolved"][0]["source"];
        assert_eq!(source, "netbios");
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
                .unwrap();
        assert!(
            schema["$defs"]["observation"]["properties"]["source"]["enum"]
                .as_array()
                .unwrap()
                .contains(source)
        );
        let restored: ScanExport = serde_json::from_value(value).unwrap();
        assert_eq!(restored.unresolved[0].source, Source::Netbios);
        assert_eq!(restored.unresolved[0].mac_address, None);
    }

    #[test]
    fn self_report_observation_roundtrips_with_the_canonical_source() {
        let mut scan = export(vec![]);
        scan.unresolved.push(Observation {
            source: Source::SelfReport,
            fields: BTreeMap::from([("hostname".into(), json!("otter-host"))]),
            raw: json!({ "architecture": "x86_64" }),
            ..observation()
        });
        validate(&scan).unwrap();
        let value = serde_json::to_value(scan).unwrap();
        let source = &value["unresolved"][0]["source"];
        assert_eq!(source, "self-report");
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
                .unwrap();
        assert!(
            schema["$defs"]["observation"]["properties"]["source"]["enum"]
                .as_array()
                .unwrap()
                .contains(source)
        );
        let restored: ScanExport = serde_json::from_value(value).unwrap();
        assert_eq!(restored.unresolved[0].source, Source::SelfReport);
    }

    #[test]
    fn melsec_observation_roundtrips_with_the_canonical_source_without_identity_claims() {
        let mut scan = export(vec![]);
        scan.unresolved.push(Observation {
            source: Source::Melsec,
            fields: BTreeMap::from([("protocols".into(), json!(["melsec"]))]),
            raw: json!({
                "protocol": "melsec",
                "modelScope": "destination-module",
                "modelName": "R08CPU",
                "modelCode": "4801",
                "family": "MELSEC iQ-R"
            }),
            ..observation()
        });
        validate(&scan).unwrap();
        let value = serde_json::to_value(scan).unwrap();
        assert_eq!(value["unresolved"][0]["source"], "melsec");
        let restored: ScanExport = serde_json::from_value(value).unwrap();
        let observation = &restored.unresolved[0];
        assert_eq!(observation.source, Source::Melsec);
        assert_eq!(Source::Melsec.label(), "melsec");
        assert_eq!(observation.raw["modelCode"], "4801");
        assert!(!observation.fields.contains_key("serialNumber"));
        assert!(observation.raw.get("serialClaim").is_none());
    }

    #[test]
    fn micro_otter_observation_and_embedded_inventory_validate_against_schemas() {
        let mut scan = export(vec![]);
        let valid_inventory = json!({
            "schema": "micro-otter.inventory",
            "schema_version": 1,
            "agent": {
                "version": "0.1.0",
                "id": "550e8400-e29b-41d4-a716-446655440000"
            },
            "identity": {
                "hostname": "plant-host-01"
            },
            "status": {
                "identity": "ok"
            }
        });
        scan.unresolved.push(Observation {
            source: Source::MicroOtter,
            fields: BTreeMap::from([("hostname".into(), json!("plant-host-01"))]),
            raw: json!({
                "observationId": "550e8400-e29b-41d4-a716-446655440001",
                "subject": { "kind": "endpoint", "ipAddress": "192.0.2.10" },
                "microOtterInventory": valid_inventory
            }),
            ..observation()
        });
        validate(&scan).unwrap();
        let value = serde_json::to_value(&scan).unwrap();
        let source = &value["unresolved"][0]["source"];
        assert_eq!(source, "micro-otter");
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
                .unwrap();
        assert!(
            schema["$defs"]["observation"]["properties"]["source"]["enum"]
                .as_array()
                .unwrap()
                .contains(source)
        );
        let restored: ScanExport = serde_json::from_value(value).unwrap();
        assert_eq!(restored.unresolved[0].source, Source::MicroOtter);

        // Invalid embedded inventory in unresolved (unknown top-level property rejected by inventory-v1.schema.json)
        let mut invalid_scan = scan.clone();
        invalid_scan.unresolved[0].raw["microOtterInventory"]["unexpectedField"] = json!(true);
        let err = validate(&invalid_scan).unwrap_err();
        assert!(
            err.contains("inventory-v1.schema.json"),
            "unexpected error: {err}"
        );

        // Invalid embedded inventory inside devices[].observations[] is also rejected
        let mut invalid_device_scan = scan.clone();
        let mut bad_raw = invalid_device_scan.unresolved[0].raw.clone();
        bad_raw["microOtterInventory"]["unexpectedField"] = json!(true);
        invalid_device_scan.unresolved.clear();
        invalid_device_scan.devices.push(Device {
            mac_address: "00:11:22:33:44:55".into(),
            mac_addresses: vec!["00:11:22:33:44:55".into()],
            ip_addresses: vec!["192.0.2.10".into()],
            observations: vec![Observation {
                source: Source::MicroOtter,
                observed_at: "2026-12-12T12:00:00Z".into(),
                ip_address: Some("192.0.2.10".into()),
                mac_address: Some("00:11:22:33:44:55".into()),
                fields: BTreeMap::new(),
                raw: bad_raw,
                warnings: Vec::new(),
            }],
            ..Device::default()
        });
        let err = validate(&invalid_device_scan).unwrap_err();
        assert!(
            err.contains("inventory-v1.schema.json"),
            "unexpected error: {err}"
        );

        // normalize_device_macs leaves a device with an invalid primary MAC untouched
        let mut bad_device = Device {
            mac_address: "not-a-mac".into(),
            ..Device::default()
        };
        normalize_device_macs(&mut bad_device);
        assert_eq!(bad_device.mac_address, "not-a-mac");
    }

    #[test]
    fn labels_all_sources_and_discards_invalid_merge_identities() {
        let labels = [
            Source::Arp,
            Source::Bacnet,
            Source::Dnp3,
            Source::Dpws,
            Source::Cdp,
            Source::EthernetIp,
            Source::Iec61850,
            Source::Lldp,
            Source::Mdns,
            Source::MicroOtter,
            Source::ModbusTcp,
            Source::Netbios,
            Source::NiagaraFox,
            Source::OmronFins,
            Source::OpcUa,
            Source::OsFingerprint,
            Source::ProfinetDcp,
            Source::S7,
            Source::SelfReport,
            Source::Snmp,
            Source::Unknown,
        ]
        .map(Source::label);
        assert_eq!(labels[0], "arp");
        assert_eq!(labels[2], "dnp3");
        assert_eq!(labels[3], "dpws");
        assert_eq!(labels[4], "cdp");
        assert_eq!(labels[8], "mdns");
        assert_eq!(labels[9], "micro-otter");
        assert_eq!(labels[10], "modbus-tcp");
        assert_eq!(labels[11], "netbios");
        assert_eq!(labels[14], "opc-ua");
        assert_eq!(labels[18], "self-report");
        assert_eq!(labels[20], "unknown");
        let devices = merge_devices(vec![
            Device {
                mac_address: "invalid".into(),
                ..Device::default()
            },
            Device {
                mac_address: "00:1A:2B:3C:4D:5E".into(),
                mac_addresses: vec!["invalid".into(), "00-1a-2b-3c-4d-5e".into()],
                ip_addresses: vec!["192.0.2.1".into(), "192.0.2.1".into()],
                ..Device::default()
            },
        ]);
        // The valid device normalizes and deduplicates; a malformed primary
        // MAC is retained so validate reports it loudly instead of the export
        // silently losing a discovered device.
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].mac_addresses, ["00:1A:2B:3C:4D:5E"]);
        assert_eq!(devices[0].ip_addresses, ["192.0.2.1"]);
        assert_eq!(devices[1].mac_address, "invalid");
    }
}
