//! Local scanner host self-reporting powered by the embedded `micro-otter` library.
//!
//! Produces the exact Micro-Otter `inventory-v1` document (`identity`, `hardware`, `os`,
//! `network`, `software`, `security`) inside `observation.raw.microOtterInventory`, while
//! projecting normalized `fields`, `Device.interfaces`, and backward-compatible `self-report-v1`
//! `raw` summary keys without `raw.serialClaim` or credentials.

use crate::contract::{Device, Observation, Source};
use crate::internal_micro_otter::{SelfReportConfig, resolve_internal_paths};
use crate::micro_otter::{ProjectionContext, inventory_last_success, project_inventory};
use crate::profinet::CaptureInterface;
use micro_otter::InventoryDocument;
use micro_otter::collect::collect_inventory_with_status;
use micro_otter::config::load_or_create_agent_id;
use serde_json::Map;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct SelfReportOutput {
    pub device: Option<Device>,
    pub unresolved: Option<Observation>,
    pub warnings: Vec<String>,
}

pub async fn collect(
    selected_interface: &str,
    selected_source_mac: &str,
    capture_interfaces: &[CaptureInterface],
) -> SelfReportOutput {
    collect_with_config(
        selected_interface,
        selected_source_mac,
        capture_interfaces,
        &SelfReportConfig::default(),
    )
    .await
}

pub async fn collect_with_config(
    selected_interface: &str,
    selected_source_mac: &str,
    capture_interfaces: &[CaptureInterface],
    config: &SelfReportConfig,
) -> SelfReportOutput {
    let micro_config = match config.to_micro_otter_config() {
        Ok(cfg) => Arc::new(cfg),
        Err(error) => {
            return SelfReportOutput {
                device: None,
                unresolved: None,
                warnings: vec![error],
            };
        }
    };
    let path = resolve_internal_paths(None)
        .data_dir
        .join("self-report-agent-id");
    let agent_id = match load_or_create_agent_id(&path) {
        Ok(agent_id) => agent_id,
        Err(error) => {
            return SelfReportOutput {
                warnings: vec![format!(
                    "Could not load the self-report installation ID: {error}"
                )],
                ..SelfReportOutput::default()
            };
        }
    };
    let (document, status) = match collect_inventory_with_status(micro_config, agent_id).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            return SelfReportOutput {
                device: None,
                unresolved: None,
                warnings: vec![format!(
                    "Self-report Micro-Otter collection failed: {error}"
                )],
            };
        }
    };

    let mut output = build_output(
        &document,
        selected_interface,
        selected_source_mac,
        capture_interfaces,
        &crate::now(),
        local_time_zone().as_deref(),
    );
    if let Some(observation) = output
        .device
        .as_mut()
        .and_then(|device| device.observations.first_mut())
        .or(output.unresolved.as_mut())
        && let Some(raw) = observation.raw.as_object_mut()
    {
        raw.insert(
            "microOtterLastSuccess".into(),
            inventory_last_success(&status),
        );
    }
    output
}

pub fn build_output(
    document: &InventoryDocument,
    selected_interface: &str,
    selected_source_mac: &str,
    capture_interfaces: &[CaptureInterface],
    observed_at: &str,
    local_time_zone: Option<&str>,
) -> SelfReportOutput {
    match project_inventory(
        document,
        ProjectionContext {
            source: Source::SelfReport,
            observed_at,
            target_ip: None,
            known_mac: None,
            preferred_interface: (!selected_interface.is_empty()).then_some(selected_interface),
            fallback_source_mac: (!selected_source_mac.is_empty()).then_some(selected_source_mac),
            capture_interfaces,
            local_time_zone,
            extra_raw: Map::new(),
            ports: Vec::new(),
        },
    ) {
        Ok(projected) => SelfReportOutput {
            device: projected.device,
            unresolved: projected.unresolved,
            warnings: projected.warnings,
        },
        Err(error) => SelfReportOutput {
            device: None,
            unresolved: None,
            warnings: vec![format!("Self-report inventory projection failed: {error}")],
        },
    }
}

fn local_time_zone() -> Option<String> {
    if let Some(tz) = platform_time_zone() {
        return Some(tz);
    }
    if let Ok(tz) = std::env::var("TZ") {
        let trimmed = tz.trim().trim_start_matches(':');
        if !trimmed.is_empty() && trimmed.len() <= 128 && !trimmed.chars().any(char::is_control) {
            return Some(trimmed.to_owned());
        }
    }
    time::UtcOffset::current_local_offset()
        .ok()
        .map(format_utc_offset)
}

fn format_utc_offset(offset: time::UtcOffset) -> String {
    let total = offset.whole_seconds();
    let sign = if total < 0 { '-' } else { '+' };
    let abs = total.unsigned_abs();
    let hours = abs / 3600;
    let minutes = (abs % 3600) / 60;
    format!("UTC{sign}{hours:02}:{minutes:02}")
}

#[cfg(target_os = "linux")]
fn platform_time_zone() -> Option<String> {
    if let Ok(link) = std::fs::read_link("/etc/localtime")
        && let Some(zone) = timezone_from_localtime_target(&link)
    {
        return Some(zone);
    }
    if let Ok(text) = std::fs::read_to_string("/etc/timezone") {
        let trimmed = text.trim();
        if !trimmed.is_empty() && trimmed.len() <= 128 && !trimmed.chars().any(char::is_control) {
            return Some(trimmed.to_owned());
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn platform_time_zone() -> Option<String> {
    None
}

fn timezone_from_localtime_target(target: &Path) -> Option<String> {
    let text = target.to_str()?;
    let zone = text.split("zoneinfo/").nth(1)?.trim().trim_matches('/');
    if zone.is_empty() || zone.len() > 128 || zone.chars().any(char::is_control) {
        None
    } else {
        Some(zone.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{InterfaceRef, ScanExport, ScanInfo, ScannerInfo, validate};
    use micro_otter::inventory::{
        AgentInfo, BiosInfo, CollectorState, HardwareInfo, IdentityInfo, IpAddress, NetworkInfo,
        NetworkInterface as MicroNetworkInterface, OsFamily, OsInfo,
    };
    use serde_json::json;
    use uuid::Uuid;

    fn sample_doc() -> InventoryDocument {
        let mut doc = InventoryDocument::new(AgentInfo {
            version: "0.1.0".into(),
            id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
        });
        doc.identity = Some(IdentityInfo {
            hostname: Some("otter-node-1".into()),
            fqdn: Some("otter-node-1.plant.local".into()),
            manufacturer: Some("Siemens AG".into()),
            model: Some("SIMATIC IPC627E".into()),
            serial_number: Some("SN-IPC-99".into()),
            sku: Some("6ES7647-8BD30".into()),
            ..IdentityInfo::default()
        });
        doc.hardware = Some(HardwareInfo {
            bios: Some(BiosInfo {
                manufacturer: Some("American Megatrends".into()),
                version: Some("V24.01".into()),
                release_date: Some("2026-01-15".into()),
            }),
            ..HardwareInfo::default()
        });
        doc.os = Some(OsInfo {
            family: Some(OsFamily::Linux),
            name: Some("Debian GNU/Linux 13 (trixie)".into()),
            distribution: Some("debian".into()),
            version: Some("13".into()),
            kernel_version: Some("6.12.0".into()),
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
                    speed_mbps: Some(1000),
                    ..MicroNetworkInterface::default()
                },
                MicroNetworkInterface {
                    name: "eth1".into(),
                    interface_type: Some("ethernet".into()),
                    mac: Some("00:1b:1b:01:02:04".into()),
                    addresses: vec![IpAddress {
                        ip: "10.0.0.5".into(),
                        prefix: 24,
                    }],
                    status: Some("up".into()),
                    ..MicroNetworkInterface::default()
                },
            ],
            default_gateways: Some(vec!["192.168.10.1".into()]),
            dns_servers: None,
        });
        doc.status
            .insert(micro_otter::InventorySection::Identity, CollectorState::Ok);
        doc
    }

    #[test]
    fn builds_schema_valid_self_report_v2_device_without_serial_claim() {
        let out = build_output(
            &sample_doc(),
            "eth0",
            "00:1B:1B:01:02:03",
            &[],
            "2026-12-12T12:00:00Z",
            Some("Europe/Berlin"),
        );
        assert!(out.unresolved.is_none());
        let device = out.device.expect("device");
        assert_eq!(device.mac_address, "00:1B:1B:01:02:03");
        assert_eq!(
            device.mac_addresses,
            vec!["00:1B:1B:01:02:03", "00:1B:1B:01:02:04"]
        );
        assert_eq!(device.ip_addresses, vec!["10.0.0.5", "192.168.10.25"]);
        assert_eq!(device.interfaces.len(), 2);

        let obs = &device.observations[0];
        assert_eq!(obs.source, Source::SelfReport);
        assert_eq!(obs.fields["protocols"], json!(["self-report"]));
        assert_eq!(obs.fields["hostname"], json!("otter-node-1"));
        assert_eq!(obs.fields["networkMask"], json!("255.255.255.0"));
        assert_eq!(obs.fields["gatewayAddress"], json!("192.168.10.1"));
        assert_eq!(obs.fields["operatingSystemVendor"], json!("Debian"));
        assert_eq!(obs.fields["osAccuracy"], json!(100));
        assert_eq!(obs.fields["localTimeZone"], json!("Europe/Berlin"));
        assert!(obs.raw.get("serialClaim").is_none());
        assert_eq!(
            obs.raw["microOtterInventory"]["schema"],
            json!("micro-otter.inventory")
        );
        assert_eq!(obs.raw["microOtterInventory"]["schema_version"], json!(1));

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
    fn emits_unresolved_when_no_valid_non_loopback_mac_exists() {
        let mut doc = InventoryDocument::new(AgentInfo {
            version: "0.1.0".into(),
            id: Uuid::new_v4(),
        });
        doc.identity = Some(IdentityInfo {
            hostname: Some("isolated".into()),
            ..IdentityInfo::default()
        });
        doc.network = Some(NetworkInfo {
            interfaces: vec![MicroNetworkInterface {
                name: "lo".into(),
                interface_type: Some("loopback".into()),
                addresses: vec![IpAddress {
                    ip: "127.0.0.1".into(),
                    prefix: 8,
                }],
                ..MicroNetworkInterface::default()
            }],
            default_gateways: None,
            dns_servers: None,
        });
        let out = build_output(
            &doc,
            "lo",
            "00:00:00:00:00:00",
            &[],
            "2026-12-12T12:00:00Z",
            None,
        );
        assert!(out.device.is_none());
        let obs = out.unresolved.expect("unresolved");
        assert_eq!(obs.source, Source::SelfReport);
        assert_eq!(obs.fields["hostname"], json!("isolated"));
        assert!(obs.raw.get("microOtterInventory").is_some());
        assert!(!out.warnings.is_empty());
    }

    #[test]
    fn formats_timezone_and_utc_offset() {
        assert_eq!(
            timezone_from_localtime_target(Path::new("/usr/share/zoneinfo/Europe/Berlin"))
                .as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            timezone_from_localtime_target(Path::new("/etc/localtime")),
            None
        );
        assert_eq!(
            timezone_from_localtime_target(Path::new("/usr/share/zoneinfo/")),
            None
        );
        assert_eq!(
            timezone_from_localtime_target(Path::new("/usr/share/zoneinfo/Bad\nZone")),
            None
        );
        assert_eq!(
            format_utc_offset(time::UtcOffset::from_hms(2, 0, 0).unwrap()),
            "UTC+02:00"
        );
        assert_eq!(
            format_utc_offset(time::UtcOffset::from_hms(-5, -30, 0).unwrap()),
            "UTC-05:30"
        );
    }

    #[tokio::test]
    async fn collect_with_invalid_config_returns_warning_without_observation() {
        let invalid = SelfReportConfig {
            exclude_fields: vec!["".to_string()],
            ..SelfReportConfig::default()
        };
        let out = collect_with_config("", "", &[], &invalid).await;
        assert!(out.device.is_none());
        assert!(out.unresolved.is_none());
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("Invalid self-report Micro-Otter configuration"))
        );
    }

    #[test]
    fn build_output_reports_projection_error_for_invalid_inventory_document() {
        let mut doc = sample_doc();
        doc.schema = "not-micro-otter".into();
        let out = build_output(&doc, "", "", &[], "2026-12-12T12:00:00Z", None);
        assert!(out.device.is_none());
        assert!(out.unresolved.is_none());
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("Self-report inventory projection failed"))
        );
    }

    #[tokio::test]
    async fn live_self_report_collects_schema_valid_micro_otter_inventory() {
        let out = collect("", "", &[]).await;
        let obs = out
            .device
            .as_ref()
            .and_then(|d| d.observations.first())
            .or(out.unresolved.as_ref())
            .expect("self-report observation");
        assert_eq!(obs.source, Source::SelfReport);
        let inv = &obs.raw["microOtterInventory"];
        assert_eq!(inv["schema"], json!("micro-otter.inventory"));
        assert_eq!(inv["schema_version"], json!(1));
        assert!(inv.get("status").is_some());
        crate::contract::validate_micro_otter_inventory_json(inv).unwrap();
    }
}
