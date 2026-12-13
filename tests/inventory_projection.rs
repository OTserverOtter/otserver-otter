use micro_otter::inventory::{
    AgentInfo, CollectorState, InventoryDocument, InventorySection, IpAddress, NetworkInfo,
    NetworkInterface,
};
use otserver_otter::contract::Source;
use otserver_otter::micro_otter::{ProjectedInventory, ProjectionContext, project_inventory};
use serde_json::{Map, json};
use uuid::Uuid;

const TARGET: &str = "192.0.2.10";
const OTHER_IP: &str = "198.51.100.10";
const PRIMARY: &str = "02:00:00:00:00:01";
const SECONDARY: &str = "02:00:00:00:00:02";

fn project(document: &InventoryDocument, known_mac: Option<&str>) -> ProjectedInventory {
    project_inventory(
        document,
        ProjectionContext {
            source: Source::MicroOtter,
            observed_at: "2026-12-12T10:00:00Z",
            target_ip: Some(TARGET.parse().unwrap()),
            known_mac,
            preferred_interface: None,
            fallback_source_mac: None,
            capture_interfaces: &[],
            local_time_zone: None,
            extra_raw: Map::new(),
            ports: Vec::new(),
        },
    )
    .unwrap()
}

#[test]
fn remote_projection_never_borrows_a_mac_from_another_interface() {
    let adapter = |name: &str, mac: &str, ip: &str| NetworkInterface {
        name: name.into(),
        mac: Some(mac.into()),
        addresses: vec![IpAddress {
            ip: ip.into(),
            prefix: 24,
        }],
        ..NetworkInterface::default()
    };
    let mut document = InventoryDocument::new(AgentInfo {
        version: "0.1.0".into(),
        id: Uuid::new_v4(),
    });
    document.network = Some(NetworkInfo {
        interfaces: vec![
            adapter("eth0", PRIMARY, TARGET),
            adapter("eth1", SECONDARY, OTHER_IP),
        ],
        default_gateways: Some(vec!["198.51.100.1".into(), "192.0.2.1".into()]),
        dns_servers: None,
    });
    document
        .status
        .insert(InventorySection::Network, CollectorState::Ok);
    let matched = project(&document, Some(PRIMARY)).device.unwrap();
    assert_eq!(matched.mac_address, PRIMARY);
    assert_eq!(
        matched.observations[0].fields["gatewayAddress"],
        json!("192.0.2.1")
    );
    let conflict = project(&document, Some(SECONDARY));
    assert!(conflict.device.is_none());
    assert!(conflict.unresolved.unwrap().mac_address.is_none());

    document.network.as_mut().unwrap().interfaces[1].addresses[0].ip = TARGET.into();
    assert!(project(&document, Some(PRIMARY)).unresolved.is_some());
    document.network.as_mut().unwrap().interfaces.pop();
    document
        .status
        .insert(InventorySection::Network, CollectorState::Stale);
    let stale = project(&document, Some(PRIMARY)).unresolved.unwrap();
    assert!(stale.mac_address.is_none());
    assert!(!stale.fields.contains_key("networkMask"));
    assert_eq!(
        stale.raw["microOtterInventory"]["network"]["interfaces"][0]["mac"],
        json!(PRIMARY)
    );
}
