use super::*;
use serde_json::json;

#[test]
fn inventory_budget_counts_utf8_and_does_not_consume_space_for_rejected_hosts() {
    let inventory = json!({"name": "é"});
    let bytes = compact_size(&inventory).unwrap();
    assert_eq!(bytes, 13);
    let mut budget = InventoryBudget {
        remaining: bytes * 500,
    };
    for _ in 0..500 {
        budget.retain(&inventory).unwrap();
    }
    assert!(
        budget
            .retain(&inventory)
            .unwrap_err()
            .contains("scan inventory budget")
    );

    let mut budget = InventoryBudget::default();
    let oversized = json!("x".repeat(LIMITS.host_inventory_bytes));
    assert!(
        budget
            .retain(&oversized)
            .unwrap_err()
            .contains("per-host limit")
    );
    assert_eq!(budget.remaining, LIMITS.scan_file_bytes);
}

#[test]
fn shared_budget_fits_500_megabyte_sized_hosts() {
    let inventory = json!({"custom": {"evidence": "x".repeat(1_000_000)}});
    let bytes = compact_size(&inventory).unwrap();
    let mut budget = InventoryBudget::default();
    for _ in 0..500 {
        budget.retain(&inventory).unwrap();
    }
    assert_eq!(budget.remaining, LIMITS.scan_file_bytes - bytes * 500);
}

#[test]
fn storage_budget_accounts_for_bson_array_keys_and_nesting() {
    let evidence = json!({"custom": {"readings": vec![0; 1_000_000]}});
    assert!(compact_size(&evidence).unwrap() < LIMITS.host_inventory_bytes);
    assert!(
        assert_storage_size(&evidence)
            .unwrap_err()
            .contains("storage limit")
    );

    let mut nested = json!({});
    for _ in 0..=LIMITS.evidence_depth {
        nested = json!([nested]);
    }
    assert!(
        assert_storage_size(&nested)
            .unwrap_err()
            .contains("nesting limit")
    );
    assert!(assert_storage_size(&json!({"custom": {"notes": "inventory"}})).is_ok());
}

#[test]
fn oversized_export_keeps_other_evidence_and_reports_omitted_inventory() {
    let mut scan = scan_with_evidence(
        json!([{
            "macAddress": "02:00:00:00:00:01",
            "observations": [{"source": "arp", "observedAt": "2026-12-01T10:00:01Z"}]
        }]),
        json!([{
            "source": "micro-otter",
            "observedAt": "2026-12-01T10:00:01Z",
            "raw": {"microOtterInventory": {"custom": "x".repeat(4096)}}
        }]),
    );
    let warning = merge_and_fit_export_with_limit(&mut scan, 1024)
        .unwrap()
        .unwrap();
    assert!(scan.scan.partial);
    assert!(warning.contains("1 host inventory observation"));
    assert!(scan.unresolved.is_empty());
    assert_eq!(scan.devices[0].observations.len(), 1);
    assert!(compact_size(&scan).unwrap() <= 1024);
}

#[test]
fn omitting_a_host_inventory_discards_only_its_endpoint_projection() {
    let scan = scan_with_evidence(
        json!([
            {
                "macAddress": "02:00:00:00:00:01",
                "macAddresses": ["02:00:00:00:00:01", "02:00:00:00:00:02"],
                "ipAddresses": ["192.0.2.1", "192.0.2.2"],
                "interfaces": [{
                    "key": "snmp:2", "source": "snmp", "macAddress": "02:00:00:00:00:02",
                    "ipAddresses": ["192.0.2.2"]
                }],
                "ports": [{"key": "udp:161", "source": "snmp"}],
                "observations": [{
                    "source": "snmp", "observedAt": "2026-12-01T10:00:01Z"
                }]
            },
            {
                "macAddress": "02:00:00:00:00:01",
                "macAddresses": ["02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"],
                "ipAddresses": ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                "interfaces": [{
                    "key": "micro-otter:3", "source": "micro-otter",
                    "macAddress": "02:00:00:00:00:03", "ipAddresses": ["192.0.2.3"]
                }],
                "ports": [{"key": "tcp:7984", "source": "micro-otter"}],
                "observations": [{
                    "source": "micro-otter", "observedAt": "2026-12-01T10:00:01Z",
                    "raw": {"microOtterInventory": {"custom": "x".repeat(4096)}}
                }]
            }
        ]),
        json!([]),
    );

    let mut full = scan.clone();
    assert_eq!(merge_and_fit_export(&mut full).unwrap(), None);
    assert_eq!(full.devices.len(), 1);
    assert_eq!(full.devices[0].observations.len(), 2);
    assert_eq!(full.devices[0].interfaces.len(), 2);
    assert_eq!(full.devices[0].ports.len(), 2);
    assert_eq!(full.devices[0].mac_addresses.len(), 3);
    assert_eq!(full.devices[0].ip_addresses.len(), 3);

    let merged_bytes = compact_size(&full).unwrap();
    assert!(compact_size(&scan).unwrap() > merged_bytes);
    let mut exact_fit = scan.clone();
    assert_eq!(
        merge_and_fit_export_with_limit(&mut exact_fit, merged_bytes).unwrap(),
        None
    );
    assert_eq!(compact_size(&exact_fit).unwrap(), merged_bytes);
    assert!(!exact_fit.scan.partial);

    let mut two_inventories = scan.clone();
    let mut extra = scan.devices[1].clone();
    extra.mac_address = "02:00:00:00:00:04".into();
    extra.ip_addresses = (1..=200).map(|host| format!("198.51.100.{host}")).collect();
    extra.observations[0].raw = json!({"microOtterInventory": {}});
    two_inventories.devices.push(extra);
    let mut expected = full;
    expected.scan.partial = true;
    expected.warnings.push(
        "1 host inventory observation(s) omitted to fit the 0000-byte scan export limit.".into(),
    );
    let one_omission_limit = compact_size(&expected).unwrap();
    assert_eq!(one_omission_limit.to_string().len(), 4);

    let mut tight = two_inventories.clone();
    let warning = merge_and_fit_export_with_limit(&mut tight, one_omission_limit)
        .unwrap()
        .unwrap();
    assert!(warning.contains("1 host inventory observation"));
    assert_eq!(tight.devices.len(), 1);
    assert_eq!(tight.devices[0].observations.len(), 2);
    assert_eq!(compact_size(&tight).unwrap(), one_omission_limit);
    let warning = merge_and_fit_export_with_limit(&mut two_inventories, one_omission_limit - 1)
        .unwrap()
        .unwrap();
    assert!(warning.contains("2 host inventory observation"));
    assert!(compact_size(&two_inventories).unwrap() < one_omission_limit);

    let mut partial = scan;
    let warning = merge_and_fit_export_with_limit(&mut partial, 2048)
        .unwrap()
        .unwrap();
    assert!(warning.contains("1 host inventory observation"));
    assert!(partial.scan.partial);
    assert!(compact_size(&partial).unwrap() <= 2048);
    assert_eq!(partial.devices.len(), 1);
    let device = &partial.devices[0];
    assert_eq!(
        device.mac_addresses,
        ["02:00:00:00:00:01", "02:00:00:00:00:02"]
    );
    assert_eq!(device.ip_addresses, ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(device.observations.len(), 1);
    assert_eq!(device.observations[0].source, crate::contract::Source::Snmp);
    assert_eq!(device.interfaces.len(), 1);
    assert_eq!(device.interfaces[0].key, "snmp:2");
    assert_eq!(device.ports.len(), 1);
    assert_eq!(device.ports[0].key, "udp:161");
}

#[test]
fn storage_size_handles_nulls_and_rejects_nul_keys() {
    assert!(assert_storage_size(&json!({"empty": null, "ok": true, "n": 42})).is_ok());
    let err = assert_storage_size(&json!({"bad\0key": "value"})).unwrap_err();
    assert!(err.contains("cannot be stored"));
}

#[test]
fn merge_and_fit_omits_unresolved_inventories_and_errors_when_non_inventory_exceeds_limit() {
    let payload = "x".repeat(600);
    let mut scan = scan_with_evidence(
        json!([]),
        json!([
            {
                "source": "snmp",
                "observedAt": "2026-12-01T10:00:00Z",
                "fields": {},
                "raw": {"note": "keep"}
            },
            {
                "source": "micro-otter",
                "observedAt": "2026-12-01T10:00:01Z",
                "fields": {},
                "raw": {"microOtterInventory": {"payload": payload}}
            },
            {
                "source": "micro-otter",
                "observedAt": "2026-12-01T10:00:02Z",
                "fields": {},
                "raw": {"microOtterInventory": {"payload": payload}}
            }
        ]),
    );
    let full_size = compact_size(&scan).unwrap();
    // Limit fits after omitting just the second unresolved inventory observation
    let limit = full_size - 400;
    let warning = merge_and_fit_export_with_limit(&mut scan, limit)
        .unwrap()
        .unwrap();
    assert!(warning.contains("1 host inventory observation"));
    assert_eq!(scan.unresolved.len(), 2);
    assert!(scan.scan.partial);

    // A limit smaller than the base export with no inventories fails cleanly
    let mut tiny = scan_with_evidence(json!([]), json!([]));
    let err = merge_and_fit_export_with_limit(&mut tiny, 64).unwrap_err();
    assert!(err.contains("without host inventories"));
}

fn scan_with_evidence(devices: serde_json::Value, unresolved: serde_json::Value) -> ScanExport {
    serde_json::from_value(json!({
        "format": "otserver-scan",
        "schemaVersion": 2,
        "scanner": {"name": "Otter", "version": "test"},
        "scan": {
            "id": "d410ac74-a8d2-48f1-a45d-b436e39defae",
            "startedAt": "2026-12-01T10:00:00Z",
            "finishedAt": "2026-12-01T10:00:01Z",
            "targets": ["192.0.2.0/24"],
            "interface": {"id": "test", "name": "test"}
        },
        "devices": devices,
        "links": [],
        "unresolved": unresolved,
        "warnings": [],
        "errors": []
    }))
    .unwrap()
}
