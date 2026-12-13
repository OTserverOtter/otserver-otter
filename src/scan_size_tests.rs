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
    let mut scan: ScanExport = serde_json::from_value(json!({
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
        "devices": [{
            "macAddress": "02:00:00:00:00:01",
            "observations": [{"source": "arp", "observedAt": "2026-12-01T10:00:00Z"}]
        }],
        "links": [],
        "unresolved": [{
            "source": "micro-otter",
            "observedAt": "2026-12-01T10:00:00Z",
            "raw": {"microOtterInventory": {"custom": "x".repeat(4096)}}
        }],
        "warnings": [],
        "errors": []
    }))
    .unwrap();
    let warning = fit_export_with_limit(&mut scan, 1024).unwrap().unwrap();
    assert!(scan.scan.partial);
    assert!(warning.contains("1 host inventory observation"));
    assert!(scan.unresolved.is_empty());
    assert_eq!(scan.devices[0].observations.len(), 1);
    assert!(compact_size(&scan).unwrap() <= 1024);
}
