use crate::contract::{Device, Observation, ScanExport, merge_devices, normalize_device_macs};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::sync::LazyLock;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub host_inventory_bytes: usize,
    pub scan_file_bytes: usize,
    pub evidence_bson_bytes: usize,
    pub evidence_depth: usize,
}

pub static LIMITS: LazyLock<Limits> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../contracts/scan-size-limits.json"))
        .expect("valid scan size limits")
});

pub fn compact_size(value: &impl Serialize) -> Result<usize, serde_json::Error> {
    struct Count(usize);

    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut count = Count(0);
    serde_json::to_writer(&mut count, value)?;
    Ok(count.0)
}

pub fn assert_storage_size(evidence: &impl Serialize) -> Result<(), String> {
    use serde_json::Value;

    fn account(value: &Value, bytes: &mut usize, depth: usize) -> Result<(), String> {
        if depth > LIMITS.evidence_depth {
            return Err("Inventory evidence exceeds the storage nesting limit.".into());
        }
        *bytes += match value {
            Value::String(value) => 5 + value.len(),
            Value::Number(_) => 8,
            Value::Bool(_) => 1,
            Value::Null => 0,
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    *bytes += 2 + index.checked_ilog10().unwrap_or(0) as usize + 1;
                    account(value, bytes, depth + 1)?;
                }
                5
            }
            Value::Object(entries) => {
                for (key, value) in entries {
                    if key.contains('\0') {
                        return Err(
                            "Inventory evidence contains a key that cannot be stored.".into()
                        );
                    }
                    *bytes += 2 + key.len();
                    account(value, bytes, depth + 1)?;
                }
                5
            }
        };
        if *bytes > LIMITS.evidence_bson_bytes {
            return Err(format!(
                "Inventory evidence exceeds the {}-byte storage limit.",
                LIMITS.evidence_bson_bytes
            ));
        }
        Ok(())
    }

    let value = serde_json::to_value(evidence).map_err(|error| error.to_string())?;
    account(&value, &mut 0, 0)
}

pub struct InventoryBudget {
    remaining: usize,
}

impl Default for InventoryBudget {
    fn default() -> Self {
        Self {
            remaining: LIMITS.scan_file_bytes,
        }
    }
}

impl InventoryBudget {
    pub fn retain(&mut self, inventory: &serde_json::Value) -> Result<(), String> {
        let bytes = compact_size(inventory).map_err(|error| error.to_string())?;
        if bytes > LIMITS.host_inventory_bytes {
            return Err(format!(
                "Inventory exceeds the {}-byte per-host limit.",
                LIMITS.host_inventory_bytes
            ));
        }
        self.remaining = self.remaining.checked_sub(bytes).ok_or_else(|| {
            format!(
                "Inventory does not fit the {}-byte scan inventory budget.",
                LIMITS.scan_file_bytes
            )
        })?;
        Ok(())
    }
}

/// Apply the export budget to device fragments before merging their endpoint projections.
pub fn merge_and_fit_export(scan: &mut ScanExport) -> Result<Option<String>, String> {
    merge_and_fit_export_with_limit(scan, LIMITS.scan_file_bytes)
}

fn has_inventory(observation: &Observation) -> bool {
    observation.raw.get("microOtterInventory").is_some()
}

fn merged_export_size(
    scan: &ScanExport,
    unmerged_bytes: usize,
) -> Result<usize, serde_json::Error> {
    // Measure the endpoint savings without copying potentially hundreds of MiB of observations.
    let projections: Vec<_> = scan
        .devices
        .iter()
        .map(|device| Device {
            mac_address: device.mac_address.clone(),
            mac_addresses: device.mac_addresses.clone(),
            ip_addresses: device.ip_addresses.clone(),
            interfaces: device.interfaces.clone(),
            ports: device.ports.clone(),
            observations: Vec::new(),
        })
        .collect();
    let projection_bytes = compact_size(&projections)?;
    let merged_projection_bytes = compact_size(&merge_devices(projections))?;
    // Joining two nonempty observation arrays adds one separator between their contents.
    let mut observation_groups = std::collections::BTreeSet::new();
    let extra_commas = scan
        .devices
        .iter()
        .filter(|device| !device.observations.is_empty())
        .filter(|device| {
            crate::contract::normalize_mac(&device.mac_address).is_some()
                && !observation_groups.insert(&device.mac_address)
        })
        .count();
    Ok(unmerged_bytes - projection_bytes + merged_projection_bytes + extra_commas)
}

fn merge_and_fit_export_with_limit(
    scan: &mut ScanExport,
    limit: usize,
) -> Result<Option<String>, String> {
    // Account for canonical MACs before measuring; merging can then only reduce the size.
    scan.devices.iter_mut().for_each(normalize_device_macs);
    let mut unmerged_bytes = compact_size(scan).map_err(|error| error.to_string())?;
    let mut bytes = unmerged_bytes;
    if bytes > limit {
        bytes = merged_export_size(scan, unmerged_bytes).map_err(|error| error.to_string())?;
    }
    if bytes <= limit {
        scan.devices = merge_devices(std::mem::take(&mut scan.devices));
        return Ok(None);
    }

    let warning = |omitted| {
        format!(
            "{omitted} host inventory observation(s) omitted to fit the {limit}-byte scan export limit."
        )
    };
    let mut partial_scan = scan.scan.clone();
    partial_scan.partial = true;
    let partial_bytes = compact_size(&partial_scan).map_err(|error| error.to_string())?
        - compact_size(&scan.scan).map_err(|error| error.to_string())?;
    let warning_bytes = |omitted| {
        // The warning is ASCII with no escaped characters.
        warning(omitted).len() + 2 + usize::from(!scan.warnings.is_empty()) + partial_bytes
    };
    let mut omitted = 0;
    for index in (0..scan.unresolved.len()).rev() {
        if omitted != 0 && bytes + warning_bytes(omitted) <= limit {
            break;
        }
        if has_inventory(&scan.unresolved[index]) {
            let removed = compact_size(&scan.unresolved[index])
                .map_err(|error| error.to_string())?
                + usize::from(scan.unresolved.len() > 1);
            scan.unresolved.remove(index);
            unmerged_bytes -= removed;
            bytes -= removed;
            omitted += 1;
        }
    }
    for index in (0..scan.devices.len()).rev() {
        if omitted != 0 && bytes + warning_bytes(omitted) <= limit {
            break;
        }
        // An inventory fragment contributes its observation and endpoints together.
        if matches!(scan.devices[index].observations.as_slice(), [obs] if has_inventory(obs)) {
            let removed = compact_size(&scan.devices[index]).map_err(|error| error.to_string())?
                + usize::from(scan.devices.len() > 1);
            scan.devices.remove(index);
            unmerged_bytes -= removed;
            omitted += 1;
            // Shared endpoints can remain in the merge, so the full fragment is an upper bound
            // on bytes saved. Recount only when that saving could bring the export under budget.
            bytes = bytes.saturating_sub(removed);
            if bytes + warning_bytes(omitted) <= limit {
                bytes =
                    merged_export_size(scan, unmerged_bytes).map_err(|error| error.to_string())?;
            }
        }
    }
    if omitted != 0 && bytes + warning_bytes(omitted) <= limit {
        scan.devices = merge_devices(std::mem::take(&mut scan.devices));
        scan.scan.partial = true;
        let warning = warning(omitted);
        scan.warnings.push(warning.clone());
        return Ok(Some(warning));
    }
    Err(format!(
        "Scan evidence exceeds the {limit}-byte export limit without host inventories. Split the target range."
    ))
}

#[cfg(test)]
#[path = "scan_size_tests.rs"]
mod tests;
