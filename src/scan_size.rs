use crate::contract::ScanExport;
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

pub fn fit_export(scan: &mut ScanExport) -> Result<Option<String>, String> {
    fit_export_with_limit(scan, LIMITS.scan_file_bytes)
}

fn fit_export_with_limit(scan: &mut ScanExport, limit: usize) -> Result<Option<String>, String> {
    let size = |scan: &ScanExport| compact_size(scan).map_err(|error| error.to_string());
    let bytes = size(scan)?;
    if bytes <= limit {
        return Ok(None);
    }

    // Reserve room for the omission warning even if it increases the export size.
    let mut excess = bytes - limit + 256;
    let mut omitted = 0;
    let mut trim = |observations: &mut Vec<crate::contract::Observation>| -> Result<(), String> {
        for index in (0..observations.len()).rev() {
            if excess == 0 {
                break;
            }
            if observations[index].raw.get("microOtterInventory").is_some() {
                let observation = observations.remove(index);
                let removed = compact_size(&observation).map_err(|error| error.to_string())?;
                excess = excess.saturating_sub(removed);
                omitted += 1;
            }
        }
        Ok(())
    };
    trim(&mut scan.unresolved)?;
    for device in scan.devices.iter_mut().rev() {
        trim(&mut device.observations)?;
    }
    if omitted != 0 {
        scan.devices
            .retain(|device| !device.observations.is_empty());
        scan.scan.partial = true;
        let warning = format!(
            "{omitted} host inventory observation(s) omitted to fit the {limit}-byte scan export limit."
        );
        scan.warnings.push(warning.clone());
        if size(scan)? <= limit {
            return Ok(Some(warning));
        }
    }
    Err(format!(
        "Scan evidence exceeds the {limit}-byte export limit without host inventories. Split the target range."
    ))
}

#[cfg(test)]
#[path = "scan_size_tests.rs"]
mod tests;
