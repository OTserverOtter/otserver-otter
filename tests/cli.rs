use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BINARY: &str = env!("CARGO_BIN_EXE_otserver-otter");

fn temporary_directory(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "otter-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn run(arguments: &[&str]) -> Output {
    Command::new(BINARY).args(arguments).output().unwrap()
}

fn isolated_binary(directory: &Path, configuration: &[u8]) -> PathBuf {
    let executable = directory.join("otserver-otter");
    std::fs::copy(BINARY, &executable).unwrap();
    std::fs::write(directory.join("otter.json"), configuration).unwrap();
    executable
}

#[test]
fn doctor_dispatches_from_the_real_cli_entry_point() {
    let output = run(&["doctor"]);

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Capture interfaces:"));
    assert!(stdout.contains("Native ARP and OT protocol modules: available"));
}

#[test]
fn interfaces_json_is_valid_json() {
    let output = run(&["interfaces", "--json"]);

    assert!(output.status.success());
    let interfaces: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(interfaces.is_array());
}

#[test]
fn validate_command_reports_a_valid_contract_export() {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contracts/otserver-scan-v2-valid.json");
    let output = Command::new(BINARY)
        .args(["validate"])
        .arg(fixture)
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("Valid otserver-scan v2 file")
    );
}

#[test]
fn validate_command_returns_a_nonzero_exit_for_a_missing_file() {
    let directory = temporary_directory("missing-export");
    let missing = directory.join("missing.json");
    let expected_error = std::fs::read(&missing).unwrap_err();
    assert_eq!(expected_error.kind(), std::io::ErrorKind::NotFound);

    let output = Command::new(BINARY)
        .args(["validate"])
        .arg(&missing)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(&expected_error.to_string()), "{stderr}");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn verify_binary_cli_rejects_unsigned_and_untrusted_files_without_sidecars() {
    use ed25519_dalek::{Signer, SigningKey};

    let directory = temporary_directory("embedded-signature");
    let candidate = directory.join("candidate.exe");
    let payload = vec![0x42; 512];
    std::fs::write(&candidate, &payload).unwrap();
    let verify = || {
        Command::new(BINARY)
            .arg("verify-binary")
            .arg(&candidate)
            .args(["--newer-than", "v0.13"])
            .output()
            .unwrap()
    };
    let unsigned = verify();
    assert_eq!(unsigned.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unsigned.stderr).contains("no supported embedded"));

    let mut trailer = [0; 312];
    trailer[..16].copy_from_slice(b"OTTER-SIGNED-v1\0");
    trailer[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    trailer[24..29].copy_from_slice(b"v0.14");
    let signature = SigningKey::from_bytes(&[1; 32]).sign(&trailer[..248]);
    trailer[248..].copy_from_slice(&signature.to_bytes());
    let mut signed = payload;
    signed.extend_from_slice(&trailer);
    std::fs::write(&candidate, &signed).unwrap();
    let untrusted = verify();
    assert_eq!(untrusted.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&untrusted.stderr).contains("signature is invalid"));
    assert!(untrusted.stdout.is_empty());
    assert_eq!(std::fs::read(&candidate).unwrap(), signed);
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn scan_with_all_probes_disabled_writes_a_valid_export_without_using_local_config() {
    let directory = temporary_directory("no-probes");
    let executable = isolated_binary(&directory, b"{}");
    let output_path = directory.join("scan.json");
    let output = Command::new(executable)
        .args([
            "scan",
            "--target",
            "127.0.0.1",
            "--interface",
            "lo",
            "--source-mac",
            "00:11:22:33:44:55",
            "--output",
        ])
        .arg(&output_path)
        .args([
            "--ack-authorized",
            "--no-protocols",
            "--no-arp",
            "--no-profinet",
            "--no-snmp",
            "--no-lldp",
            "--no-cdp",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let export: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
    assert_eq!(export["format"], "otserver-scan");
    assert_eq!(export["schemaVersion"], 2);
    assert!(export["devices"].as_array().unwrap().is_empty());
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(target_os = "linux")]
const MELSEC_ONLY_CONFIG: &[u8] = br#"{
  "targets":["127.0.0.1"],"interface":"lo","sourceMac":"00:11:22:33:44:55",
  "noArp":true,"noProfinet":true,"noSnmp":true,"noLldp":true,"noCdp":true,
  "noS7":true,"noEnip":true,"noBacnet":true,"noFins":true,"noFox":true,
  "noDnp3":true,"noDpws":true,"noIec61850":true,"noMdns":true,"noModbusTcp":true,"noNetbios":true,
  "noSmb":true,"noRpc":true,"noHttp":true,"noOpcua":true,"noAds":true
}"#;

#[cfg(target_os = "linux")]
fn melsec_udp_responder(listener: std::net::UdpSocket) -> std::thread::JoinHandle<()> {
    listener
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    std::thread::spawn(move || {
        let mut request = [0; 64];
        let (size, peer) = listener.recv_from(&mut request).unwrap();
        assert_eq!(size, 15);
        assert_eq!(&request[..9], &[0x50, 0, 0, 0xff, 0xff, 3, 0, 6, 0]);
        assert_eq!(&request[11..15], &[1, 1, 0, 0]);
        let mut response = vec![0xd0, 0, 0, 0xff, 0xff, 3, 0, 20, 0, 0, 0];
        response.extend_from_slice(b"Q02UCPU         ");
        response.extend_from_slice(&0x0263u16.to_le_bytes());
        listener.send_to(&response, peer).unwrap();
    })
}

#[cfg(target_os = "linux")]
#[test]
fn scan_queries_an_explicit_melsec_listener_and_exports_unresolved_identity() {
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("udp://{}", listener.local_addr().unwrap());
    let remaining_requests = listener.try_clone().unwrap();
    let responder = melsec_udp_responder(listener);
    let directory = temporary_directory("melsec-scan");
    let executable = isolated_binary(&directory, MELSEC_ONLY_CONFIG);
    let output_path = directory.join("melsec.json");
    let output = Command::new(&executable)
        .args(["scan", "--ack-authorized", "--melsec-endpoint", &endpoint])
        .arg("--output")
        .arg(&output_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    responder.join().unwrap();

    let export: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
    assert!(export["devices"].as_array().unwrap().is_empty());
    let observations = export["unresolved"].as_array().unwrap();
    assert_eq!(observations.len(), 1);
    let observation = &observations[0];
    assert_eq!(observation["source"], "melsec");
    assert_eq!(observation["raw"]["vendor"], "Mitsubishi Electric");
    assert_eq!(observation["raw"]["modelName"], "Q02UCPU");
    assert_eq!(observation["raw"]["modelCode"], "0263");
    assert_eq!(observation["raw"]["family"], "MELSEC-Q");
    assert_eq!(observation["raw"]["modelScope"], "destination-module");
    assert!(observation["fields"].get("model").is_none());
    assert_eq!(
        observation["raw"]["acquisition"]["mechanism"],
        "active-query"
    );
    assert_eq!(observation["raw"]["listeners"][0]["transport"], "udp");
    assert!(observation.get("macAddress").is_none());
    assert!(observation["fields"].get("serialNumber").is_none());

    let disabled = Command::new(executable)
        .args([
            "scan",
            "--ack-authorized",
            "--disable-melsec",
            "--melsec-endpoint",
            &endpoint,
        ])
        .arg("--output")
        .arg(&output_path)
        .output()
        .unwrap();
    assert!(
        disabled.status.success(),
        "{}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    remaining_requests.set_nonblocking(true).unwrap();
    assert_eq!(
        remaining_requests
            .recv_from(&mut [0; 1])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn default_melsec_probes_multiple_targets_and_keeps_each_valid_listener() {
    use std::net::UdpSocket;

    let expected_listeners = [
        ("127.0.0.73", 5000),
        ("127.0.0.73", 5001),
        ("127.0.0.74", 1026),
    ];
    let responders =
        expected_listeners.map(|endpoint| melsec_udp_responder(UdpSocket::bind(endpoint).unwrap()));
    let unrelated = UdpSocket::bind("127.0.0.73:5002").unwrap();
    unrelated
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let unrelated_responder = std::thread::spawn(move || {
        let (_, peer) = unrelated.recv_from(&mut [0; 64]).unwrap();
        unrelated.send_to(b"Unrelated UDP response", peer).unwrap();
    });
    let out_of_scope = UdpSocket::bind("127.0.0.75:5000").unwrap();
    let directed_broadcast = UdpSocket::bind("127.0.0.79:5000").unwrap();
    let directory = temporary_directory("melsec-sweep");
    let executable = isolated_binary(&directory, MELSEC_ONLY_CONFIG);
    let output_path = directory.join("melsec.json");
    let output = Command::new(executable)
        .args([
            "scan",
            "--ack-authorized",
            "--target",
            "127.0.0.73",
            "--target",
            "127.0.0.74",
            "--target",
            "127.0.0.76/30",
            "--target",
            "127.0.0.79",
            "--output",
        ])
        .arg(&output_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let export: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
    let observations = export["unresolved"].as_array().unwrap();
    assert_eq!(observations.len(), expected_listeners.len());
    for (address, port) in expected_listeners {
        assert!(observations.iter().any(|observation| {
            observation["source"] == "melsec"
                && observation["ipAddress"] == address
                && observation["raw"]["listeners"][0]["port"] == port
                && observation["raw"]["modelName"] == "Q02UCPU"
        }));
    }
    for responder in responders {
        responder.join().unwrap();
    }
    unrelated_responder.join().unwrap();
    for listener in [out_of_scope, directed_broadcast] {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.recv_from(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn scan_failure_takes_precedence_over_a_successful_batch_configuration() {
    let directory = temporary_directory("batch-config-error");
    let executable = isolated_binary(
        &directory,
        br#"[
            {"name":"valid","targets":["127.0.0.1"],"interface":"lo","sourceMac":"00:11:22:33:44:55","noProtocols":true,"noArp":true,"noProfinet":true,"noSnmp":true,"noLldp":true,"noCdp":true},
            {"name":"invalid","interface":"lo","sourceMac":"00:11:22:33:44:55"}
        ]"#,
    );
    let output_path = directory.join("scan.json");
    let output = Command::new(executable)
        .args(["scan", "--ack-authorized", "--output"])
        .arg(&output_path)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output_path.exists());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("1 configuration(s) failed")
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn scan_partial_results_use_the_documented_partial_exit_status() {
    let directory = temporary_directory("partial-scan");
    let executable = isolated_binary(
        &directory,
        br#"{"targets":["127.0.0.1"],"interface":"lo","sourceMac":"00:11:22:33:44:55","noProtocols":true,"noArp":true,"noProfinet":true,"noLldp":true,"noCdp":true,"snmp":{"version":"unsupported"}}"#,
    );
    let output_path = directory.join("partial.json");
    let output = Command::new(executable)
        .args(["scan", "--ack-authorized", "--output"])
        .arg(&output_path)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let export: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
    assert_eq!(export["scan"]["partial"], true);
    assert_eq!(export["warnings"].as_array().unwrap().len(), 1);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn an_unparseable_target_fails_as_a_configuration_error_before_the_scan() {
    let directory = temporary_directory("bad-target");
    let executable = isolated_binary(
        &directory,
        br#"[
            {"name":"bad-target","targets":["192.168.1.0/33"],"interface":"lo","sourceMac":"00:11:22:33:44:55","noProtocols":true,"noArp":true,"noProfinet":true,"noSnmp":true,"noLldp":true,"noCdp":true}
        ]"#,
    );
    let output_path = directory.join("scan.json");
    let output = Command::new(executable)
        .args(["scan", "--ack-authorized", "--output"])
        .arg(&output_path)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    // Every configuration failed before any scan started, so the batch
    // reports the configuration error directly and writes no export.
    assert!(
        stderr.contains("error: Configuration \"bad-target\""),
        "{stderr}"
    );
    assert!(stderr.contains("Invalid IPv4 CIDR prefix"), "{stderr}");
    assert!(!output_path.exists());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn an_empty_api_key_environment_variable_does_not_shadow_the_configuration() {
    let directory = temporary_directory("empty-api-key");
    let executable = isolated_binary(
        &directory,
        br#"{"targets":["127.0.0.1"],"interface":"lo","sourceMac":"00:11:22:33:44:55","noProtocols":true,"noArp":true,"noProfinet":true,"noSnmp":true,"noLldp":true,"noCdp":true,"serverUrl":"https://127.0.0.1:9","site":"test-site","apiKey":"stored-key"}"#,
    );
    let output_path = directory.join("scan.json");
    let output = Command::new(executable)
        .env("OTSERVER_API_KEY", "")
        .args(["scan", "--ack-authorized", "--output"])
        .arg(&output_path)
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains("must not be empty"), "{stderr}");
    // The configuration key was accepted, so the scan ran and wrote its
    // export before the (unreachable) upload failed.
    assert!(output_path.exists(), "{stderr}");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn scan_with_self_report_enabled_and_network_probes_disabled_exports_host_observation() {
    let directory = temporary_directory("self-report");
    let executable = isolated_binary(&directory, b"{}");
    let output_path = directory.join("self-report.json");
    let output = Command::new(executable)
        .args([
            "scan",
            "--target",
            "127.0.0.1",
            "--interface",
            "lo",
            "--source-mac",
            "00:11:22:33:44:55",
            "--output",
        ])
        .arg(&output_path)
        .args([
            "--ack-authorized",
            "--self-report",
            "--no-protocols",
            "--no-arp",
            "--no-profinet",
            "--no-snmp",
            "--no-lldp",
            "--no-cdp",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let export: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
    assert_eq!(export["format"], "otserver-scan");
    assert_eq!(export["schemaVersion"], 2);
    let devices = export["devices"].as_array().unwrap();
    let unresolved = export["unresolved"].as_array().unwrap();
    let self_report_obs = devices
        .iter()
        .filter_map(|device| device["observations"].as_array())
        .flatten()
        .chain(unresolved.iter())
        .find(|item| item["source"] == "self-report")
        .unwrap_or_else(|| panic!("expected self-report observation in {export}"));
    assert_eq!(
        self_report_obs["raw"]["microOtterInventory"]["schema"],
        "micro-otter.inventory"
    );
    assert_eq!(
        self_report_obs["raw"]["microOtterInventory"]["schema_version"],
        1
    );
    assert!(self_report_obs["raw"].get("serialClaim").is_none());
    std::fs::remove_dir_all(directory).unwrap();
}
