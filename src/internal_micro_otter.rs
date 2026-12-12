//! Embedded (internal) OTserver Micro-Otter lifecycle, configuration, and self-report options.
//!
//! Provides:
//! - [`SelfReportConfig`] & [`SelfReportSections`] for configuring Otter's in-process
//!   Micro-Otter host inventory collection (`--self-report` / `selfReport`).
//! - [`InternalMicroOtterPolicy`], [`InternalMicroOtterStatus`], and [`InternalMicroOtterRuntime`]
//!   for initializing, starting, reconfiguring, and stopping an embedded PQ-TLS 1.3 Micro-Otter
//!   HTTPS server inside Otter (both from the Otter GUI and from `otserver-management`).

use micro_otter::app::{
    InitOptions, InitResult, InitSecurity, RunningAgent, init_installation_with_options,
    load_existing_certificate, start_agent, write_config_file, write_password_file,
};
use micro_otter::config::{AuthMode, Config, ResolvedPaths, resolve_init_paths};
use micro_otter::{CollectOptions, InventorySection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Per-section toggles for the embedded Micro-Otter collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SelfReportSections {
    pub identity: bool,
    pub hardware: bool,
    pub os: bool,
    pub network: bool,
    pub software: bool,
    pub security: bool,
}

impl Default for SelfReportSections {
    fn default() -> Self {
        Self {
            identity: true,
            hardware: true,
            os: true,
            network: true,
            software: true,
            security: true,
        }
    }
}

impl SelfReportSections {
    pub fn is_all_enabled(&self) -> bool {
        self.identity
            && self.hardware
            && self.os
            && self.network
            && self.software
            && self.security
    }

    pub fn to_section_set(&self) -> BTreeSet<InventorySection> {
        let mut set = BTreeSet::new();
        if self.identity {
            set.insert(InventorySection::Identity);
        }
        if self.hardware {
            set.insert(InventorySection::Hardware);
        }
        if self.os {
            set.insert(InventorySection::Os);
        }
        if self.network {
            set.insert(InventorySection::Network);
        }
        if self.software {
            set.insert(InventorySection::Software);
        }
        if self.security {
            set.insert(InventorySection::Security);
        }
        set
    }

    pub fn apply_to_config(&self, config: &mut Config) {
        config.collection.identity.enabled = self.identity;
        config.collection.hardware.enabled = self.hardware;
        config.collection.os.enabled = self.os;
        config.collection.network.enabled = self.network;
        config.collection.software.enabled = self.software;
        config.collection.security.enabled = self.security;
    }
}

/// Configurable options for Otter's embedded Micro-Otter self-report collector.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SelfReportConfig {
    pub sections: SelfReportSections,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_fields: Vec<String>,
}

impl SelfReportConfig {
    pub fn to_collect_options(&self, agent_id: uuid::Uuid) -> CollectOptions {
        let mut options = CollectOptions::default().with_agent_id(agent_id);
        options.sections = self.sections.to_section_set().into_iter().collect();
        options
    }

    pub fn to_micro_otter_config(&self) -> Result<Config, String> {
        let mut config = Config::default();
        self.sections.apply_to_config(&mut config);
        config.exclude_fields = self.exclude_fields.clone();
        config
            .validate()
            .map_err(|error| format!("Invalid self-report Micro-Otter configuration: {error}"))?;
        Ok(config)
    }
}

/// Policy for running Otter's embedded PQ-TLS Micro-Otter HTTPS agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct InternalMicroOtterPolicy {
    pub enabled: bool,
    pub port: u16,
    pub listen_addresses: Vec<String>,
    pub allowed_networks: Vec<String>,
    pub auth_mode: AuthMode,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca_pem: Option<String>,
    pub sections: SelfReportSections,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_fields: Vec<String>,
}

impl Default for InternalMicroOtterPolicy {
    fn default() -> Self {
        let defaults = Config::default();
        Self {
            enabled: false,
            port: defaults.server.port,
            listen_addresses: defaults.server.listen_addresses,
            allowed_networks: defaults.server.allowed_networks,
            auth_mode: AuthMode::Password,
            username: defaults.authentication.username,
            password: None,
            client_ca_pem: None,
            sections: SelfReportSections::default(),
            exclude_fields: Vec::new(),
        }
    }
}

impl InternalMicroOtterPolicy {
    /// Deterministic SHA-256 digest of the policy (used to detect changes without storing secrets in plaintext).
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        if let Ok(bytes) = serde_json::to_vec(self) {
            hasher.update(bytes);
        }
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// Credential-safe runtime status of Otter's embedded Micro-Otter agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternalMicroOtterStatus {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl InternalMicroOtterStatus {
    pub fn disabled() -> Self {
        Self {
            state: "disabled".to_string(),
            port: None,
            auth_mode: None,
            fingerprint: None,
            error: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            state: "error".to_string(),
            port: None,
            auth_mode: None,
            fingerprint: None,
            error: Some(message.into()),
        }
    }
}

/// Summary of an existing on-disk internal Micro-Otter installation (for GUI display).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskInitSummary {
    pub initialized: bool,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub auth_mode: Option<AuthMode>,
    pub port: Option<u16>,
    pub fingerprint: Option<String>,
}

/// Resolves the paths for Otter's internal Micro-Otter instance.
/// When `base_dir` is `Some`, state is isolated inside `<base_dir>/micro-otter/`.
/// Otherwise, the standard user Micro-Otter directories are used.
pub fn resolve_internal_paths(base_dir: Option<&Path>) -> ResolvedPaths {
    match base_dir {
        Some(dir) => {
            let root = dir.join("micro-otter");
            resolve_init_paths(false, Some(root.join("config.json")), Some(root.join("data")))
        }
        None => resolve_init_paths(false, None, None),
    }
}

/// Initializes Otter's internal Micro-Otter configuration, persistent UUID, ML-DSA-65 certificate,
/// and selected security mode.
pub fn init_internal(
    paths: &ResolvedPaths,
    security: InitSecurity,
) -> Result<InitResult, String> {
    init_installation_with_options(paths, &InitOptions { security })
        .map_err(|error| error.to_string())
}

/// Inspects the on-disk Micro-Otter installation without mutating state.
pub fn inspect_installation(paths: &ResolvedPaths) -> DiskInitSummary {
    let config = if paths.config_path.exists() {
        Config::from_file(&paths.config_path).ok()
    } else {
        None
    };
    let fingerprint = config
        .as_ref()
        .and_then(|cfg| load_existing_certificate(cfg, &paths.data_dir).ok())
        .map(|mat| mat.info.sha256_fingerprint);
    DiskInitSummary {
        initialized: config.is_some() && fingerprint.is_some(),
        config_path: paths.config_path.clone(),
        data_dir: paths.data_dir.clone(),
        auth_mode: config.as_ref().map(|cfg| cfg.authentication.mode),
        port: config.as_ref().map(|cfg| cfg.server.port),
        fingerprint,
    }
}

/// Manages the live embedded [`RunningAgent`] lifecycle for Otter (controller or GUI).
pub struct InternalMicroOtterRuntime {
    paths: ResolvedPaths,
    agent: Option<RunningAgent>,
    applied_digest: Option<String>,
    status: InternalMicroOtterStatus,
}

impl InternalMicroOtterRuntime {
    pub fn new(paths: ResolvedPaths) -> Self {
        Self {
            paths,
            agent: None,
            applied_digest: None,
            status: InternalMicroOtterStatus::disabled(),
        }
    }

    pub fn paths(&self) -> &ResolvedPaths {
        &self.paths
    }

    pub fn status(&self) -> &InternalMicroOtterStatus {
        &self.status
    }

    pub fn is_running(&self) -> bool {
        self.agent.is_some()
    }

    /// Starts the embedded agent using the existing on-disk configuration (after `init_internal`).
    pub async fn start_from_disk(&mut self) -> Result<InternalMicroOtterStatus, String> {
        self.stop().await;
        let agent = start_agent(&self.paths)
            .await
            .map_err(|error| error.to_string())?;
        let status = status_from_running_agent(&agent);
        self.agent = Some(agent);
        self.applied_digest = None;
        self.status = status.clone();
        Ok(status)
    }

    /// Reconciles the embedded agent against a managed [`InternalMicroOtterPolicy`].
    /// Auto-initializes persistent UUID and ML-DSA-65 certificates when enabling.
    pub async fn reconcile_policy(&mut self, policy: Option<&InternalMicroOtterPolicy>) {
        let Some(policy) = policy else {
            self.stop().await;
            return;
        };
        if !policy.enabled {
            self.stop().await;
            return;
        }
        let digest = policy.digest();
        if self.agent.is_some() && self.applied_digest.as_deref() == Some(digest.as_str()) {
            return;
        }

        self.stop().await;

        match self.apply_and_start(policy).await {
            Ok(agent) => {
                self.status = status_from_running_agent(&agent);
                self.agent = Some(agent);
                self.applied_digest = Some(digest);
            }
            Err(message) => {
                self.applied_digest = Some(digest);
                self.status = InternalMicroOtterStatus::error(message);
            }
        }
    }

    /// Stops any running embedded agent cleanly.
    pub async fn stop(&mut self) {
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        self.applied_digest = None;
        self.status = InternalMicroOtterStatus::disabled();
    }

    async fn apply_and_start(
        &self,
        policy: &InternalMicroOtterPolicy,
    ) -> Result<RunningAgent, String> {
        let mut config = Config::default();
        config.server.port = policy.port;
        if !policy.listen_addresses.is_empty() {
            config.server.listen_addresses = policy.listen_addresses.clone();
        }
        if !policy.allowed_networks.is_empty() {
            config.server.allowed_networks = policy.allowed_networks.clone();
        }
        policy.sections.apply_to_config(&mut config);
        config.exclude_fields = policy.exclude_fields.clone();
        config.authentication.mode = policy.auth_mode;
        if !policy.username.trim().is_empty() {
            config.authentication.username = policy.username.trim().to_string();
        }

        match policy.auth_mode {
            AuthMode::None => {
                config.authentication.password_file = None;
                config.tls.client_ca_file = None;
            }
            AuthMode::Password => {
                let password = policy
                    .password
                    .as_deref()
                    .filter(|pw| !pw.trim().is_empty())
                    .ok_or_else(|| {
                        "Internal Micro-Otter password mode requires a configured password."
                            .to_string()
                    })?;
                let pw_path = self.paths.data_dir.join("password");
                write_password_file(&pw_path, password)
                    .map_err(|error| format!("Could not write internal Micro-Otter password file: {error}"))?;
                config.authentication.password_file = Some(pw_path);
                config.tls.client_ca_file = None;
            }
            AuthMode::MtlsPq => {
                let ca_pem = policy
                    .client_ca_pem
                    .as_deref()
                    .filter(|pem| !pem.trim().is_empty())
                    .ok_or_else(|| {
                        "Internal Micro-Otter mTLS mode requires a client CA certificate (PEM)."
                            .to_string()
                    })?;
                let ca_path = self.paths.data_dir.join("client-ca.pem");
                write_password_file(&ca_path, ca_pem)
                    .map_err(|error| format!("Could not write internal Micro-Otter client CA file: {error}"))?;
                config.tls.client_ca_file = Some(ca_path);
                config.authentication.password_file = None;
            }
        }

        config
            .validate()
            .map_err(|error| format!("Invalid internal Micro-Otter policy: {error}"))?;
        write_config_file(&self.paths.config_path, &config)
            .map_err(|error| format!("Could not save internal Micro-Otter config: {error}"))?;

        // Auto-init persistent agent UUID and ML-DSA-65 TLS certificate before starting.
        init_installation_with_options(&self.paths, &InitOptions::default())
            .map_err(|error| format!("Could not initialize internal Micro-Otter: {error}"))?;

        start_agent(&self.paths)
            .await
            .map_err(|error| format!("Could not start internal Micro-Otter agent: {error}"))
    }
}

fn auth_mode_str(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::None => "none",
        AuthMode::Password => "password",
        AuthMode::MtlsPq => "mtls_pq",
    }
}

fn status_from_running_agent(agent: &RunningAgent) -> InternalMicroOtterStatus {
    InternalMicroOtterStatus {
        state: "running".to_string(),
        port: agent.local_addrs().first().map(|addr| addr.port()),
        auth_mode: Some(auth_mode_str(agent.config().authentication.mode).to_string()),
        fingerprint: Some(agent.cert_info().sha256_fingerprint.clone()),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("otter-internal-micro-otter-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn self_report_sections_default_to_all_enabled_and_map_to_collect_options() {
        let cfg = SelfReportConfig::default();
        assert!(cfg.sections.is_all_enabled());
        let opts = cfg.to_collect_options(uuid::Uuid::new_v4());
        assert_eq!(opts.sections.len(), 6);

        let partial = SelfReportConfig {
            sections: SelfReportSections {
                software: false,
                security: false,
                ..SelfReportSections::default()
            },
            exclude_fields: vec!["hardware.serial_number".to_string()],
        };
        assert!(!partial.sections.is_all_enabled());
        let opts = partial.to_collect_options(uuid::Uuid::new_v4());
        assert_eq!(opts.sections.len(), 4);
        assert!(!opts.sections.contains(&InventorySection::Software));
        assert!(!opts.sections.contains(&InventorySection::Security));
        let mc = partial.to_micro_otter_config().expect("valid config");
        assert!(!mc.collection.software.enabled);
        assert_eq!(mc.exclude_fields, vec!["hardware.serial_number"]);
    }

    #[test]
    fn init_internal_with_password_and_inspect_roundtrip() {
        let dir = TempDir::new();
        let paths = resolve_internal_paths(Some(dir.path()));
        assert!(!inspect_installation(&paths).initialized);

        let result = init_internal(
            &paths,
            InitSecurity::Password {
                password: "test-password-123".to_string(),
                username: Some("micro-otter".to_string()),
                password_file: None,
            },
        )
        .expect("init should succeed");
        assert_eq!(result.auth_mode, AuthMode::Password);

        let summary = inspect_installation(&paths);
        assert!(summary.initialized);
        assert_eq!(summary.auth_mode, Some(AuthMode::Password));
        assert_eq!(
            summary.fingerprint.as_deref(),
            Some(result.certificate.sha256_fingerprint.as_str())
        );
    }

    #[tokio::test]
    async fn runtime_reconciles_policy_starts_and_stops_cleanly() {
        let dir = TempDir::new();
        let paths = resolve_internal_paths(Some(dir.path()));
        let mut runtime = InternalMicroOtterRuntime::new(paths);

        let policy = InternalMicroOtterPolicy {
            enabled: true,
            port: 17984,
            listen_addresses: vec!["127.0.0.1".to_string()],
            allowed_networks: vec!["127.0.0.0/8".to_string()],
            auth_mode: AuthMode::Password,
            username: "micro-otter".to_string(),
            password: Some("managed-secret-password".to_string()),
            client_ca_pem: None,
            sections: SelfReportSections {
                software: false,
                ..SelfReportSections::default()
            },
            exclude_fields: vec![],
        };

        runtime.reconcile_policy(Some(&policy)).await;
        assert!(runtime.is_running());
        assert_eq!(runtime.status().state, "running");
        assert_eq!(runtime.status().auth_mode.as_deref(), Some("password"));
        assert!(runtime.status().fingerprint.is_some());

        runtime.reconcile_policy(None).await;
        assert!(!runtime.is_running());
        assert_eq!(runtime.status().state, "disabled");
    }
}
