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
    load_existing_certificate, remove_managed_password, start_agent, write_config_file,
    write_password_file,
};
use micro_otter::config::{AuthMode, Config, ResolvedPaths, resolve_init_paths};
use micro_otter::{CollectOptions, InventorySection};
use serde::{Deserialize, Serialize};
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
        self.identity && self.hardware && self.os && self.network && self.software && self.security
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_stale: Option<bool>,
}

impl InternalMicroOtterStatus {
    pub fn disabled() -> Self {
        Self {
            state: "disabled".to_string(),
            port: None,
            auth_mode: None,
            fingerprint: None,
            error: None,
            policy_revision: None,
            policy_expires_at: None,
            policy_stale: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            state: "error".to_string(),
            port: None,
            auth_mode: None,
            fingerprint: None,
            error: Some(message.into()),
            ..Self::disabled()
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
    pub username: Option<String>,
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
            resolve_init_paths(
                false,
                Some(root.join("config.json")),
                Some(root.join("data")),
            )
        }
        None => resolve_init_paths(false, None, None),
    }
}

/// Initializes Otter's internal Micro-Otter configuration, persistent UUID, ML-DSA-65 certificate,
/// and selected security mode.
pub fn init_internal(paths: &ResolvedPaths, security: InitSecurity) -> Result<InitResult, String> {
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
        username: config
            .as_ref()
            .map(|cfg| cfg.authentication.username.clone()),
        port: config.as_ref().map(|cfg| cfg.server.port),
        fingerprint,
    }
}

/// Manages the live embedded [`RunningAgent`] lifecycle for Otter (controller or GUI).
pub struct InternalMicroOtterRuntime {
    paths: ResolvedPaths,
    agent: Option<RunningAgent>,
    applied_policy: Option<InternalMicroOtterPolicy>,
    status: InternalMicroOtterStatus,
}

impl InternalMicroOtterRuntime {
    pub fn new(paths: ResolvedPaths) -> Self {
        Self {
            paths,
            agent: None,
            applied_policy: None,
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
        self.status = status.clone();
        Ok(status)
    }

    /// Reconciles the embedded agent against a managed [`InternalMicroOtterPolicy`].
    /// Auto-initializes persistent UUID and ML-DSA-65 certificates when enabling.
    pub async fn reconcile_policy(&mut self, policy: Option<&InternalMicroOtterPolicy>) -> bool {
        let Some(policy) = policy else {
            return false;
        };
        if !policy.enabled {
            self.stop().await;
            if remove_managed_password(&self.paths.data_dir).is_err() {
                self.status = InternalMicroOtterStatus::error(
                    "Could not remove the obsolete internal Micro-Otter password.",
                );
                return false;
            }
            return true;
        }
        if self.agent.is_some() && self.applied_policy.as_ref() == Some(policy) {
            self.status.error = None;
            return true;
        }

        let Ok(config) = self.policy_config(policy) else {
            self.policy_error("Internal Micro-Otter policy is invalid.");
            return false;
        };
        let previous = self.applied_policy.take();
        self.stop().await;

        match self.apply_and_start(policy, &config).await {
            Ok(agent) => {
                self.status = status_from_running_agent(&agent);
                self.agent = Some(agent);
                self.applied_policy = Some(policy.clone());
                true
            }
            Err(_) => {
                if let Some(previous) = previous
                    && let Ok(config) = self.policy_config(&previous)
                    && let Ok(agent) = self.apply_and_start(&previous, &config).await
                {
                    self.status = status_from_running_agent(&agent);
                    self.agent = Some(agent);
                    self.applied_policy = Some(previous);
                }
                self.policy_error("Could not apply the internal Micro-Otter policy.");
                false
            }
        }
    }

    fn policy_error(&mut self, message: &'static str) {
        if self.agent.is_some() {
            self.status.error = Some(message.into());
        } else {
            self.status = InternalMicroOtterStatus::error(message);
        }
    }

    /// Stops any running embedded agent cleanly.
    pub async fn stop(&mut self) {
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        self.applied_policy = None;
        self.status = InternalMicroOtterStatus::disabled();
    }

    fn policy_config(&self, policy: &InternalMicroOtterPolicy) -> Result<Config, String> {
        let mut config = Config::default();
        config.server.port = policy.port;
        config.server.listen_addresses = policy.listen_addresses.clone();
        config.server.allowed_networks = policy.allowed_networks.clone();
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
                policy
                    .password
                    .as_deref()
                    .filter(|pw| !pw.trim().is_empty())
                    .ok_or_else(|| {
                        "Internal Micro-Otter password mode requires a configured password."
                            .to_string()
                    })?;
                config.authentication.password_file = Some(self.paths.data_dir.join("password"));
                config.tls.client_ca_file = None;
            }
            AuthMode::MtlsPq => {
                policy
                    .client_ca_pem
                    .as_deref()
                    .filter(|pem| !pem.trim().is_empty())
                    .ok_or_else(|| {
                        "Internal Micro-Otter mTLS mode requires a client CA certificate (PEM)."
                            .to_string()
                    })?;
                config.tls.client_ca_file = Some(self.paths.data_dir.join("client-ca.pem"));
                config.authentication.password_file = None;
            }
        }

        config
            .validate()
            .map_err(|error| format!("Invalid internal Micro-Otter policy: {error}"))?;
        Ok(config)
    }

    async fn apply_and_start(
        &self,
        policy: &InternalMicroOtterPolicy,
        config: &Config,
    ) -> Result<RunningAgent, String> {
        if let (Some(path), Some(password)) =
            (&config.authentication.password_file, &policy.password)
        {
            write_password_file(path, password).map_err(|error| error.to_string())?;
        } else {
            remove_managed_password(&self.paths.data_dir).map_err(|error| error.to_string())?;
        }
        if let (Some(path), Some(pem)) = (&config.tls.client_ca_file, &policy.client_ca_pem) {
            write_password_file(path, pem).map_err(|error| error.to_string())?;
        }
        write_config_file(&self.paths.config_path, config)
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
        ..InternalMicroOtterStatus::disabled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "otter-internal-micro-otter-{}",
                uuid::Uuid::new_v4()
            ));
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
        assert_eq!(summary.username.as_deref(), Some("micro-otter"));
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

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let policy = InternalMicroOtterPolicy {
            enabled: true,
            port,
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

        assert!(runtime.reconcile_policy(Some(&policy)).await);
        assert!(runtime.is_running());
        assert_eq!(runtime.status().state, "running");
        assert_eq!(runtime.status().auth_mode.as_deref(), Some("password"));
        assert!(runtime.status().fingerprint.is_some());

        let fingerprint = runtime.status().fingerprint.clone();
        assert!(!runtime.reconcile_policy(None).await);
        assert!(runtime.is_running());
        assert_eq!(runtime.status().fingerprint, fingerprint);

        let missing_password = InternalMicroOtterPolicy {
            password: None,
            ..policy.clone()
        };
        assert!(!runtime.reconcile_policy(Some(&missing_password)).await);
        assert!(runtime.is_running());
        assert_eq!(runtime.status().auth_mode.as_deref(), Some("password"));
        let password_path = runtime.paths().data_dir.join("password");
        assert!(password_path.exists());

        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cannot_bind = InternalMicroOtterPolicy {
            port: occupied.local_addr().unwrap().port(),
            password: Some("new-managed-password".to_string()),
            ..policy.clone()
        };
        assert!(!runtime.reconcile_policy(Some(&cannot_bind)).await);
        assert!(runtime.is_running());
        assert_eq!(runtime.status().port, Some(port));
        assert_eq!(
            std::fs::read_to_string(&password_path).unwrap().trim(),
            "managed-secret-password"
        );

        let switched = InternalMicroOtterPolicy {
            auth_mode: AuthMode::None,
            ..missing_password
        };
        assert!(runtime.reconcile_policy(Some(&switched)).await);
        assert_eq!(runtime.status().auth_mode.as_deref(), Some("none"));
        assert!(!password_path.exists());

        assert!(runtime.reconcile_policy(Some(&policy)).await);
        assert!(password_path.exists());
        let disabled = InternalMicroOtterPolicy {
            enabled: false,
            ..policy
        };
        assert!(runtime.reconcile_policy(Some(&disabled)).await);
        assert!(!runtime.is_running());
        assert_eq!(runtime.status().state, "disabled");
        assert!(!password_path.exists());
    }

    #[tokio::test]
    async fn runtime_covers_start_from_disk_mtls_idempotency_and_error_paths() {
        let dir = TempDir::new();
        let paths = resolve_internal_paths(Some(dir.path()));

        // SelfReportSections subset mapping & SelfReportConfig validation error
        let subset = SelfReportSections {
            identity: false,
            hardware: false,
            os: false,
            network: false,
            software: true,
            security: false,
        };
        assert!(!subset.is_all_enabled());
        assert_eq!(
            subset.to_section_set(),
            BTreeSet::from([InventorySection::Software])
        );
        let invalid_self_report = SelfReportConfig {
            sections: subset,
            exclude_fields: vec!["".to_string()],
        };
        assert!(
            invalid_self_report
                .to_micro_otter_config()
                .unwrap_err()
                .contains("Invalid self-report Micro-Otter configuration")
        );

        // init_internal error when config parent is a file
        let blocked = dir.path().join("blocked-file");
        std::fs::write(&blocked, b"x").unwrap();
        let blocked_paths = resolve_internal_paths(Some(&blocked));
        assert!(init_internal(&blocked_paths, InitSecurity::None).is_err());

        // start_from_disk fails cleanly when uninitialized
        let mut runtime = InternalMicroOtterRuntime::new(paths.clone());
        assert!(runtime.start_from_disk().await.is_err());

        // Invalid policy while stopped sets error status via policy_error
        let invalid_policy = InternalMicroOtterPolicy {
            enabled: true,
            allowed_networks: vec!["not-a-cidr".to_string()],
            password: Some("pw".to_string()),
            ..InternalMicroOtterPolicy::default()
        };
        assert!(!runtime.reconcile_policy(Some(&invalid_policy)).await);
        assert_eq!(runtime.status().state, "error");
        assert!(runtime.status().error.is_some());

        // MtlsPq without client_ca_pem is rejected
        let missing_ca = InternalMicroOtterPolicy {
            enabled: true,
            auth_mode: AuthMode::MtlsPq,
            client_ca_pem: None,
            ..InternalMicroOtterPolicy::default()
        };
        assert!(!runtime.reconcile_policy(Some(&missing_ca)).await);
        assert_eq!(runtime.status().state, "error");

        // MtlsPq with a valid generated client CA starts and reports auth_mode == "mtls_pq"
        let ca_dir = TempDir::new();
        let managed =
            crate::micro_otter::ensure_managed_client_cert(ca_dir.path(), "test-client-ca", false)
                .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mtls_policy = InternalMicroOtterPolicy {
            enabled: true,
            port,
            listen_addresses: vec!["127.0.0.1".to_string()],
            allowed_networks: vec!["127.0.0.0/8".to_string()],
            auth_mode: AuthMode::MtlsPq,
            username: "   ".to_string(),
            password: None,
            client_ca_pem: managed.ca_cert_pem,
            sections: SelfReportSections::default(),
            exclude_fields: vec![],
        };
        assert!(runtime.reconcile_policy(Some(&mtls_policy)).await);
        assert!(runtime.is_running());
        assert_eq!(runtime.status().auth_mode.as_deref(), Some("mtls_pq"));

        // Reconciling the identical policy again is idempotent and clears any error
        assert!(runtime.reconcile_policy(Some(&mtls_policy)).await);
        assert!(runtime.status().error.is_none());

        // Disable failure when data_dir/password is a directory
        runtime.stop().await;
        let pw_dir = paths.data_dir.join("password");
        std::fs::create_dir_all(&pw_dir).unwrap();
        let disable_policy = InternalMicroOtterPolicy {
            enabled: false,
            ..mtls_policy
        };
        assert!(!runtime.reconcile_policy(Some(&disable_policy)).await);
        assert_eq!(runtime.status().state, "error");
        std::fs::remove_dir_all(&pw_dir).unwrap();

        // start_from_disk succeeds using the on-disk config written above
        let status = runtime.start_from_disk().await.unwrap();
        assert_eq!(status.state, "running");
        assert_eq!(status.auth_mode.as_deref(), Some("mtls_pq"));
        runtime.stop().await;
        assert!(!runtime.is_running());
    }
}
