//! Guest trust bootstrap and persisted egress CA validation for intercepted egress.
//!
//! Install the egress CA certificate before user commands, including an initial
//! deny-all policy. Long-lived Node processes read their extra roots at startup.

use crate::runtime::{
    agent::{AgentOperationError, SandboxAgent},
    network::NetworkHandle,
};
use crate::{
    CommandStatus, CommandWait, CreateCommandRequest, FileWrite, SandboxError, SandboxId,
    SandboxResult, WriteFilesRequest,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Guest paths that carry the egress certificate authority and trust bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressTrustPaths {
    /// PEM file holding only the egress certificate authority.
    pub ca_path: String,
    /// PEM bundle holding the system roots plus the egress certificate authority.
    /// `None` on minimal images without a base system or image root CA bundle so
    /// runtime-bundled roots (such as Python `certifi`) are never clobbered.
    pub bundle_path: Option<String>,
}

/// Guest path of the egress certificate authority.
pub(crate) const CA_PATH: &str = "/etc/guest-sandbox/egress-ca.pem";
/// Guest path of the certificate anchor consumed by `update-ca-certificates`.
pub(crate) const ANCHOR_PATH: &str = "/usr/local/share/ca-certificates/guest-sandbox-egress-ca.crt";
/// Guest path of the combined trust bundle.
pub(crate) const BUNDLE_PATH: &str = "/etc/guest-sandbox/ca-bundle.pem";

const TRUST_TIMEOUT_MS: u64 = 30_000;
const TRUST_COMMAND: &str = concat!(
    "set -eu; ",
    "if [ -d /etc/pki/ca-trust/source/anchors ]; then ",
    "cp /etc/guest-sandbox/egress-ca.pem /etc/pki/ca-trust/source/anchors/guest-sandbox-egress-ca.pem; ",
    "chmod 0644 /etc/pki/ca-trust/source/anchors/guest-sandbox-egress-ca.pem; ",
    "fi; ",
    "if command -v update-ca-certificates >/dev/null 2>&1; then ",
    "update-ca-certificates >/dev/null; fi; ",
    "if command -v update-ca-trust >/dev/null 2>&1; then ",
    "update-ca-trust extract >/dev/null; fi; ",
    "bundle=/etc/guest-sandbox/ca-bundle.pem; ",
    ": > \"$bundle\"; ",
    "for source in /etc/ssl/certs/ca-certificates.crt ",
    "/etc/pki/tls/certs/ca-bundle.crt /etc/guest-sandbox/egress-ca.pem; do ",
    "if [ -r \"$source\" ]; then cat \"$source\" >> \"$bundle\"; fi; ",
    "done; ",
    "grep -q -- \"-----BEGIN CERTIFICATE-----\" \"$bundle\"; ",
    "chmod 0644 \"$bundle\"",
);

/// Install the egress certificate authority before starting guest processes.
///
/// Backends without a certificate still return `None` when inspection is
/// inactive. A broker-capable network backend supplies its stable certificate under deny-all too.
pub(crate) fn bootstrap_egress_trust(
    agent: &dyn SandboxAgent,
    handle: &NetworkHandle,
    sandbox_id: SandboxId,
    now_unix_ms: u64,
) -> SandboxResult<Option<EgressTrustPaths>> {
    let Some(describe) = handle.describe()? else {
        agent.set_egress_trust(sandbox_id, None)?;
        return Ok(None);
    };
    if !describe.requires_inspection && describe.egress_ca_pem.trim().is_empty() {
        agent.set_egress_trust(sandbox_id, None)?;
        return Ok(None);
    }
    if describe.egress_ca_pem.trim().is_empty() {
        return Err(SandboxError::provider(
            "egress_trust_bootstrap: network backend reported active transforms without an egress certificate authority",
        ));
    }

    let paths = match agent.install_broker_trust(sandbox_id, describe.egress_ca_pem.clone()) {
        Ok(Some(paths)) => paths,
        Ok(None) => EgressTrustPaths {
            ca_path: CA_PATH.to_string(),
            bundle_path: Some(BUNDLE_PATH.to_string()),
        },
        // Older guest images without privileged broker-trust RPC retain the
        // workload-sudo bootstrap. An RPC or installation failure on the modern
        // path must not silently fall back.
        Err(AgentOperationError::Operation(SandboxError::Unsupported { .. })) => {
            install_legacy_trust(agent, sandbox_id, &describe.egress_ca_pem, now_unix_ms)?;
            EgressTrustPaths {
                ca_path: CA_PATH.to_string(),
                bundle_path: Some(BUNDLE_PATH.to_string()),
            }
        }
        Err(error) => {
            return Err(agent_error(
                "egress_trust_bootstrap: privileged install",
                error,
            ))
        }
    };

    agent.set_egress_trust(sandbox_id, Some(paths.clone()))?;
    Ok(Some(paths))
}

fn install_legacy_trust(
    agent: &dyn SandboxAgent,
    sandbox_id: SandboxId,
    certificate: &str,
    now_unix_ms: u64,
) -> SandboxResult<()> {
    let encoded = STANDARD.encode(certificate.as_bytes());
    let files = vec![
        FileWrite {
            path: CA_PATH.to_string(),
            contents_base64: encoded.clone(),
            mode: Some(0o644),
        },
        FileWrite {
            path: ANCHOR_PATH.to_string(),
            contents_base64: encoded,
            mode: Some(0o644),
        },
    ];
    agent
        .write_files(sandbox_id, WriteFilesRequest { files })
        .map_err(|error| agent_error("egress_trust_bootstrap: guest CA write", error))?;
    run_trust_command(agent, sandbox_id, now_unix_ms)
}

fn run_trust_command(
    agent: &dyn SandboxAgent,
    sandbox_id: SandboxId,
    now_unix_ms: u64,
) -> SandboxResult<()> {
    let request = CreateCommandRequest {
        argv: vec![
            "sudo".to_string(),
            "sh".to_string(),
            "-lc".to_string(),
            TRUST_COMMAND.to_string(),
        ],
        detached: false,
        cwd: None,
        env: BTreeMap::new(),
        stdin_base64: None,
        timeout_ms: Some(TRUST_TIMEOUT_MS),
    };
    let command = agent
        .create_command(sandbox_id, request, now_unix_ms)
        .map_err(|error| agent_error("egress_trust_bootstrap: guest CA bundle", error))?;
    let finished = agent
        .get_command(
            sandbox_id,
            command.id,
            CommandWait {
                wait: true,
                timeout_ms: Some(TRUST_TIMEOUT_MS),
            },
            now_unix_ms,
        )
        .map_err(|error| agent_error("egress_trust_bootstrap: guest CA bundle", error))?;
    if finished.status == CommandStatus::Exited && finished.exit_code == Some(0) {
        return Ok(());
    }
    let stderr = STANDARD
        .decode(finished.output.stderr_base64.as_bytes())
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
        .filter(|text| !text.is_empty())
        .map(|text| text.chars().take(240).collect::<String>());
    let detail = stderr
        .map(|text| format!(" stderr={text}"))
        .unwrap_or_default();
    Err(SandboxError::provider(format!(
        "egress_trust_bootstrap: guest CA bundle command finished with status {:?} exit {:?}{detail}",
        finished.status, finished.exit_code
    )))
}

fn agent_error(context: &str, error: AgentOperationError) -> SandboxError {
    match error {
        AgentOperationError::Operation(error) => error,
        AgentOperationError::Control(error) => {
            SandboxError::provider(format!("{context}: {error}"))
        }
    }
}

/// Compute the host-only `0600` egress CA keypair path for `sandbox_id`.
///
/// The keypair lives in a sibling `egress-ca-keypairs/` directory outside
/// `runtime_dir` so it stays isolated from per-boot runtime state and survives
/// stop/resume for `persistent: "processes"`.
#[must_use]
pub fn egress_ca_keypair_path(sandbox_id: SandboxId, runtime_dir: &Path) -> Option<PathBuf> {
    if runtime_dir
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return None;
    }
    let parent = runtime_dir.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    Some(
        parent
            .join("egress-ca-keypairs")
            .join(format!("{sandbox_id}.pem")),
    )
}

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";
const PEM_KEY_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_KEY_END: &str = "-----END PRIVATE KEY-----";

/// Validate a persisted host-only egress CA keypair PEM file before restoring a
/// process-persistent VM checkpoint:
/// - must exist as a regular file (never a symlink) with owner-only permissions,
/// - must contain both a parseable X.509 CA certificate and a `PRIVATE KEY` PEM block,
/// - must be currently valid (`notBefore <= now < notAfter`) at the wall-clock time.
pub fn validate_persisted_egress_ca_file(path: &Path) -> SandboxResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        SandboxError::provider(format!(
            "saved egress CA keypair at {} is unavailable: {error}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SandboxError::provider(format!(
            "saved egress CA keypair at {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(SandboxError::provider(format!(
                "saved egress CA keypair at {} must have owner-only (0600) permissions",
                path.display()
            )));
        }
    }
    let contents = fs::read_to_string(path).map_err(|error| {
        SandboxError::provider(format!(
            "failed to read saved egress CA keypair {}: {error}",
            path.display()
        ))
    })?;
    let key_start = contents.find(PEM_KEY_BEGIN).ok_or_else(|| {
        SandboxError::provider(format!(
            "saved egress CA keypair {} is missing a PRIVATE KEY PEM block",
            path.display()
        ))
    })?;
    if contents[key_start..].find(PEM_KEY_END).is_none() {
        return Err(SandboxError::provider(format!(
            "saved egress CA keypair {} has an unterminated PRIVATE KEY PEM block",
            path.display()
        )));
    }
    let start = contents.find(PEM_CERT_BEGIN).ok_or_else(|| {
        SandboxError::provider(format!(
            "saved egress CA keypair {} is missing a CERTIFICATE PEM block",
            path.display()
        ))
    })?;
    let rest = &contents[start..];
    let end_offset = rest.find(PEM_CERT_END).ok_or_else(|| {
        SandboxError::provider(format!(
            "saved egress CA keypair {} has an unterminated CERTIFICATE PEM block",
            path.display()
        ))
    })?;
    let cert_b64: String = rest[PEM_CERT_BEGIN.len()..end_offset]
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    let cert_der = STANDARD.decode(cert_b64).map_err(|error| {
        SandboxError::provider(format!(
            "failed to decode saved egress CA certificate PEM {}: {error}",
            path.display()
        ))
    })?;
    let (not_before_unix_secs, not_after_unix_secs) = parse_x509_validity_unix_secs(&cert_der)
        .map_err(|detail| {
            SandboxError::provider(format!(
                "failed to parse saved egress CA certificate {}: {detail}",
                path.display()
            ))
        })?;
    let now_unix_secs = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    if not_before_unix_secs > now_unix_secs {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: persisted egress CA certificate at {} is not yet valid",
            path.display()
        )));
    }
    if not_after_unix_secs <= now_unix_secs {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: persisted egress CA certificate at {} has expired; delete or recreate the sandbox to mint a fresh CA",
            path.display()
        )));
    }
    Ok(())
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let (&tag, rest) = input
        .split_first()
        .ok_or("unexpected EOF reading DER tag")?;
    let (&first_len, rest) = rest
        .split_first()
        .ok_or("unexpected EOF reading DER length")?;
    let (len, body_and_tail) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return Err("invalid DER length encoding");
        }
        let mut len = 0_usize;
        for &byte in &rest[..count] {
            len = (len << 8) | usize::from(byte);
        }
        (len, &rest[count..])
    };
    if body_and_tail.len() < len {
        return Err("truncated DER element");
    }
    Ok((tag, &body_and_tail[..len], &body_and_tail[len..]))
}

fn parse_x509_validity_unix_secs(der: &[u8]) -> Result<(i64, i64), &'static str> {
    let (cert_tag, cert_body, _) = read_der_tlv(der)?;
    if cert_tag != 0x30 {
        return Err("certificate is not a DER SEQUENCE");
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err("tbsCertificate is not a DER SEQUENCE");
    }
    // Optional [0] EXPLICIT Version
    if tbs.first().copied() == Some(0xA0) {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE)
    for expected in [0x02_u8, 0x30, 0x30] {
        let (tag, _, next) = read_der_tlv(tbs)?;
        if tag != expected {
            return Err("unexpected field tag in tbsCertificate");
        }
        tbs = next;
    }
    // validity (SEQUENCE { notBefore, notAfter })
    let (val_tag, validity, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return Err("validity is not a DER SEQUENCE");
    }
    let (not_before_tag, not_before_bytes, rest) = read_der_tlv(validity)?;
    let not_before_str =
        std::str::from_utf8(not_before_bytes).map_err(|_| "non-UTF8 validity.notBefore")?;
    let not_before = parse_asn1_time_utc_secs(not_before_tag, not_before_str)?;
    let (not_after_tag, not_after_bytes, _) = read_der_tlv(rest)?;
    let not_after_str =
        std::str::from_utf8(not_after_bytes).map_err(|_| "non-UTF8 validity.notAfter")?;
    let not_after = parse_asn1_time_utc_secs(not_after_tag, not_after_str)?;
    Ok((not_before, not_after))
}

fn parse_asn1_time_utc_secs(tag: u8, text: &str) -> Result<i64, &'static str> {
    let digits = text
        .strip_suffix('Z')
        .ok_or("ASN.1 time must be UTC (ending in Z)")?;
    let (year, rest) = match tag {
        0x17 => {
            if digits.len() != 12 {
                return Err("invalid UTCTime length");
            }
            let yy: i64 = digits[0..2].parse().map_err(|_| "invalid UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &digits[2..])
        }
        0x18 => {
            if digits.len() != 14 {
                return Err("invalid GeneralizedTime length");
            }
            let year: i64 = digits[0..4]
                .parse()
                .map_err(|_| "invalid GeneralizedTime year")?;
            (year, &digits[4..])
        }
        _ => return Err("validity.notAfter is not UTCTime or GeneralizedTime"),
    };
    let month: i64 = rest[0..2].parse().map_err(|_| "invalid month")?;
    let day: i64 = rest[2..4].parse().map_err(|_| "invalid day")?;
    let hour: i64 = rest[4..6].parse().map_err(|_| "invalid hour")?;
    let minute: i64 = rest[6..8].parse().map_err(|_| "invalid minute")?;
    let second: i64 = rest[8..10].parse().map_err(|_| "invalid second")?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return Err("out-of-range ASN.1 timestamp component");
    }
    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{
        agent::{AgentHealth, AgentResult, InMemoryAgent},
        network::{EgressDescribe, NetworkAttachment, NetworkSession},
    };
    use crate::{
        CommandId, CommandInfo, CommandStatus, CommandWait, CreateCommandRequest,
        CreateSnapshotRequest, GuestSandboxNetworkRuntimeDiagnostics, ReadFileRequest,
        ReadFileResponse, SnapshotInfo, WriteFilesResponse,
    };
    use std::{
        any::Any,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n";

    #[derive(Default)]
    struct Recorder {
        inner: InMemoryAgent,
        trust: Mutex<Option<EgressTrustPaths>>,
        commands: AtomicUsize,
        fail_commands: AtomicBool,
        privileged: AtomicBool,
        fail_privileged: AtomicBool,
        privileged_paths: Mutex<Option<EgressTrustPaths>>,
        installed: Mutex<Vec<String>>,
    }

    macro_rules! delegate {
        ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
            $(fn $name(&self, $($arg: $ty),*) -> $ret {
                self.inner.$name($($arg),*)
            })*
        };
    }

    impl SandboxAgent for Recorder {
        delegate! {
            register(sandbox_id: SandboxId) -> SandboxResult<()>;
            unregister(sandbox_id: SandboxId) -> SandboxResult<()>;
            cancel_command(sandbox_id: SandboxId, command_id: CommandId, now_unix_ms: u64) -> AgentResult<CommandInfo>;
            write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> AgentResult<WriteFilesResponse>;
            read_file(sandbox_id: SandboxId, request: ReadFileRequest) -> AgentResult<ReadFileResponse>;
            create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest, now_unix_ms: u64) -> AgentResult<SnapshotInfo>;
            probe_health(sandbox_id: SandboxId) -> AgentHealth;
        }

        fn install_broker_trust(
            &self,
            _sandbox_id: SandboxId,
            certificate: String,
        ) -> AgentResult<Option<EgressTrustPaths>> {
            if !self.privileged.load(Ordering::SeqCst) {
                return Err(SandboxError::unsupported("broker_trust").into());
            }
            if self.fail_privileged.load(Ordering::SeqCst) {
                return Err(SandboxError::provider("trust installation failed").into());
            }
            self.installed.lock().unwrap().push(certificate);
            Ok(self.privileged_paths.lock().unwrap().clone())
        }

        fn create_command(
            &self,
            sandbox_id: SandboxId,
            request: CreateCommandRequest,
            now_unix_ms: u64,
        ) -> AgentResult<CommandInfo> {
            self.commands.fetch_add(1, Ordering::SeqCst);
            self.inner.create_command(sandbox_id, request, now_unix_ms)
        }

        fn get_command(
            &self,
            sandbox_id: SandboxId,
            command_id: CommandId,
            wait: CommandWait,
            now_unix_ms: u64,
        ) -> AgentResult<CommandInfo> {
            let mut info = self
                .inner
                .get_command(sandbox_id, command_id, wait, now_unix_ms)?;
            if self.fail_commands.load(Ordering::SeqCst) {
                info.status = CommandStatus::Exited;
                info.exit_code = Some(7);
            }
            Ok(info)
        }

        fn set_egress_trust(
            &self,
            _sandbox_id: SandboxId,
            paths: Option<EgressTrustPaths>,
        ) -> SandboxResult<()> {
            *self.trust.lock().unwrap() = paths;
            Ok(())
        }
    }

    #[derive(Debug)]
    struct FakeSession {
        sandbox_id: SandboxId,
        describe: Option<EgressDescribe>,
    }

    impl NetworkSession for FakeSession {
        fn sandbox_id(&self) -> SandboxId {
            self.sandbox_id
        }

        fn attachment(&self) -> &NetworkAttachment {
            &NetworkAttachment::SocketPair
        }

        fn runtime_diagnostics(&self) -> SandboxResult<GuestSandboxNetworkRuntimeDiagnostics> {
            Ok(GuestSandboxNetworkRuntimeDiagnostics {
                sandbox_id: self.sandbox_id,
                policy_revision: 0,
                backend_status: "ready".to_string(),
                log_path: None,
                last_error: None,
                policy_digest: None,
                intercepted_hosts: Vec::new(),
            })
        }

        fn describe(&self) -> SandboxResult<Option<EgressDescribe>> {
            Ok(self.describe.clone())
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    fn describe_with(requires_inspection: bool, pem: &str) -> EgressDescribe {
        EgressDescribe {
            egress_ca_pem: pem.to_string(),
            ca_spki_sha256: "spki".to_string(),
            requires_inspection,
        }
    }

    fn fixture() -> (Recorder, SandboxId) {
        let sandbox_id = SandboxId::new();
        let agent = Recorder::default();
        agent.inner.register(sandbox_id).unwrap();
        (agent, sandbox_id)
    }

    fn bootstrap(
        agent: &Recorder,
        sandbox_id: SandboxId,
        describe: Option<EgressDescribe>,
    ) -> SandboxResult<Option<EgressTrustPaths>> {
        let handle = NetworkHandle::new(Arc::new(FakeSession {
            sandbox_id,
            describe,
        }));
        bootstrap_egress_trust(agent, &handle, sandbox_id, 1_000)
    }

    #[test]
    fn installs_the_ca_and_registers_trust() {
        let (agent, sandbox_id) = fixture();
        let paths = bootstrap(&agent, sandbox_id, Some(describe_with(true, PEM)))
            .unwrap()
            .expect("trust paths");

        assert_eq!(paths.ca_path, CA_PATH);
        assert_eq!(paths.bundle_path.as_deref(), Some(BUNDLE_PATH));
        assert_eq!(*agent.trust.lock().unwrap(), Some(paths));
        assert_eq!(agent.commands.load(Ordering::SeqCst), 1);
        for path in [CA_PATH, ANCHOR_PATH] {
            let response = agent
                .inner
                .read_file(
                    sandbox_id,
                    ReadFileRequest {
                        path: path.to_string(),
                    },
                )
                .expect("guest CA file");
            assert_eq!(response.content, PEM.as_bytes());
        }
    }

    #[test]
    fn skips_install_when_inspection_is_inactive_or_unreported() {
        for describe in [Some(describe_with(false, "")), None] {
            let (agent, sandbox_id) = fixture();
            *agent.trust.lock().unwrap() = Some(EgressTrustPaths {
                ca_path: CA_PATH.to_string(),
                bundle_path: Some(BUNDLE_PATH.to_string()),
            });

            assert!(bootstrap(&agent, sandbox_id, describe).unwrap().is_none());
            assert!(agent.trust.lock().unwrap().is_none());
            assert_eq!(agent.commands.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn installs_privileged_trust_before_inspection_is_enabled() {
        let (agent, sandbox_id) = fixture();
        agent.privileged.store(true, Ordering::SeqCst);
        for requires_inspection in [false, true, false] {
            let paths = bootstrap(
                &agent,
                sandbox_id,
                Some(describe_with(requires_inspection, PEM)),
            )
            .unwrap()
            .expect("stable trust paths");
            assert_eq!(paths.ca_path, CA_PATH);
            assert_eq!(paths.bundle_path.as_deref(), Some(BUNDLE_PATH));
            assert_eq!(*agent.trust.lock().unwrap(), Some(paths));
        }
        assert_eq!(agent.installed.lock().unwrap().as_slice(), [PEM, PEM, PEM]);
        assert_eq!(agent.commands.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn preserves_guarded_ca_only_trust_paths_reported_by_guest() {
        let (agent, sandbox_id) = fixture();
        agent.privileged.store(true, Ordering::SeqCst);
        *agent.privileged_paths.lock().unwrap() = Some(EgressTrustPaths {
            ca_path: "/run/guest-sandbox/ca.pem".to_string(),
            bundle_path: None,
        });

        let paths = bootstrap(&agent, sandbox_id, Some(describe_with(true, PEM)))
            .unwrap()
            .expect("guarded trust paths");
        assert_eq!(paths.ca_path, "/run/guest-sandbox/ca.pem");
        assert_eq!(paths.bundle_path, None);
        assert_eq!(*agent.trust.lock().unwrap(), Some(paths));
    }

    #[test]
    fn privileged_install_failure_never_uses_the_sudo_fallback() {
        let (agent, sandbox_id) = fixture();
        agent.privileged.store(true, Ordering::SeqCst);
        agent.fail_privileged.store(true, Ordering::SeqCst);
        assert!(bootstrap(&agent, sandbox_id, Some(describe_with(false, PEM))).is_err());
        assert!(agent.trust.lock().unwrap().is_none());
        assert!(agent.installed.lock().unwrap().is_empty());
        assert_eq!(agent.commands.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn fails_closed_without_a_ca_or_a_working_command() {
        let (agent, sandbox_id) = fixture();
        let error = bootstrap(&agent, sandbox_id, Some(describe_with(true, "  "))).unwrap_err();
        assert!(
            error.to_string().contains("certificate authority"),
            "{error}"
        );
        assert!(agent.trust.lock().unwrap().is_none());

        let (agent, sandbox_id) = fixture();
        agent.fail_commands.store(true, Ordering::SeqCst);
        let error = bootstrap(&agent, sandbox_id, Some(describe_with(true, PEM))).unwrap_err();
        assert!(
            error.to_string().contains("egress_trust_bootstrap"),
            "{error}"
        );
        assert!(agent.trust.lock().unwrap().is_none());
    }
}
