//! V2-M1 crash-safe replay/trust checkpoint persistence.
//!
//! Checkpoints are append-only committed files. A new checkpoint is first written
//! to a private same-directory pending file, flushed, and fsynced. It is then
//! published under the sequenced final name with a no-clobber atomic hard link,
//! followed by a directory fsync. Pending/incomplete names are never considered
//! committed checkpoints. Loading rejects symlinks, oversized files, weak Unix
//! permissions, malformed state, and unsupported schema versions instead of
//! silently falling back from a malformed committed checkpoint.

use crate::v2_execution_safety::{
    AgentTerminalEvidence, AuthoritativeOperationController, AuthoritativeSafetySnapshot,
    BackendExecutionReceipt, MAX_AGENT_TERMINAL_EVIDENCE_ENTRIES,
    validate_backend_execution_receipt_journal,
};
use crate::v2_m0::{DeviceRegistry, DeviceRegistrySnapshot, GrantLedger, GrantLedgerSnapshot};
use crate::v2_m0_execution::{AdmissionLimits, AgentExecutionGate, AgentExecutionSnapshot};
use crate::v2_m0_trust::TrustedHubIdentity;
use crate::v2_observability::SafeErrorCode;
use ed25519_dalek::VerifyingKey;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const LEGACY_M1_STATE_SCHEMA_VERSION: u16 = 5;
pub const M1_STATE_SCHEMA_VERSION: u16 = 6;
pub const HUB_M1_STATE_SCHEMA_VERSION: u16 = 7;
pub const HUB_PERSISTENCE_FENCE_SCHEMA_VERSION: u16 = 1;
const BACKEND_RECEIPT_M1_STATE_SCHEMA_VERSION: u16 = 6;
pub const MAX_CHECKPOINT_BYTES: u64 = 1024 * 1024;
pub const MAX_RETAINED_CHECKPOINTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPersistentState {
    pub schema_version: u16,
    pub device_id: String,
    pub trusted_hub_public_key: [u8; 32],
    pub trusted_hub_epoch: u64,
    pub grant_ledger: GrantLedgerSnapshot,
    pub execution: AgentExecutionSnapshot,
    #[serde(default)]
    pub terminal_evidence: Vec<AgentTerminalEvidence>,
    #[serde(default)]
    pub backend_execution_receipts: Vec<BackendExecutionReceipt>,
    #[serde(default)]
    pub managed_job_fail_closed: bool,
}

pub struct RestoredAgentRuntimeSafety {
    pub device_id: String,
    pub trusted_hub: TrustedHubIdentity,
    pub grant_ledger: GrantLedger,
    pub execution: AgentExecutionGate,
    pub terminal_evidence: Vec<AgentTerminalEvidence>,
    pub backend_execution_receipts: Vec<BackendExecutionReceipt>,
    pub managed_job_fail_closed: bool,
}

impl AgentPersistentState {
    pub fn capture(
        device_id: impl Into<String>,
        trusted_hub: &TrustedHubIdentity,
        grant_ledger: &GrantLedger,
        execution: &AgentExecutionGate,
    ) -> Result<Self, PersistenceError> {
        Self::capture_with_terminal_evidence(device_id, trusted_hub, grant_ledger, execution, &[])
    }

    pub fn capture_with_terminal_evidence(
        device_id: impl Into<String>,
        trusted_hub: &TrustedHubIdentity,
        grant_ledger: &GrantLedger,
        execution: &AgentExecutionGate,
        terminal_evidence: &[AgentTerminalEvidence],
    ) -> Result<Self, PersistenceError> {
        Self::capture_with_runtime_safety(
            device_id,
            trusted_hub,
            grant_ledger,
            execution,
            terminal_evidence,
            false,
        )
    }

    pub fn capture_with_runtime_safety(
        device_id: impl Into<String>,
        trusted_hub: &TrustedHubIdentity,
        grant_ledger: &GrantLedger,
        execution: &AgentExecutionGate,
        terminal_evidence: &[AgentTerminalEvidence],
        managed_job_fail_closed: bool,
    ) -> Result<Self, PersistenceError> {
        Self::capture_with_runtime_evidence(
            device_id,
            trusted_hub,
            grant_ledger,
            execution,
            terminal_evidence,
            &[],
            managed_job_fail_closed,
        )
    }

    pub fn capture_with_runtime_evidence(
        device_id: impl Into<String>,
        trusted_hub: &TrustedHubIdentity,
        grant_ledger: &GrantLedger,
        execution: &AgentExecutionGate,
        terminal_evidence: &[AgentTerminalEvidence],
        backend_execution_receipts: &[BackendExecutionReceipt],
        managed_job_fail_closed: bool,
    ) -> Result<Self, PersistenceError> {
        let device_id = device_id.into();
        if device_id.trim().is_empty()
            || terminal_evidence.len() > MAX_AGENT_TERMINAL_EVIDENCE_ENTRIES
            || terminal_evidence
                .iter()
                .any(|entry| entry.validate().is_err())
            || validate_backend_execution_receipt_journal(backend_execution_receipts).is_err()
            || backend_execution_receipts.iter().any(|receipt| {
                !terminal_evidence
                    .iter()
                    .any(|terminal| terminal == &receipt.as_terminal_evidence())
            })
        {
            return Err(PersistenceError::InvalidState);
        }
        Ok(Self {
            schema_version: M1_STATE_SCHEMA_VERSION,
            device_id,
            trusted_hub_public_key: trusted_hub.verifier().to_bytes(),
            trusted_hub_epoch: trusted_hub.epoch(),
            grant_ledger: grant_ledger.snapshot(),
            execution: execution.snapshot_for_restart(),
            terminal_evidence: terminal_evidence.to_vec(),
            backend_execution_receipts: backend_execution_receipts.to_vec(),
            managed_job_fail_closed,
        })
    }

    pub fn restore(
        self,
    ) -> Result<(String, TrustedHubIdentity, GrantLedger, AgentExecutionGate), PersistenceError>
    {
        let (device_id, trusted_hub, grant_ledger, execution, _) =
            self.restore_with_terminal_evidence()?;
        Ok((device_id, trusted_hub, grant_ledger, execution))
    }

    pub fn restore_with_terminal_evidence(
        self,
    ) -> Result<
        (
            String,
            TrustedHubIdentity,
            GrantLedger,
            AgentExecutionGate,
            Vec<AgentTerminalEvidence>,
        ),
        PersistenceError,
    > {
        let restored = self.restore_with_runtime_safety()?;
        Ok((
            restored.device_id,
            restored.trusted_hub,
            restored.grant_ledger,
            restored.execution,
            restored.terminal_evidence,
        ))
    }

    pub fn restore_with_runtime_safety(
        self,
    ) -> Result<RestoredAgentRuntimeSafety, PersistenceError> {
        let persisted_schema_version = self.schema_version;
        validate_state_schema(persisted_schema_version)?;
        if self.device_id.trim().is_empty()
            || self.terminal_evidence.len() > MAX_AGENT_TERMINAL_EVIDENCE_ENTRIES
            || self
                .terminal_evidence
                .iter()
                .any(|entry| entry.validate().is_err())
            || (persisted_schema_version < BACKEND_RECEIPT_M1_STATE_SCHEMA_VERSION
                && !self.backend_execution_receipts.is_empty())
            || validate_backend_execution_receipt_journal(&self.backend_execution_receipts).is_err()
            || self.backend_execution_receipts.iter().any(|receipt| {
                !self
                    .terminal_evidence
                    .iter()
                    .any(|terminal| terminal == &receipt.as_terminal_evidence())
            })
        {
            return Err(PersistenceError::InvalidState);
        }
        let hub_key = VerifyingKey::from_bytes(&self.trusted_hub_public_key)
            .map_err(|_| PersistenceError::InvalidState)?;
        let trusted_hub =
            TrustedHubIdentity::from_verifier_and_epoch(hub_key, self.trusted_hub_epoch);
        let grant_ledger = GrantLedger::from_persisted_snapshot(self.grant_ledger)
            .map_err(PersistenceError::Control)?;
        let execution = AgentExecutionGate::restore_after_restart(self.execution)
            .map_err(PersistenceError::Execution)?;
        Ok(RestoredAgentRuntimeSafety {
            device_id: self.device_id,
            trusted_hub,
            grant_ledger,
            execution,
            terminal_evidence: self.terminal_evidence,
            backend_execution_receipts: self.backend_execution_receipts,
            managed_job_fail_closed: self.managed_job_fail_closed,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubPersistenceFenceSnapshot {
    pub schema_version: u16,
    pub revision: u64,
    pub writer_epoch: u64,
}

impl HubPersistenceFenceSnapshot {
    pub fn validate(&self) -> Result<(), PersistenceError> {
        if self.schema_version != HUB_PERSISTENCE_FENCE_SCHEMA_VERSION
            || self.revision == 0
            || self.writer_epoch == 0
        {
            return Err(PersistenceError::InvalidState);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubPersistentState {
    pub schema_version: u16,
    pub registry: DeviceRegistrySnapshot,
    pub execution: AuthoritativeSafetySnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_fence: Option<HubPersistenceFenceSnapshot>,
}

impl HubPersistentState {
    pub fn capture(
        registry: &DeviceRegistry,
        execution: &AuthoritativeOperationController,
    ) -> Self {
        Self {
            schema_version: HUB_M1_STATE_SCHEMA_VERSION,
            registry: registry.snapshot(),
            execution: execution.snapshot_for_restart(),
            durable_fence: None,
        }
    }

    pub fn restore(
        self,
        limits: AdmissionLimits,
    ) -> Result<(DeviceRegistry, AuthoritativeOperationController), PersistenceError> {
        validate_hub_state_schema(self.schema_version)?;
        if let Some(fence) = self.durable_fence {
            fence.validate()?;
        }
        let mut registry = DeviceRegistry::from_persisted_snapshot(self.registry)
            .map_err(PersistenceError::Control)?;
        // A Hub process restart destroys every live transport session. Persisted
        // capability advertisements remain useful as history, but must not make
        // the device appear online until a fresh authenticated Agent reconnects.
        registry.mark_all_offline();
        let execution =
            AuthoritativeOperationController::restore_after_restart(limits, self.execution)
                .map_err(PersistenceError::Execution)?;
        let registry_snapshot = registry.snapshot();
        if execution.retirements().iter().any(|retirement| {
            registry_snapshot
                .devices
                .iter()
                .find(|device| device.device_id == retirement.operation.device_id)
                .is_none_or(|device| {
                    device.generation < retirement.authorized_device_generation
                        || retirement.authorized_device_generation
                            <= retirement.operation.device_generation
                })
        }) {
            return Err(PersistenceError::InvalidState);
        }
        Ok((registry, execution))
    }
}

#[derive(Debug, Clone)]
pub struct CheckpointStore {
    directory: PathBuf,
    prefix: String,
}

/// One bounded, process-owned reserve for Agent terminal checkpoint publication.
/// On supported Unix platforms the allocated file is unlinked before allocation,
/// so process exit reclaims it and no allocated reserve survives a crash.
/// This is best-effort capacity, never a guarantee of successful publication.
pub struct TerminalEvidenceReserve {
    file: std::sync::Mutex<Option<File>>,
    last_rearm_attempt: std::sync::Mutex<std::time::Instant>,
    rearm_in_progress: std::sync::atomic::AtomicBool,
}

impl TerminalEvidenceReserve {
    pub fn new(store: &CheckpointStore) -> Self {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let file = match store.allocate_terminal_reserve() {
            Ok(file) => file,
            Err(error) => {
                tracing::warn!(
                    error_code = error.safe_error_code(),
                    "terminal evidence reserve unavailable"
                );
                None
            }
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let file = {
            let _ = store;
            None
        };
        tracing::info!(
            event = "v2_terminal_evidence_reserve",
            outcome = if file.is_some() {
                "ready"
            } else {
                "unavailable"
            },
            "terminal evidence reserve startup"
        );
        Self {
            file: std::sync::Mutex::new(file),
            last_rearm_attempt: std::sync::Mutex::new(std::time::Instant::now()),
            rearm_in_progress: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Schedule at most one allocation attempt per minute, and only when
    /// no reserve exists. Allocation runs outside the terminal save lock.
    /// Lack of a reserve is never permission to skip a durable checkpoint.
    pub fn claim_rearm_attempt(&self, now: std::time::Instant) -> bool {
        if !cfg!(any(target_os = "macos", target_os = "linux")) {
            return false;
        }
        let Ok(file) = self.file.try_lock() else {
            return false;
        };
        if file.is_some() {
            return false;
        }
        let Ok(mut last) = self.last_rearm_attempt.try_lock() else {
            return false;
        };
        if now.saturating_duration_since(*last) < std::time::Duration::from_secs(60) {
            return false;
        }
        if self
            .rearm_in_progress
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return false;
        }
        *last = now;
        true
    }

    /// Called by a bounded, idle-session worker only after claiming an attempt.
    pub fn rearm(&self, store: &CheckpointStore) {
        struct Reset<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        let _reset = Reset(&self.rearm_in_progress);

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        match store.allocate_terminal_reserve() {
            Ok(Some(file)) => {
                if let Ok(mut slot) = self.file.lock() {
                    if slot.is_none() {
                        *slot = Some(file);
                        tracing::info!(
                            event = "v2_terminal_evidence_reserve",
                            outcome = "rearmed",
                            "terminal evidence reserve restored"
                        );
                    }
                }
            }
            Ok(None) => tracing::warn!(
                event = "v2_terminal_evidence_reserve",
                outcome = "unavailable",
                "terminal evidence reserve remains unavailable"
            ),
            Err(error) => tracing::warn!(
                event = "v2_terminal_evidence_reserve",
                outcome = "unavailable",
                error_code = error.safe_error_code(),
                "terminal evidence reserve rearm failed"
            ),
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let _ = store;
    }

    /// Retry exactly the same persistence operation once, only for a proven
    /// pre-publication storage-full error. Never retry a dispatched command.
    pub fn persist<T>(
        &self,
        mut save: impl FnMut() -> Result<T, PersistenceError>,
    ) -> Result<T, PersistenceError> {
        match save() {
            Err(error) if matches!(&error, PersistenceError::Io(io) if io.kind() == std::io::ErrorKind::StorageFull) =>
            {
                let released = self.file.lock().ok().and_then(|mut slot| slot.take());
                if let Some(file) = released {
                    drop(file);
                    tracing::warn!(
                        event = "v2_terminal_evidence_reserve",
                        outcome = "consumed",
                        "terminal evidence reserve released; retrying checkpoint publication once"
                    );
                    save()
                } else {
                    Err(error)
                }
            }
            result => result,
        }
    }
}

impl CheckpointStore {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn allocate_terminal_reserve(&self) -> Result<Option<File>, PersistenceError> {
        use fs2::FileExt;
        const RESERVE_BYTES: u64 = 8 * MAX_CHECKPOINT_BYTES;
        const MIN_AVAILABLE_BYTES: u64 = 64 * MAX_CHECKPOINT_BYTES;
        self.ensure_directory()?;
        if fs2::available_space(&self.directory).map_err(PersistenceError::Io)?
            < MIN_AVAILABLE_BYTES
        {
            tracing::warn!(
                "terminal evidence reserve not allocated under existing storage pressure"
            );
            return Ok(None);
        }
        let (path, mut file) = self.create_pending_checkpoint()?;
        // Unlink the empty inode before allocating. No persistent reserve name,
        // no opportunity for a later process to delete a previous reserve.
        fs::remove_file(path).map_err(PersistenceError::Io)?;
        // APFS does not necessarily account preallocated sparse extents on an
        // unlinked inode. Write bounded non-secret, non-compressible bytes and
        // verify actual allocated blocks, rather than trusting logical length.
        let mut block = vec![0_u8; 64 * 1024];
        for _ in 0..(RESERVE_BYTES / block.len() as u64) {
            OsRng.fill_bytes(&mut block);
            file.write_all(&block).map_err(PersistenceError::Io)?;
        }
        file.sync_all().map_err(PersistenceError::Io)?;
        if FileExt::allocated_size(&file).map_err(PersistenceError::Io)? < RESERVE_BYTES {
            tracing::warn!("terminal evidence reserve allocation not verified");
            return Ok(None);
        }
        Ok(Some(file))
    }

    pub fn new(
        directory: impl Into<PathBuf>,
        prefix: impl Into<String>,
    ) -> Result<Self, PersistenceError> {
        let directory = directory.into();
        let prefix = prefix.into();
        if prefix.is_empty()
            || !prefix.chars().all(|character| {
                character.is_ascii_alphanumeric() || character == '-' || character == '_'
            })
        {
            return Err(PersistenceError::InvalidPrefix);
        }
        Ok(Self { directory, prefix })
    }

    pub fn save<T: Serialize>(&self, value: &T) -> Result<PathBuf, PersistenceError> {
        self.save_with_size(value).map(|(path, _)| path)
    }

    /// Save a checkpoint and return the exact serialized byte count that passed
    /// the checkpoint size gate. Hub runtime uses this to request a clean Agent
    /// generation rollover before sustained same-generation history approaches
    /// `MAX_CHECKPOINT_BYTES`; callers that do not need the size keep using
    /// `save`.
    pub fn save_with_size<T: Serialize>(
        &self,
        value: &T,
    ) -> Result<(PathBuf, usize), PersistenceError> {
        self.save_with_size_inner(value, |_| Ok(()))
    }

    fn save_with_size_inner<T, F>(
        &self,
        value: &T,
        after_pending_create: F,
    ) -> Result<(PathBuf, usize), PersistenceError>
    where
        T: Serialize,
        F: FnOnce(&Path) -> std::io::Result<()>,
    {
        self.ensure_directory()?;
        let payload = serde_json::to_vec(value).map_err(PersistenceError::Serialization)?;
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > MAX_CHECKPOINT_BYTES {
            return Err(PersistenceError::CheckpointTooLarge);
        }
        let payload_len = payload.len();

        let (pending_path, mut file) = self.create_pending_checkpoint()?;
        let pending_write = (|| -> std::io::Result<()> {
            after_pending_create(&pending_path)?;
            file.write_all(&payload)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(error) = pending_write {
            let _ = fs::remove_file(&pending_path);
            return Err(PersistenceError::Io(error));
        }

        let mut sequence = match self.next_sequence() {
            Ok(sequence) => sequence,
            Err(error) => {
                let _ = fs::remove_file(&pending_path);
                return Err(error);
            }
        };
        for _ in 0..8 {
            let path = self.checkpoint_path(sequence);
            match fs::hard_link(&pending_path, &path) {
                Ok(()) => {
                    // The final name now refers to the already-complete, fsynced
                    // inode. Persist publication before any cleanup can happen.
                    if sync_directory(&self.directory).is_err() {
                        let _ = fs::remove_file(&pending_path);
                        return Err(PersistenceError::PublicationUncertain);
                    }

                    // The final link is already committed. Pending-file cleanup is
                    // best-effort because reporting a failure after commit would
                    // falsely tell the caller that the durable checkpoint failed.
                    if fs::remove_file(&pending_path).is_ok() {
                        let _ = sync_directory(&self.directory);
                    }
                    if let Err(error) = self.prune_old_checkpoints(MAX_RETAINED_CHECKPOINTS) {
                        tracing::warn!(
                            error_code = error.safe_error_code(),
                            "checkpoint committed; retention cleanup failed"
                        );
                    }
                    return Ok((path, payload_len));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    sequence = sequence.saturating_add(1);
                }
                Err(error) => {
                    let _ = fs::remove_file(&pending_path);
                    return Err(PersistenceError::Io(error));
                }
            }
        }
        let _ = fs::remove_file(&pending_path);
        Err(PersistenceError::SequenceContention)
    }

    fn create_pending_checkpoint(&self) -> Result<(PathBuf, File), PersistenceError> {
        let mut random = [0_u8; 16];
        for _ in 0..8 {
            OsRng.fill_bytes(&mut random);
            let nonce = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let path = self
                .directory
                .join(format!(".{}.pending-{nonce}.tmp", self.prefix));
            match secure_create_new(&path) {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(PersistenceError::Io(error)),
            }
        }
        Err(PersistenceError::SequenceContention)
    }

    pub fn load_latest<T: DeserializeOwned>(&self) -> Result<T, PersistenceError> {
        self.load_latest_with_sequence().map(|(_, value)| value)
    }

    /// Load the exact latest committed checkpoint together with its monotonic
    /// append sequence. Pending/incomplete candidates are never visible here.
    pub fn load_latest_with_sequence<T: DeserializeOwned>(
        &self,
    ) -> Result<(u64, T), PersistenceError> {
        self.ensure_directory()?;
        let sequence = self
            .latest_sequence()?
            .ok_or(PersistenceError::NoCheckpoint)?;
        let path = self.checkpoint_path(sequence);
        Ok((sequence, read_secure_json(&path)?))
    }

    /// Publish exactly one next checkpoint iff the caller's expected latest
    /// sequence is still current. This is the local CheckpointStore CAS primitive
    /// used by the provider-neutral Hub writer fence.
    pub fn save_if_latest_sequence_with_size<T: Serialize>(
        &self,
        expected_latest: Option<u64>,
        value: &T,
    ) -> Result<(PathBuf, usize), PersistenceError> {
        self.ensure_directory()?;
        if self.latest_sequence()? != expected_latest {
            return Err(PersistenceError::ConditionalConflict);
        }

        let sequence = expected_latest
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(PersistenceError::SequenceContention)?;
        let payload = serde_json::to_vec(value).map_err(PersistenceError::Serialization)?;
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > MAX_CHECKPOINT_BYTES {
            return Err(PersistenceError::CheckpointTooLarge);
        }
        let payload_len = payload.len();

        let (pending_path, mut file) = self.create_pending_checkpoint()?;
        let pending_write = (|| -> std::io::Result<()> {
            file.write_all(&payload)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(error) = pending_write {
            let _ = fs::remove_file(&pending_path);
            return Err(PersistenceError::Io(error));
        }

        let path = self.checkpoint_path(sequence);
        match fs::hard_link(&pending_path, &path) {
            Ok(()) => {
                // The final name is now visible. Failure to fsync the directory
                // means publication may or may not survive a crash, so callers
                // must not treat this as a proven pre-commit failure.
                if sync_directory(&self.directory).is_err() {
                    let _ = fs::remove_file(&pending_path);
                    return Err(PersistenceError::PublicationUncertain);
                }
                if fs::remove_file(&pending_path).is_ok() {
                    let _ = sync_directory(&self.directory);
                }
                // Retention cleanup happens strictly after durable publication and
                // cannot retroactively make the authoritative commit fail.
                let _ = self.prune_old_checkpoints(MAX_RETAINED_CHECKPOINTS);
                Ok((path, payload_len))
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&pending_path);
                Err(PersistenceError::ConditionalConflict)
            }
            Err(error) => {
                let _ = fs::remove_file(&pending_path);
                Err(PersistenceError::Io(error))
            }
        }
    }

    fn ensure_directory(&self) -> Result<(), PersistenceError> {
        if !self.directory.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(&self.directory)
                .map_err(PersistenceError::Io)?;
        }
        let metadata = fs::symlink_metadata(&self.directory).map_err(PersistenceError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(PersistenceError::UnsafePath);
        }
        #[cfg(unix)]
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(PersistenceError::UnsafePermissions);
        }
        Ok(())
    }

    fn next_sequence(&self) -> Result<u64, PersistenceError> {
        Ok(self
            .latest_sequence()?
            .map_or(1, |sequence| sequence.saturating_add(1)))
    }

    fn latest_sequence(&self) -> Result<Option<u64>, PersistenceError> {
        let mut latest = None;
        for entry in fs::read_dir(&self.directory).map_err(PersistenceError::Io)? {
            let entry = entry.map_err(PersistenceError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(sequence) = parse_checkpoint_name(&self.prefix, name) else {
                continue;
            };
            latest = Some(latest.map_or(sequence, |current: u64| current.max(sequence)));
        }
        Ok(latest)
    }

    fn checkpoint_path(&self, sequence: u64) -> PathBuf {
        self.directory
            .join(format!("{}-{sequence:020}.json", self.prefix))
    }

    fn prune_old_checkpoints(&self, retain: usize) -> Result<(), PersistenceError> {
        if retain == 0 {
            return Err(PersistenceError::InvalidRetention);
        }
        let mut checkpoints = Vec::new();
        for entry in fs::read_dir(&self.directory).map_err(PersistenceError::Io)? {
            let entry = entry.map_err(PersistenceError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(sequence) = parse_checkpoint_name(&self.prefix, name) else {
                continue;
            };
            checkpoints.push((sequence, entry.path()));
        }
        checkpoints.sort_by_key(|(sequence, _)| *sequence);
        let remove_count = checkpoints.len().saturating_sub(retain);
        for (_, path) in checkpoints.into_iter().take(remove_count) {
            let metadata = fs::symlink_metadata(&path).map_err(PersistenceError::Io)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PersistenceError::UnsafePath);
            }
            fs::remove_file(path).map_err(PersistenceError::Io)?;
        }
        if remove_count > 0 {
            sync_directory(&self.directory)?;
        }
        Ok(())
    }
}

fn parse_checkpoint_name(prefix: &str, name: &str) -> Option<u64> {
    let number = name
        .strip_prefix(prefix)?
        .strip_prefix('-')?
        .strip_suffix(".json")?;
    if number.len() != 20 || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

fn secure_create_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

fn read_secure_json<T: DeserializeOwned>(path: &Path) -> Result<T, PersistenceError> {
    let metadata = fs::symlink_metadata(path).map_err(PersistenceError::Io)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PersistenceError::UnsafePath);
    }
    if metadata.len() > MAX_CHECKPOINT_BYTES {
        return Err(PersistenceError::CheckpointTooLarge);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(PersistenceError::UnsafePermissions);
    }
    let file = File::open(path).map_err(PersistenceError::Io)?;
    let mut payload = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut payload)
        .map_err(PersistenceError::Io)?;
    if u64::try_from(payload.len()).unwrap_or(u64::MAX) > MAX_CHECKPOINT_BYTES {
        return Err(PersistenceError::CheckpointTooLarge);
    }
    serde_json::from_slice(&payload).map_err(PersistenceError::Serialization)
}

fn sync_directory(directory: &Path) -> Result<(), PersistenceError> {
    #[cfg(unix)]
    {
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(PersistenceError::Io)?;
    }
    Ok(())
}

fn validate_state_schema(got: u16) -> Result<(), PersistenceError> {
    if matches!(
        got,
        LEGACY_M1_STATE_SCHEMA_VERSION | M1_STATE_SCHEMA_VERSION
    ) {
        Ok(())
    } else {
        Err(PersistenceError::UnsupportedSchema { got })
    }
}

fn validate_hub_state_schema(got: u16) -> Result<(), PersistenceError> {
    if matches!(
        got,
        LEGACY_M1_STATE_SCHEMA_VERSION | M1_STATE_SCHEMA_VERSION | HUB_M1_STATE_SCHEMA_VERSION
    ) {
        Ok(())
    } else {
        Err(PersistenceError::UnsupportedSchema { got })
    }
}

pub enum PersistenceError {
    Io(std::io::Error),
    Serialization(serde_json::Error),
    Control(crate::v2_m0::ControlError),
    Execution(crate::v2_m0_execution::ExecutionError),
    UnsupportedSchema { got: u16 },
    InvalidPrefix,
    UnsafePath,
    UnsafePermissions,
    CheckpointTooLarge,
    NoCheckpoint,
    SequenceContention,
    ConditionalConflict,
    PublicationUncertain,
    InvalidRetention,
    InvalidState,
}

impl PersistenceError {
    pub fn io_class(&self) -> &'static str {
        match self {
            Self::Io(error) => bounded_io_class(error.kind()),
            _ => "not_applicable",
        }
    }

    pub fn is_resource_exhaustion(&self) -> bool {
        matches!(
            self,
            Self::Io(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::StorageFull | std::io::ErrorKind::OutOfMemory
                )
        )
    }
}

fn bounded_io_class(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::AlreadyExists => "already_exists",
        std::io::ErrorKind::WouldBlock => "would_block",
        std::io::ErrorKind::InvalidInput => "invalid_input",
        std::io::ErrorKind::InvalidData => "invalid_data",
        std::io::ErrorKind::TimedOut => "timed_out",
        std::io::ErrorKind::Interrupted => "interrupted",
        std::io::ErrorKind::WriteZero => "write_zero",
        std::io::ErrorKind::UnexpectedEof => "unexpected_eof",
        std::io::ErrorKind::OutOfMemory => "out_of_memory",
        std::io::ErrorKind::StorageFull => "storage_full",
        _ => "other",
    }
}

impl SafeErrorCode for PersistenceError {
    fn safe_error_code(&self) -> &'static str {
        match self {
            Self::Io(_) if self.is_resource_exhaustion() => "persistence_resource_exhausted",
            Self::Io(_) => "persistence_io",
            Self::Serialization(_) => "persistence_serialization",
            Self::Control(_) => "persistence_control_state",
            Self::Execution(_) => "persistence_execution_state",
            Self::UnsupportedSchema { .. } => "persistence_unsupported_schema",
            Self::InvalidPrefix => "persistence_invalid_prefix",
            Self::UnsafePath => "persistence_unsafe_path",
            Self::UnsafePermissions => "persistence_unsafe_permissions",
            Self::CheckpointTooLarge => "persistence_checkpoint_too_large",
            Self::NoCheckpoint => "persistence_no_checkpoint",
            Self::SequenceContention => "persistence_sequence_contention",
            Self::ConditionalConflict => "persistence_conditional_conflict",
            Self::PublicationUncertain => "persistence_publication_uncertain",
            Self::InvalidRetention => "persistence_invalid_retention",
            Self::InvalidState => "persistence_invalid_state",
        }
    }
}

impl fmt::Debug for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.safe_error_code())
    }
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.safe_error_code())
    }
}

impl std::error::Error for PersistenceError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_execution_safety::{ExecutionEvidence, IndeterminateReason, OperationOwner};
    use crate::v2_m0::{
        CapabilityAdvertisement, CapabilityClass, DeviceCapability, DeviceIdentity, GrantAuthority,
    };
    use crate::v2_m0_execution::{AdmissionDecision, IndeterminateResolution, OperationRef};
    use crate::v2_m0_transport::HubIdentity;
    use rand::{RngCore, rngs::OsRng};
    use std::{
        collections::HashSet,
        sync::{Arc, Barrier},
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temp_directory(name: &str) -> PathBuf {
        let mut random = [0_u8; 8];
        OsRng.fill_bytes(&mut random);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "cumg-{name}-{stamp}-{}",
            u64::from_le_bytes(random)
        ))
    }

    fn enrolled_registry() -> (DeviceRegistry, DeviceIdentity, String) {
        let identity = DeviceIdentity::generate();
        let challenge = DeviceRegistry::enrollment_challenge();
        let proof = identity.enrollment_proof(&challenge);
        let mut registry = DeviceRegistry::default();
        let device_id = registry
            .enroll(&identity.public_key(), &challenge, &proof)
            .unwrap();
        (registry, identity, device_id)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn terminal_reserve_retries_storage_full_once_without_replaying_operation() {
        let directory = temp_directory("terminal-reserve");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        let reserve = TerminalEvidenceReserve::new(&store);
        assert!(
            reserve.file.lock().unwrap().is_some(),
            "test filesystem must support real reserve allocation"
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        store.save(&serde_json::json!({"version": 1})).unwrap();
        let mut attempts = 0;
        let value = serde_json::json!({"version": 2});
        reserve
            .persist(|| {
                attempts += 1;
                if attempts == 1 {
                    store
                        .save_with_size_inner(&value, |_| {
                            Err(std::io::ErrorKind::StorageFull.into())
                        })
                        .map(|(path, _)| path)
                } else {
                    store.save(&value)
                }
            })
            .unwrap();
        assert_eq!(attempts, 2);
        assert!(reserve.file.lock().unwrap().is_none());
        assert_eq!(store.load_latest::<serde_json::Value>().unwrap(), value);
        attempts = 0;
        let result: Result<(), _> = reserve.persist(|| {
            attempts += 1;
            Err(PersistenceError::Io(std::io::ErrorKind::StorageFull.into()))
        });
        assert!(result.is_err());
        assert_eq!(attempts, 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn terminal_reserve_rearm_is_rate_limited_and_never_duplicates_capacity() {
        let directory = temp_directory("terminal-reserve-rearm");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        let reserve = TerminalEvidenceReserve::new(&store);
        let now = std::time::Instant::now();
        assert!(reserve.file.lock().unwrap().is_some());
        assert!(!reserve.claim_rearm_attempt(now + std::time::Duration::from_secs(120)));
        let mut attempts = 0;
        reserve
            .persist(|| {
                attempts += 1;
                if attempts == 1 {
                    Err(PersistenceError::Io(std::io::ErrorKind::StorageFull.into()))
                } else {
                    Ok(())
                }
            })
            .unwrap();
        assert!(!reserve.claim_rearm_attempt(now));
        let later = now + std::time::Duration::from_secs(61);
        assert!(reserve.claim_rearm_attempt(later));
        assert!(!reserve.claim_rearm_attempt(later));
        assert!(!reserve.claim_rearm_attempt(later + std::time::Duration::from_secs(120)));
        reserve.rearm(&store);
        assert!(reserve.file.lock().unwrap().is_some());
        assert!(!reserve.claim_rearm_attempt(later + std::time::Duration::from_secs(61)));
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn terminal_reserve_never_retries_uncertain_publication_or_other_errors() {
        let directory = temp_directory("terminal-reserve-uncertain");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        let reserve = TerminalEvidenceReserve::new(&store);
        assert!(reserve.file.lock().unwrap().is_some());
        let mut attempts = 0;
        let result: Result<(), _> = reserve.persist(|| {
            attempts += 1;
            Err(PersistenceError::PublicationUncertain)
        });
        assert!(matches!(
            result,
            Err(PersistenceError::PublicationUncertain)
        ));
        assert_eq!(attempts, 1);
        assert!(reserve.file.lock().unwrap().is_some());
        let result: Result<(), _> = reserve.persist(|| {
            attempts += 1;
            Err(PersistenceError::Io(
                std::io::ErrorKind::PermissionDenied.into(),
            ))
        });
        assert!(result.is_err());
        assert_eq!(attempts, 2);
        assert!(reserve.file.lock().unwrap().is_some());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn checkpoint_store_round_trips_latest_append_only_state() {
        let directory = temp_directory("checkpoint");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        store.save(&serde_json::json!({"version": 1})).unwrap();
        store.save(&serde_json::json!({"version": 2})).unwrap();
        let latest: serde_json::Value = store.load_latest().unwrap();
        assert_eq!(latest["version"], 2);
        let count = fs::read_dir(&directory).unwrap().count();
        assert_eq!(count, 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn failed_pending_write_never_supersedes_last_committed_checkpoint() {
        let directory = temp_directory("checkpoint-atomic-failure");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        store.save(&serde_json::json!({"version": 1})).unwrap();

        let result =
            store.save_with_size_inner(&serde_json::json!({"version": 2}), |pending_path| {
                assert_eq!(
                    parse_checkpoint_name(
                        "hub",
                        pending_path.file_name().unwrap().to_str().unwrap()
                    ),
                    None
                );
                #[cfg(unix)]
                {
                    let mode = fs::metadata(pending_path)?.permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600);
                }
                Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
            });
        assert!(matches!(result, Err(PersistenceError::Io(_))));

        // Reconstruct the store to model restart. The failed candidate never
        // acquired a sequenced final name, so the prior committed state remains
        // authoritative rather than falling back from a malformed latest file.
        let restarted = CheckpointStore::new(&directory, "hub").unwrap();
        let latest: serde_json::Value = restarted.load_latest().unwrap();
        assert_eq!(latest["version"], 1);
        assert_eq!(restarted.latest_sequence().unwrap(), Some(1));
        assert_eq!(
            fs::read_dir(&directory)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .and_then(|name| parse_checkpoint_name("hub", name))
                        .is_some()
                })
                .count(),
            1
        );
        assert_eq!(
            fs::read_dir(&directory).unwrap().count(),
            1,
            "failed save should remove its own pending file when cleanup is possible"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn incomplete_pending_artifact_is_ignored_and_does_not_block_future_commit() {
        let directory = temp_directory("checkpoint-stale-pending");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        store.save(&serde_json::json!({"version": 1})).unwrap();

        let pending_path = directory.join(".hub.pending-crash-leftover.tmp");
        let mut pending = secure_create_new(&pending_path).unwrap();
        pending.write_all(br#"{"version":"#).unwrap();
        pending.flush().unwrap();
        drop(pending);
        assert_eq!(
            parse_checkpoint_name("hub", pending_path.file_name().unwrap().to_str().unwrap()),
            None
        );

        let restarted = CheckpointStore::new(&directory, "hub").unwrap();
        let latest: serde_json::Value = restarted.load_latest().unwrap();
        assert_eq!(latest["version"], 1);
        restarted.save(&serde_json::json!({"version": 2})).unwrap();
        let latest: serde_json::Value = restarted.load_latest().unwrap();
        assert_eq!(latest["version"], 2);
        assert_eq!(restarted.latest_sequence().unwrap(), Some(2));
        assert!(
            pending_path.exists(),
            "foreign crash-leftover pending file should be ignored, not raced by cleanup"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn concurrent_atomic_publication_never_clobbers_an_existing_sequence() {
        let directory = temp_directory("checkpoint-contention");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        let barrier = Arc::new(Barrier::new(4));
        let mut threads = Vec::new();
        for writer in 0..4_u64 {
            let store = store.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                store
                    .save_with_size_inner(&serde_json::json!({"writer": writer}), |_| {
                        barrier.wait();
                        Ok(())
                    })
                    .map(|(path, _)| path)
            }));
        }
        let paths: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap().unwrap())
            .collect();
        let unique: HashSet<_> = paths.iter().collect();
        assert_eq!(unique.len(), 4);
        assert_eq!(store.latest_sequence().unwrap(), Some(4));

        let final_count = fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .and_then(|name| parse_checkpoint_name("hub", name))
                    .is_some()
            })
            .count();
        assert_eq!(final_count, 4);
        for path in paths {
            let value: serde_json::Value = read_secure_json(&path).unwrap();
            assert!(value["writer"].as_u64().is_some());
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn checkpoint_store_reports_exact_serialized_size() {
        let directory = temp_directory("checkpoint-size");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        let value = serde_json::json!({"operation": "op-size", "state": "completed"});
        let expected = serde_json::to_vec(&value).unwrap().len();
        let (path, actual) = store.save_with_size(&value).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            fs::metadata(path).unwrap().len(),
            u64::try_from(expected).unwrap()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn checkpoint_store_prunes_old_state_to_a_bounded_window() {
        let directory = temp_directory("checkpoint-retention");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        for version in 0..(MAX_RETAINED_CHECKPOINTS + 7) {
            store
                .save(&serde_json::json!({"version": version}))
                .unwrap();
        }
        let count = fs::read_dir(&directory).unwrap().count();
        assert_eq!(count, MAX_RETAINED_CHECKPOINTS);
        let latest: serde_json::Value = store.load_latest().unwrap();
        assert_eq!(latest["version"], MAX_RETAINED_CHECKPOINTS + 6);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn agent_state_restore_preserves_grant_and_operation_replay_barriers() {
        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let mut grants = GrantLedger::new(authority.verifier());
        let consumed = authority
            .issue("dev-a", CapabilityClass::Observe, 1_000, 30_000)
            .unwrap();
        grants
            .authorize_once(&consumed, "dev-a", CapabilityClass::Observe, 1_001)
            .unwrap();
        let mut execution = AgentExecutionGate::default();
        execution
            .begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 2,
                operation_id: "op-active".into(),
            })
            .unwrap();
        let state =
            AgentPersistentState::capture("dev-a", &trusted_hub, &grants, &execution).unwrap();
        let (_, restored_hub, mut restored_grants, mut restored_execution) =
            state.restore().unwrap();
        assert_eq!(restored_hub.verifier(), hub.verifier());
        assert_eq!(
            restored_grants.authorize_once(&consumed, "dev-a", CapabilityClass::Observe, 1_002,),
            Err(crate::v2_m0::ControlError::GrantReplay)
        );
        assert_eq!(
            restored_execution.begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 2,
                operation_id: "op-active".into(),
            }),
            Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
        );
        // Generation 3 is a fresh authenticated session; stale generation-2
        // commands are rejected before the Agent execution gate, so its old
        // operation tombstone can be dropped safely.
        restored_execution
            .begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 3,
                operation_id: "op-active".into(),
            })
            .unwrap();
    }

    #[test]
    fn agent_terminal_evidence_survives_restart_without_raw_result_payload() {
        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let grants = GrantLedger::new(authority.verifier());
        let execution = AgentExecutionGate::default();
        let evidence = AgentTerminalEvidence {
            operation: OperationRef {
                device_id: "dev-a".into(),
                device_generation: 2,
                operation_id: "op-terminal-proof".into(),
            },
            capability_revision: 9,
            capability: DeviceCapability::Shell,
            dispatch_grant_id: "grant_terminal_proof".into(),
            terminal_state: crate::v2_m0_execution::HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };
        let state = AgentPersistentState::capture_with_terminal_evidence(
            "dev-a",
            &trusted_hub,
            &grants,
            &execution,
            std::slice::from_ref(&evidence),
        )
        .unwrap();
        let encoded = serde_json::to_string(&state).unwrap();
        for forbidden in [
            "\"command\":",
            "\"stdout\":",
            "\"stderr\":",
            "\"cwd\":",
            "\"env\":",
            "\"result\":",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "persisted terminal evidence leaked {forbidden}"
            );
        }
        let (_, _, _, _, restored_evidence) = state.restore_with_terminal_evidence().unwrap();
        assert_eq!(restored_evidence, vec![evidence]);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn reserved_terminal_checkpoint_preserves_exact_shell_proof_and_replay_barrier() {
        let directory = temp_directory("reserved-shell-proof");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        let reserve = TerminalEvidenceReserve::new(&store);
        assert!(reserve.file.lock().unwrap().is_some());
        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let grants = GrantLedger::new(authority.verifier());
        let mut execution = AgentExecutionGate::default();
        let operation = OperationRef {
            device_id: "dev-a".into(),
            device_generation: 7,
            operation_id: "op-reserved-shell-proof".into(),
        };
        execution.begin(operation.clone()).unwrap();
        let dispatched =
            AgentPersistentState::capture("dev-a", &trusted_hub, &grants, &execution).unwrap();
        store.save(&dispatched).unwrap();
        execution.finish(&operation.operation_id).unwrap();
        let proof = AgentTerminalEvidence {
            operation: operation.clone(),
            capability_revision: 9,
            capability: DeviceCapability::Shell,
            dispatch_grant_id: "grant_reserved_shell_proof".into(),
            terminal_state: crate::v2_m0_execution::HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };
        let terminal = AgentPersistentState::capture_with_terminal_evidence(
            "dev-a",
            &trusted_hub,
            &grants,
            &execution,
            std::slice::from_ref(&proof),
        )
        .unwrap();
        let mut attempts = 0;
        reserve
            .persist(|| {
                attempts += 1;
                if attempts == 1 {
                    store
                        .save_with_size_inner(&terminal, |_| {
                            Err(std::io::ErrorKind::StorageFull.into())
                        })
                        .map(|(path, _)| path)
                } else {
                    store.save(&terminal)
                }
            })
            .unwrap();
        assert_eq!(attempts, 2);
        let restarted = CheckpointStore::new(&directory, "agent").unwrap();
        let restored: AgentPersistentState = restarted.load_latest().unwrap();
        let (_, _, _, mut restored_execution, restored_proof) =
            restored.restore_with_terminal_evidence().unwrap();
        assert_eq!(restored_proof, vec![proof]);
        assert_eq!(
            restored_execution.begin(operation),
            Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    // Explicit physical test: only a fresh small, separate test volume supplied
    // by the operator. Never fill the host filesystem or the live state root.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires isolated <=512 MiB disposable volume"]
    fn physical_terminal_reserve_under_real_enospc() {
        use std::os::unix::fs::MetadataExt;
        let mount = PathBuf::from(
            std::env::var_os("CUMG_TEST_ENOSPC_VOLUME").expect("isolated volume required"),
        );
        assert!(mount.is_absolute());
        assert!(fs2::total_space(&mount).unwrap() <= 512 * 1024 * 1024);
        let parent = mount.parent().unwrap();
        assert_ne!(
            fs::metadata(&mount).unwrap().dev(),
            fs::metadata(parent).unwrap().dev()
        );
        assert_ne!(
            fs::metadata(&mount).unwrap().dev(),
            fs::metadata(std::env::temp_dir()).unwrap().dev()
        );
        let directory = mount.join("cumg-test-state");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        let reserve = TerminalEvidenceReserve::new(&store);
        assert!(reserve.file.lock().unwrap().is_some());
        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let grants = GrantLedger::new(GrantAuthority::generate().verifier());
        let mut execution = AgentExecutionGate::default();
        let operation = OperationRef {
            device_id: "dev-a".into(),
            device_generation: 7,
            operation_id: "op-physical-shell-proof".into(),
        };
        // Exercise a realistically larger replay ledger rather than a tiny
        // checkpoint that APFS may still admit using metadata headroom.
        if std::env::var_os("CUMG_TEST_LARGE_REPLAY_LEDGER").is_some() {
            for i in 0..10_000 {
                let id = format!("op_{i:032x}");
                execution
                    .begin(OperationRef {
                        device_id: operation.device_id.clone(),
                        device_generation: operation.device_generation,
                        operation_id: id.clone(),
                    })
                    .unwrap();
                execution.finish(&id).unwrap();
            }
        }
        execution.begin(operation.clone()).unwrap();
        store
            .save(
                &AgentPersistentState::capture("dev-a", &trusted_hub, &grants, &execution).unwrap(),
            )
            .unwrap();
        execution.finish(&operation.operation_id).unwrap();
        let proof = AgentTerminalEvidence {
            operation: operation.clone(),
            capability_revision: 9,
            capability: DeviceCapability::Shell,
            dispatch_grant_id: "grant_physical".into(),
            terminal_state: crate::v2_m0_execution::HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };
        let terminal = AgentPersistentState::capture_with_terminal_evidence(
            "dev-a",
            &trusted_hub,
            &grants,
            &execution,
            std::slice::from_ref(&proof),
        )
        .unwrap();
        let mut filler = secure_create_new(&mount.join("cumg-test-filler")).unwrap();
        // Actual bounded writes, not sparse files; reduce block size after the
        // first ENOSPC to exhaust any remaining allocatable data blocks.
        let mut written = 0usize;
        for size in [64 * 1024, 4096, 512] {
            let mut block = vec![0_u8; size];
            loop {
                assert!(written <= 512 * 1024 * 1024);
                OsRng.fill_bytes(&mut block);
                match filler.write(&block) {
                    Ok(n) if n > 0 => written += n,
                    Err(error) if error.kind() == std::io::ErrorKind::StorageFull => break,
                    other => panic!("unexpected filler write: {other:?}"),
                }
            }
        }
        let _ = filler.sync_all();
        let pressure = crate::v2_doctor::local_storage_observation(&directory);
        assert!(pressure["state_available_bytes"].as_u64().unwrap() < 64 * 1024 * 1024);
        assert_eq!(pressure["historical_execution_evidence"], false);
        let mut attempts = 0;
        let mut initial_checkpoint_enospc = false;
        reserve.persist(|| {
            attempts += 1;
            eprintln!("physical ENOSPC attempt={attempts} available_bytes={}", fs2::available_space(&directory).unwrap());
            let result = store.save(&terminal);
            if attempts == 1 {
                initial_checkpoint_enospc = matches!(&result, Err(PersistenceError::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull);
            }
            result
        }).unwrap();
        assert_eq!(attempts, if initial_checkpoint_enospc { 2 } else { 1 });
        assert_eq!(
            reserve.file.lock().unwrap().is_none(),
            initial_checkpoint_enospc
        );
        if std::env::var_os("CUMG_TEST_REQUIRE_RESERVE_RELEASE").is_some() {
            assert!(
                initial_checkpoint_enospc,
                "actual checkpoint ENOSPC not reproduced"
            );
        }
        eprintln!(
            "physical_terminal_proof_committed initial_checkpoint_enospc={initial_checkpoint_enospc} attempts={attempts}"
        );
        if initial_checkpoint_enospc {
            // The one-shot reserve is consumed. Fill the released capacity
            // again and prove a later write fails without changing the
            // authoritative sequence or retrying a command.
            let sequence = store.latest_sequence().unwrap();
            let block = vec![0x5a; 512];
            loop {
                assert!(written <= 512 * 1024 * 1024);
                match filler.write(&block) {
                    Ok(n) if n > 0 => written += n,
                    Err(error) if error.kind() == std::io::ErrorKind::StorageFull => break,
                    other => panic!("unexpected second filler write: {other:?}"),
                }
            }
            let mut retries = 0;
            let failed = reserve.persist(|| {
                retries += 1;
                store.save(&terminal)
            });
            assert_eq!(retries, 1);
            match failed {
                Err(PersistenceError::Io(error))
                    if error.kind() == std::io::ErrorKind::StorageFull =>
                {
                    assert_eq!(store.latest_sequence().unwrap(), sequence);
                    eprintln!("physical_depleted_reserve_checkpoint_enospc=true");
                }
                Ok(_) if std::env::var_os("CUMG_TEST_LARGE_REPLAY_LEDGER").is_some() => {
                    // APFS can reclaim space when the preceding commit prunes
                    // a checkpoint. A direct durable success is not a retry.
                    assert_eq!(store.latest_sequence().unwrap(), sequence.map(|n| n + 1));
                    eprintln!("physical_depleted_reserve_checkpoint_enospc=false");
                }
                other => panic!("unexpected depleted reserve result: {other:?}"),
            }
        }
        drop(filler);
        fs::remove_file(mount.join("cumg-test-filler")).unwrap();
        let restarted = CheckpointStore::new(&directory, "agent").unwrap();
        let restored: AgentPersistentState = restarted.load_latest().unwrap();
        let (_, _, _, mut restored_execution, restored_proof) =
            restored.restore_with_terminal_evidence().unwrap();
        assert_eq!(restored_proof, vec![proof]);
        assert_eq!(
            restored_execution.begin(operation),
            Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn backend_execution_receipt_survives_restart_with_exact_terminal_proof() {
        use crate::v2_execution_safety::{
            BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION, BackendExecutionReceipt,
            BackendReceiptTargetBinding, BackendReceiptTerminalOutcome,
        };

        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let grants = GrantLedger::new(authority.verifier());
        let execution = AgentExecutionGate::default();
        let receipt = BackendExecutionReceipt {
            schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            operation: OperationRef {
                device_id: "dev-receipt".into(),
                device_generation: 7,
                operation_id: "op-receipt-restart".into(),
            },
            capability_revision: 4,
            capability: DeviceCapability::TerminateApplication,
            dispatch_grant_id: "grant_receipt_restart".into(),
            backend: "receipt-provider".into(),
            backend_version: "1.2.3".into(),
            provider_contract_schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            sequence: 9,
            target_binding: Some(BackendReceiptTargetBinding::ApplicationProcess {
                process_id: 77,
            }),
            terminal_outcome: BackendReceiptTerminalOutcome::EffectCommitted,
        };
        let evidence = receipt.as_terminal_evidence();
        let state = AgentPersistentState::capture_with_runtime_evidence(
            "dev-receipt",
            &trusted_hub,
            &grants,
            &execution,
            std::slice::from_ref(&evidence),
            std::slice::from_ref(&receipt),
            false,
        )
        .unwrap();

        assert_eq!(state.schema_version, M1_STATE_SCHEMA_VERSION);
        let encoded = serde_json::to_string(&state).unwrap();
        for forbidden in [
            "command",
            "stdout",
            "stderr",
            "cwd",
            "env",
            "url",
            "typed_text",
            "provider_response",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "backend receipt state leaked {forbidden}"
            );
        }

        let restored = state.restore_with_runtime_safety().unwrap();
        assert_eq!(restored.terminal_evidence, vec![evidence]);
        assert_eq!(restored.backend_execution_receipts, vec![receipt]);
    }

    #[test]
    fn malformed_or_incomplete_backend_receipt_checkpoint_fails_closed() {
        use crate::v2_execution_safety::{
            BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION, BackendExecutionReceipt,
            BackendReceiptTargetBinding, BackendReceiptTerminalOutcome,
        };

        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let grants = GrantLedger::new(authority.verifier());
        let execution = AgentExecutionGate::default();
        let receipt = BackendExecutionReceipt {
            schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            operation: OperationRef {
                device_id: "dev-corrupt-receipt".into(),
                device_generation: 5,
                operation_id: "op-corrupt-receipt".into(),
            },
            capability_revision: 7,
            capability: DeviceCapability::TerminateApplication,
            dispatch_grant_id: "grant_corrupt_receipt".into(),
            backend: "receipt-provider".into(),
            backend_version: "1".into(),
            provider_contract_schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            sequence: 3,
            target_binding: Some(BackendReceiptTargetBinding::ApplicationProcess {
                process_id: 91,
            }),
            terminal_outcome: BackendReceiptTerminalOutcome::EffectCommitted,
        };
        let evidence = receipt.as_terminal_evidence();
        let state = AgentPersistentState::capture_with_runtime_evidence(
            "dev-corrupt-receipt",
            &trusted_hub,
            &grants,
            &execution,
            std::slice::from_ref(&evidence),
            std::slice::from_ref(&receipt),
            false,
        )
        .unwrap();

        let mut malformed = state.clone();
        malformed.backend_execution_receipts[0].sequence = 0;
        assert!(matches!(
            malformed.restore_with_runtime_safety(),
            Err(PersistenceError::InvalidState)
        ));

        let mut incomplete = state.clone();
        incomplete.backend_execution_receipts[0].target_binding = None;
        assert!(matches!(
            incomplete.restore_with_runtime_safety(),
            Err(PersistenceError::InvalidState)
        ));

        let mut orphaned = state;
        orphaned.terminal_evidence.clear();
        assert!(matches!(
            orphaned.restore_with_runtime_safety(),
            Err(PersistenceError::InvalidState)
        ));
    }

    #[test]
    fn historical_v5_agent_state_is_readable_but_v5_cannot_claim_v6_receipts() {
        use crate::v2_execution_safety::{
            BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION, BackendExecutionReceipt,
            BackendReceiptTargetBinding, BackendReceiptTerminalOutcome,
        };

        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let grants = GrantLedger::new(authority.verifier());
        let execution = AgentExecutionGate::default();

        let mut historical =
            AgentPersistentState::capture("dev-v5", &trusted_hub, &grants, &execution).unwrap();
        historical.schema_version = LEGACY_M1_STATE_SCHEMA_VERSION;
        let restored = historical.restore_with_runtime_safety().unwrap();
        assert!(restored.backend_execution_receipts.is_empty());

        let receipt = BackendExecutionReceipt {
            schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            operation: OperationRef {
                device_id: "dev-v5".into(),
                device_generation: 3,
                operation_id: "op-v6-only-receipt".into(),
            },
            capability_revision: 2,
            capability: DeviceCapability::TerminateApplication,
            dispatch_grant_id: "grant_v6_only_receipt".into(),
            backend: "receipt-provider".into(),
            backend_version: "1".into(),
            provider_contract_schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            sequence: 1,
            target_binding: Some(BackendReceiptTargetBinding::ApplicationProcess {
                process_id: 88,
            }),
            terminal_outcome: BackendReceiptTerminalOutcome::EffectCommitted,
        };
        let evidence = receipt.as_terminal_evidence();
        let mut v6 = AgentPersistentState::capture_with_runtime_evidence(
            "dev-v5",
            &trusted_hub,
            &grants,
            &execution,
            std::slice::from_ref(&evidence),
            std::slice::from_ref(&receipt),
            false,
        )
        .unwrap();
        assert_eq!(v6.schema_version, 6);
        v6.schema_version = LEGACY_M1_STATE_SCHEMA_VERSION;
        assert!(matches!(
            v6.restore_with_runtime_safety(),
            Err(PersistenceError::InvalidState)
        ));
    }

    #[test]
    fn historical_agent_checkpoint_preserves_grant_and_operation_replay_barriers() {
        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let mut grants = GrantLedger::new(authority.verifier());
        let consumed = authority
            .issue("dev-a", CapabilityClass::Observe, 1_000, 30_000)
            .unwrap();
        grants
            .authorize_once(&consumed, "dev-a", CapabilityClass::Observe, 1_001)
            .unwrap();
        let mut execution = AgentExecutionGate::default();
        execution
            .begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 2,
                operation_id: "op-v020-active".into(),
            })
            .unwrap();
        let mut state =
            AgentPersistentState::capture("dev-a", &trusted_hub, &grants, &execution).unwrap();
        state.grant_ledger.schema_version = 2;

        let (_, _, mut restored_grants, mut restored_execution) = state.restore().unwrap();
        assert_eq!(
            restored_grants.authorize_once(&consumed, "dev-a", CapabilityClass::Observe, 1_002),
            Err(crate::v2_m0::ControlError::GrantReplay)
        );
        assert_eq!(
            restored_execution.begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 2,
                operation_id: "op-v020-active".into(),
            }),
            Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
        );
    }

    #[test]
    fn historical_hub_checkpoints_preserve_ambiguity_receipts_and_resolution_audit() {
        let (mut registry, _identity, device_id) = enrolled_registry();
        registry
            .connect(
                &device_id,
                CapabilityAdvertisement {
                    backend: "cua".into(),
                    backend_version: "0.19.3".into(),
                    platform: "darwin-arm64".into(),
                    capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                    revision: 1,
                    supported: vec![DeviceCapability::PointerClick],
                },
            )
            .unwrap();

        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 2,
        };
        let mut execution = AuthoritativeOperationController::new(limits).unwrap();
        let owner = OperationOwner::new("https://issuer.example", "alice").unwrap();

        let resolved_op = OperationRef {
            device_id: device_id.clone(),
            device_generation: 1,
            operation_id: "op-resolved-audit".into(),
        };
        execution
            .prepare(
                resolved_op,
                owner.clone(),
                DeviceCapability::PointerClick,
                10,
            )
            .unwrap();
        execution
            .mark_dispatched("op-resolved-audit", &owner, 1, 11)
            .unwrap();
        execution
            .mark_indeterminate(
                "op-resolved-audit",
                &owner,
                1,
                IndeterminateReason::ConnectionLost,
                12,
            )
            .unwrap();
        execution
            .resolve_indeterminate(
                "op-resolved-audit",
                owner.clone(),
                IndeterminateResolution::ConfirmedCompleted,
                "operator reconciled external state",
                13,
            )
            .unwrap();

        let ambiguous_op = OperationRef {
            device_id: device_id.clone(),
            device_generation: 1,
            operation_id: "op-still-ambiguous".into(),
        };
        execution
            .prepare(
                ambiguous_op,
                owner.clone(),
                DeviceCapability::PointerClick,
                14,
            )
            .unwrap();
        execution
            .mark_dispatched("op-still-ambiguous", &owner, 1, 15)
            .unwrap();
        execution
            .mark_indeterminate(
                "op-still-ambiguous",
                &owner,
                1,
                IndeterminateReason::ConnectionLost,
                16,
            )
            .unwrap();

        let current = HubPersistentState::capture(&registry, &execution);
        for (legacy_registry_schema, legacy_capability_schema) in
            [(2, 2), (5, 4), (8, 6), (8, 7), (8, 8)]
        {
            let mut fixture = current.clone();
            fixture.registry.schema_version = legacy_registry_schema;
            fixture.registry.devices[0]
                .capabilities
                .as_mut()
                .unwrap()
                .capability_schema_version = legacy_capability_schema;

            let (restored_registry, restored) = fixture.restore(limits).unwrap();
            let migrated_registry = restored_registry.snapshot();
            assert_eq!(migrated_registry.devices[0].generation, 1);
            assert_eq!(migrated_registry.devices[0].capabilities, None);
            assert_eq!(
                restored.state("op-still-ambiguous"),
                Some(crate::v2_m0_execution::HubOperationState::Indeterminate)
            );
            let quarantine = restored.quarantine(&device_id).unwrap();
            assert_eq!(quarantine.operation_id, "op-still-ambiguous");
            assert_eq!(quarantine.owner, owner);
            assert_eq!(restored.resolutions().len(), 1);
            assert_eq!(restored.resolutions()[0].operation_id, "op-resolved-audit");
            let receipt = restored.receipt("op-resolved-audit").unwrap();
            assert_eq!(receipt.owner, owner);
            assert_eq!(receipt.evidence, ExecutionEvidence::OperatorResolution);
        }
    }

    #[test]
    fn hub_state_restore_marks_dispatched_work_indeterminate() {
        let (registry, _identity, device_id) = enrolled_registry();
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 1,
        };
        let mut execution = AuthoritativeOperationController::new(limits).unwrap();
        let operation = OperationRef {
            device_id: device_id.clone(),
            device_generation: 1,
            operation_id: "op-1".into(),
        };
        let owner = OperationOwner::new("https://issuer.example", "alice").unwrap();
        assert!(matches!(
            execution
                .prepare(operation, owner.clone(), DeviceCapability::PointerClick, 10)
                .unwrap(),
            AdmissionDecision::StartNow(_)
        ));
        execution.mark_dispatched("op-1", &owner, 1, 11).unwrap();
        let state = HubPersistentState::capture(&registry, &execution);
        let (_registry, restored) = state.restore(limits).unwrap();
        assert_eq!(
            restored.state("op-1"),
            Some(crate::v2_m0_execution::HubOperationState::Indeterminate)
        );
        let quarantine = restored.quarantine(&device_id).unwrap();
        assert_eq!(quarantine.operation_id, "op-1");
        assert_eq!(quarantine.device_generation, 1);
    }

    #[test]
    fn historical_checkpoint_migration_is_read_only_until_a_new_append() {
        let directory = temp_directory("checkpoint-migration-append");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        let (registry, _identity, _device_id) = enrolled_registry();
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 1,
        };
        let execution = AuthoritativeOperationController::new(limits).unwrap();
        let mut legacy = HubPersistentState::capture(&registry, &execution);
        legacy.registry.schema_version = 5;
        let old_path = store.save(&legacy).unwrap();
        let old_bytes = fs::read(&old_path).unwrap();

        let loaded: HubPersistentState = store.load_latest().unwrap();
        let (restored_registry, restored_execution) = loaded.restore(limits).unwrap();
        assert_eq!(fs::read(&old_path).unwrap(), old_bytes);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        let migrated = HubPersistentState::capture(&restored_registry, &restored_execution);
        assert_eq!(
            migrated.registry.schema_version,
            crate::v2_m0::DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION
        );
        let new_path = store.save(&migrated).unwrap();
        assert_ne!(new_path, old_path);
        assert!(old_path.exists());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        let latest: HubPersistentState = store.load_latest().unwrap();
        assert_eq!(
            latest.registry.schema_version,
            crate::v2_m0::DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejected_historical_checkpoint_is_not_rewritten() {
        let directory = temp_directory("checkpoint-migration-reject");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        let (mut registry, _identity, device_id) = enrolled_registry();
        registry
            .connect(
                &device_id,
                CapabilityAdvertisement {
                    backend: "cua".into(),
                    backend_version: "0.19.3".into(),
                    platform: "darwin-arm64".into(),
                    capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                    revision: 1,
                    supported: vec![DeviceCapability::PointerClick],
                },
            )
            .unwrap();
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 1,
        };
        let execution = AuthoritativeOperationController::new(limits).unwrap();
        let mut invalid = HubPersistentState::capture(&registry, &execution);
        // control schema 2 historically paired with capability schema 2, so
        // schema 2 + capability schema 4 must never be silently reinterpreted.
        invalid.registry.schema_version = 2;
        let path = store.save(&invalid).unwrap();
        let before = fs::read(&path).unwrap();

        let loaded: HubPersistentState = store.load_latest().unwrap();
        assert!(matches!(
            loaded.restore(limits),
            Err(PersistenceError::Control(
                crate::v2_m0::ControlError::InvalidRegistrySnapshot
            ))
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn weak_checkpoint_permissions_fail_closed() {
        let directory = temp_directory("permissions");
        let store = CheckpointStore::new(&directory, "hub").unwrap();
        let path = store.save(&serde_json::json!({"ok": true})).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let result: Result<serde_json::Value, _> = store.load_latest();
        assert!(matches!(result, Err(PersistenceError::UnsafePermissions)));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn agent_checkpoint_storage_full_preserves_replay_barrier_and_recovers_after_capacity_returns()
    {
        let directory = temp_directory("agent-storage-full-recovery");
        let store = CheckpointStore::new(&directory, "agent").unwrap();
        let hub = HubIdentity::generate();
        let trusted_hub = TrustedHubIdentity::new(hub.verifier());
        let authority = GrantAuthority::generate();
        let grants = GrantLedger::new(authority.verifier());
        let mut execution = AgentExecutionGate::default();
        execution
            .begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 7,
                operation_id: "op-before-storage-full".into(),
            })
            .unwrap();
        let committed =
            AgentPersistentState::capture("dev-a", &trusted_hub, &grants, &execution).unwrap();
        store.save(&committed).unwrap();

        let failed = store
            .save_with_size_inner(&committed, |_| {
                Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
            })
            .unwrap_err();
        assert_eq!(failed.safe_error_code(), "persistence_resource_exhausted");
        assert_eq!(failed.io_class(), "storage_full");
        assert!(failed.is_resource_exhaustion());

        // The failed candidate never becomes authoritative. Restart restores the last
        // committed replay barrier, so the exact operation cannot be automatically replayed.
        let restarted = CheckpointStore::new(&directory, "agent").unwrap();
        let restored: AgentPersistentState = restarted.load_latest().unwrap();
        let (_, _, _, mut restored_execution) = restored.restore().unwrap();
        assert_eq!(
            restored_execution.begin(OperationRef {
                device_id: "dev-a".into(),
                device_generation: 7,
                operation_id: "op-before-storage-full".into(),
            }),
            Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
        );

        // Once capacity is available again, the same store can commit normally without any
        // special replay or state repair path.
        store.save(&committed).unwrap();
        let recovered: AgentPersistentState = store.load_latest().unwrap();
        assert_eq!(recovered.device_id, "dev-a");
        assert_eq!(recovered.execution.replay_generation, Some(7));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn persistence_resource_exhaustion_formatting_is_bounded() {
        let error = PersistenceError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert_eq!(error.safe_error_code(), "persistence_resource_exhausted");
        assert_eq!(error.io_class(), "storage_full");
        assert_eq!(format!("{error:?}"), "persistence_resource_exhausted");
        assert_eq!(error.to_string(), "persistence_resource_exhausted");
    }

    #[test]
    fn persistence_error_formatting_does_not_expose_io_path_or_contents() {
        let marker = "/secret/path/oauth-token.txt contents=SUPER_SECRET";
        let error = PersistenceError::Io(std::io::Error::other(marker));
        assert_eq!(format!("{error:?}"), "persistence_io");
        assert_eq!(error.to_string(), "persistence_io");
        assert!(!format!("{error:?} {error}").contains(marker));
    }
}
