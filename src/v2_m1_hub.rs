//! Operator-facing V2-M1 single-device Hub runtime.
//!
//! The Hub accepts one enrolled Agent identity over gRPC/TLS, keeps the V2
//! application messages independently signed, persists admission/generation
//! state before risky transitions, and exposes a small in-process handle that a
//! future authenticated northbound MCP layer can call without depending on gRPC.

use crate::v2_ephemeral_data_refs::{
    DEFAULT_MAX_AGENT_EPHEMERAL_READ_BYTES, EphemeralDataKind, HubEphemeralRefError,
    HubEphemeralRefLimits, HubEphemeralRefRegistry,
};
use crate::v2_execution_safety::{
    AuthoritativeOperationController, DesktopQuarantine, ExecutionEvidence, ExecutionReceipt,
    IndeterminateReason, OperationAdmissionMetadata, OperationDispatchBinding,
    OperationExecutionLane, OperationOwner, OperationRecoverySnapshot, ReconciliationStatus,
    RecoverableOperationResult, ResolutionRecord, RetirementAuthority, RetirementPolicy,
    RetirementRecord, terminal_evidence_for_device_result,
};
use crate::v2_grant_signer::{GrantSignerError, HubGrantSigner};
use crate::v2_hub_state_store::{
    AsyncHubAuthoritativeStateStore, HubAuthoritativeStateStore, HubStateStoreError,
    HubWriterLease, LocalCheckpointHubStateStore,
};
use crate::v2_m0::{
    CONTROL_SCHEMA_VERSION, CapabilityAdvertisement, CommandEnvelope, DeviceCapability,
    DeviceCommand, DeviceErrorCode, DeviceRegistry, DeviceResult, DirectoryEntry, ProcessOutput,
    ProcessOutputRef, ProcessOutputRefs, ProcessOutputStream, ProcessRequest, ShellRequest,
    validate_command_result,
};
use crate::v2_m0_execution::{
    AdmissionDecision, AdmissionLimits, CancellationDecision, CompletionDecision,
    HubOperationState, IndeterminateResolution, OperationRef,
};
use crate::v2_m0_transport::{
    AgentHello, AgentToHub, CancellationDisposition, HubChallenge, HubIdentity, HubToAgent,
    RemoteCancellationAck, RemoteHandoffAuthority, RemoteHandoffRequestKind,
    RemoteHandoffResponseKind, RemoteIndeterminateAck, RemoteIndeterminateCause,
    RemoteReconciliationReport, RemoteResult, TrustedSessionClock, verify_agent_heartbeat,
    verify_agent_proof, verify_remote_backend_session_ended, verify_remote_cancellation_ack,
    verify_remote_handoff_response, verify_remote_indeterminate_ack,
    verify_remote_reconciliation_report, verify_remote_result,
};
use crate::v2_m0_trust::{DeviceKeyRotation, apply_device_key_rotation};
use crate::v2_m1_grpc::{
    GrpcCarrierError, decode_agent_frame, encode_hub_frame,
    proto::{AgentFrame, HubFrame, agent_control_server::AgentControl},
};
use crate::v2_m1_persistence::{HubPersistentState, MAX_CHECKPOINT_BYTES, PersistenceError};
use crate::v2_m1_process::DEFAULT_MAX_RETAINED_OUTPUT_BYTES_PER_STREAM;
use crate::v2_managed_job::{
    DEFAULT_MANAGED_JOB_OUTPUT_BYTES_PER_STREAM, MAX_MANAGED_JOB_LEASE_MS,
    MAX_MANAGED_JOB_LIFETIME_MS, MAX_MANAGED_JOB_OUTPUT_READ_BYTES, ManagedJobOutputRange,
    ManagedJobStatus,
};
use crate::v2_managed_job_refs::{HubManagedJobRefLimits, HubManagedJobRefRegistry};
use crate::v2_observability::SafeErrorCode;
use crate::v2_online_recovery::{
    RecoveryAuditAssessment, RecoveryAuthorization, RecoveryChallenge, RecoveryDecision,
    RecoveryError, RecoveryPhase, RecoveryResolved, RecoveryVerifier,
    build_mutation_resume_challenge, build_recovery_challenge, build_recovery_resolved,
    mutation_resume_barrier_fingerprint, quarantine_fingerprint, recovery_decision_name,
    recovery_phase_name,
};
use crate::v2_playwright_sandbox::{
    MAX_PLAYWRIGHT_OUTPUT_READ_BYTES, MAX_PLAYWRIGHT_TEST_LIFETIME_MS, PlaywrightTestRequest,
    PlaywrightTestStatus,
};
use crate::v2_state_lock::{StateDirectoryLock, StateDirectoryLockError};
use ed25519_dalek::VerifyingKey;
use rand::{RngCore, rngs::OsRng};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::pin::Pin;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot, watch};
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{Request, Response, Status, Streaming};
use tracing::Instrument as _;

const SESSION_QUEUE_DEPTH: usize = 16;
const MAX_BACKEND_SESSION_END_WAITERS: usize = 128;
const DEFAULT_GRANT_TTL_MS: u64 = 30_000;
// Same-generation terminal receipts remain durable for retry/audit semantics, but
// an indefinitely long Agent session would otherwise grow the Hub checkpoint up
// to the hard 1 MiB persistence ceiling. Request a clean authenticated generation
// rollover at half that ceiling, leaving ample headroom for the bounded queue and
// one final in-flight settlement before the existing generation-prune hook runs.
pub const DEFAULT_CHECKPOINT_GENERATION_ROLLOVER_BYTES: usize = (MAX_CHECKPOINT_BYTES as usize) / 2;
// Hub and Agent start their monotonic session clocks on opposite sides of the
// SessionAccepted network hop. Backdating only `issued_at` shortens the grant's
// effective remaining life and avoids treating ordinary transport latency as a
// future-dated grant.
const GRANT_ISSUED_AT_SAFETY_MS: u64 = 5_000;

const MANAGED_JOB_REF_TERMINAL_RETENTION_MS: u64 = 5 * 60 * 1000;

#[derive(Clone)]
pub struct HubProvisionedMaterial {
    pub hub_identity: HubIdentity,
    pub grant_signer: HubGrantSigner,
    pub device_verifier: VerifyingKey,
    pub device_rotation: Option<DeviceKeyRotation>,
}

#[derive(Debug, Clone)]
pub struct HubServiceConfig {
    pub state_dir: std::path::PathBuf,
    pub heartbeat_timeout: Duration,
    pub max_agent_session_lifetime: Duration,
    pub agent_session_reauth_drain: Duration,
    pub checkpoint_generation_rollover_bytes: usize,
    pub max_queued_per_device: usize,
    pub max_agent_sessions: usize,
    pub max_agent_session_starts_per_minute: usize,
}

impl HubServiceConfig {
    fn admission_limits(&self) -> AdmissionLimits {
        AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: self.max_queued_per_device,
        }
    }

    fn validate(&self) -> Result<(), HubServiceError> {
        if self.heartbeat_timeout.is_zero() {
            return Err(HubServiceError::InvalidConfig(
                "heartbeat timeout must be non-zero",
            ));
        }
        if self.max_agent_session_lifetime.is_zero()
            || self.agent_session_reauth_drain.is_zero()
            || self.agent_session_reauth_drain >= self.max_agent_session_lifetime
        {
            return Err(HubServiceError::InvalidConfig(
                "Agent session lifetime must be non-zero and greater than its reauthentication drain window",
            ));
        }
        if self.checkpoint_generation_rollover_bytes == 0
            || self.checkpoint_generation_rollover_bytes
                > DEFAULT_CHECKPOINT_GENERATION_ROLLOVER_BYTES
        {
            return Err(HubServiceError::InvalidConfig(
                "checkpoint generation rollover bytes must be between 1 and half the checkpoint ceiling",
            ));
        }
        if self.max_agent_sessions == 0 || self.max_agent_session_starts_per_minute == 0 {
            return Err(HubServiceError::InvalidConfig(
                "Agent session limits must be non-zero",
            ));
        }
        Ok(())
    }
}

struct PersistentHubState {
    registry: DeviceRegistry,
    execution: AuthoritativeOperationController,
    writer: HubWriterLease,
    committed_registry: DeviceRegistry,
    committed_execution: AuthoritativeOperationController,
}

#[derive(Clone)]
struct LiveSession {
    generation: u64,
    capability_revision: u64,
    command_tx: mpsc::Sender<HubRequest>,
    supersede: watch::Sender<bool>,
}

#[derive(Default)]
struct RecoveryRuntimeState {
    pending: Option<RecoveryChallenge>,
    last_resolved: Option<(RecoveryAuthorization, RecoveryResolved)>,
    last_warned_subject: Option<(RecoveryPhase, [u8; 32])>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoverySessionDisposition {
    Continue,
    Reconnect,
}

enum HubStateStoreHandle {
    Sync(Arc<dyn HubAuthoritativeStateStore>),
    Async(Arc<dyn AsyncHubAuthoritativeStateStore>),
}

struct HubInner {
    config: HubServiceConfig,
    material: HubProvisionedMaterial,
    device_id: String,
    state_store: HubStateStoreHandle,
    _state_lock: Option<StateDirectoryLock>,
    persistent: Mutex<PersistentHubState>,
    live: Mutex<Option<LiveSession>>,
    // Process-local observation fence, serialized with inbox insertion.
    observation_epoch: AtomicU64,
    draining: AtomicBool,
    writer_fenced: AtomicBool,
    semantic_constraint_snapshot: OnceLock<SemanticConstraintSnapshotIdentity>,
    last_checkpoint_bytes: AtomicUsize,
    session_slots: Arc<Semaphore>,
    session_rate: crate::v2_limits::SlidingWindowRateLimit,
    recovery_verifier: Option<RecoveryVerifier>,
    recovery_runtime: Mutex<RecoveryRuntimeState>,
    ephemeral_refs: Mutex<HubEphemeralRefRegistry>,
    managed_job_refs: Mutex<HubManagedJobRefRegistry>,
    playwright_test_refs: Mutex<HubManagedJobRefRegistry>,
}

#[derive(Clone)]
pub struct SingleDeviceHub {
    inner: Arc<HubInner>,
}

#[derive(Clone)]
pub struct HubHandle {
    inner: Arc<HubInner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemanticConstraintSnapshotIdentity {
    revision: u64,
    digest: String,
}

impl SemanticConstraintSnapshotIdentity {
    fn from_evidence(
        evidence: &crate::v2_execution_safety::SemanticConstraintAdmissionEvidence,
    ) -> Self {
        Self {
            revision: evidence.revision,
            digest: evidence.snapshot_digest.clone(),
        }
    }
}

fn semantic_constraint_snapshot_is_current(
    inner: &HubInner,
    expected: Option<&SemanticConstraintSnapshotIdentity>,
) -> bool {
    expected.is_none_or(|expected| inner.semantic_constraint_snapshot.get() == Some(expected))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubCommandResult {
    pub operation_id: String,
    pub result: DeviceResult,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubProcessResult {
    pub operation_id: String,
    pub output: ProcessOutput,
    pub output_refs: Option<ProcessOutputRefs>,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubShellResult {
    pub operation_id: String,
    pub output: ProcessOutput,
    pub output_refs: Option<ProcessOutputRefs>,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubProcessOutputRange {
    pub bytes: Vec<u8>,
    pub stream: ProcessOutputStream,
    pub source_operation_id: String,
    pub offset: u64,
    pub next_offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubManagedJobStartResult {
    pub operation_id: String,
    pub job_ref: String,
    pub status: ManagedJobStatus,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubManagedJobStatusResult {
    pub operation_id: String,
    pub status: ManagedJobStatus,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubManagedJobOutputRead {
    pub stream: ProcessOutputStream,
    pub offset: u64,
    pub max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubManagedJobOutputResult {
    pub operation_id: String,
    pub stream: ProcessOutputStream,
    pub range: ManagedJobOutputRange,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPlaywrightTestStartResult {
    pub operation_id: String,
    pub test_ref: String,
    pub status: PlaywrightTestStatus,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPlaywrightTestStatusResult {
    pub operation_id: String,
    pub status: PlaywrightTestStatus,
    pub receipt: ExecutionReceipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubPlaywrightTestOutputRead {
    pub stream: ProcessOutputStream,
    pub offset: u64,
    pub max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPlaywrightTestOutputResult {
    pub operation_id: String,
    pub stream: ProcessOutputStream,
    pub range: ManagedJobOutputRange,
    pub receipt: ExecutionReceipt,
}

/// Session and observation identities checked in the same inbox transaction.
pub(crate) struct GuardedCommandFence {
    pub session: Option<(u64, u64)>,
    pub observation_epoch: u64,
    pub handoff: Option<RemoteHandoffAuthority>,
}

pub struct HubPendingCommand {
    pub operation_id: String,
    pub(crate) observation_epoch: u64,
    reply: oneshot::Receiver<Result<HubCommandResult, HubCommandError>>,
}

impl HubPendingCommand {
    pub async fn wait(self) -> Result<HubCommandResult, HubCommandError> {
        self.reply
            .await
            .map_err(|_| HubCommandError::SessionClosed)?
    }
}

pub struct HubPendingProcess {
    pub operation_id: String,
    pending: HubPendingCommand,
}

impl HubPendingProcess {
    pub async fn wait(self) -> Result<HubProcessResult, HubCommandError> {
        let result = self.pending.wait().await?;
        match result.result {
            DeviceResult::Process {
                output,
                output_refs,
                ..
            } => Ok(HubProcessResult {
                operation_id: result.operation_id,
                output,
                output_refs: output_refs.map(|refs| *refs),
                receipt: result.receipt,
            }),
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }
}

pub struct HubPendingShell {
    pub operation_id: String,
    pending: HubPendingCommand,
}

impl HubPendingShell {
    pub async fn wait(self) -> Result<HubShellResult, HubCommandError> {
        let result = self.pending.wait().await?;
        match result.result {
            DeviceResult::Shell {
                output,
                output_refs,
                ..
            } => Ok(HubShellResult {
                operation_id: result.operation_id,
                output,
                output_refs: output_refs.map(|refs| *refs),
                receipt: result.receipt,
            }),
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }
}

#[derive(Debug)]
enum HubRequest {
    Execute {
        operation_id: String,
        owner: OperationOwner,
        command: Box<DeviceCommand>,
        metadata: Box<OperationAdmissionMetadata>,
        handoff: Option<RemoteHandoffAuthority>,
        reply: oneshot::Sender<Result<HubCommandResult, HubCommandError>>,
    },
    Handoff {
        request_id: String,
        request: RemoteHandoffRequestKind,
        reply: oneshot::Sender<Result<RemoteHandoffResponseKind, HubCommandError>>,
    },
    Cancel {
        operation_id: String,
        owner: OperationOwner,
        reply: oneshot::Sender<Result<CancellationDisposition, HubCommandError>>,
    },
    EndBackendSession {
        context_id: String,
        reply: watch::Sender<Option<Result<bool, HubCommandError>>>,
    },
}

pub(crate) type BackendCleanupReceiver = watch::Receiver<Option<Result<bool, HubCommandError>>>;

struct BackendSessionEndWaiter {
    reply: watch::Sender<Option<Result<bool, HubCommandError>>>,
    sent: bool,
}

/// An accepted contextual operation may still be in the durable Hub
/// queue, even when no provider operation is currently running.
fn backend_session_end_ready(
    context_id: &str,
    pending: &HashMap<String, PendingOperation>,
) -> bool {
    !pending
        .values()
        .any(|operation| operation.command.interaction_context_id() == Some(context_id))
}

struct PendingOperation {
    owner: OperationOwner,
    command: DeviceCommand,
    expected_semantic_constraint_snapshot: Option<SemanticConstraintSnapshotIdentity>,
    handoff: Option<RemoteHandoffAuthority>,
    envelope: Option<CommandEnvelope>,
    reply: oneshot::Sender<Result<HubCommandResult, HubCommandError>>,
}

enum DispatchOutcome {
    Sent,
    Rejected(CompletionDecision),
}

enum HubCommandSendError {
    EncodeBeforeEnqueue(GrpcCarrierError),
    OutboundClosedBeforeEnqueue,
}

impl HubCommandSendError {
    const fn evidence(&self) -> ExecutionEvidence {
        match self {
            Self::EncodeBeforeEnqueue(_) => ExecutionEvidence::HubEncodeFailedBeforeEnqueue,
            Self::OutboundClosedBeforeEnqueue => ExecutionEvidence::HubOutboundClosedBeforeEnqueue,
        }
    }

    const fn closes_session(&self) -> bool {
        matches!(self, Self::OutboundClosedBeforeEnqueue)
    }

    fn safe_error_code(&self) -> &'static str {
        match self {
            Self::EncodeBeforeEnqueue(_) => "carrier_error",
            Self::OutboundClosedBeforeEnqueue => "outbound_closed",
        }
    }

    fn into_service_error(self) -> HubServiceError {
        match self {
            Self::EncodeBeforeEnqueue(error) => HubServiceError::Carrier(error),
            Self::OutboundClosedBeforeEnqueue => HubServiceError::OutboundClosed,
        }
    }
}

enum CommandSessionFence {
    None,
    Session {
        generation: u64,
        capability_revision: u64,
    },
    Handoff(RemoteHandoffAuthority),
}

impl CommandSessionFence {
    fn expected_session(&self) -> Option<(u64, u64)> {
        match self {
            Self::None => None,
            Self::Session {
                generation,
                capability_revision,
            } => Some((*generation, *capability_revision)),
            Self::Handoff(authority) => Some((authority.generation, authority.capability_revision)),
        }
    }

    fn handoff(self) -> Option<RemoteHandoffAuthority> {
        match self {
            Self::Handoff(authority) => Some(authority),
            Self::None | Self::Session { .. } => None,
        }
    }
}

impl SingleDeviceHub {
    pub fn new(
        config: HubServiceConfig,
        material: HubProvisionedMaterial,
    ) -> Result<(Self, HubHandle), HubServiceError> {
        config.validate()?;
        let state_lock = StateDirectoryLock::acquire(&config.state_dir)
            .map_err(HubServiceError::StateDirectoryLock)?;
        let state_store: Arc<dyn HubAuthoritativeStateStore> = Arc::new(
            LocalCheckpointHubStateStore::new(config.state_dir.clone())
                .map_err(HubServiceError::StateStore)?,
        );
        Self::new_with_state_store_and_lock(config, material, state_store, Some(state_lock))
    }

    /// Construct a Hub over a provider-neutral authoritative state store.
    ///
    /// Hosted providers own their own cross-instance fencing; the local constructor above
    /// additionally retains the historical state-directory lock.
    pub fn new_with_state_store(
        config: HubServiceConfig,
        material: HubProvisionedMaterial,
        state_store: Arc<dyn HubAuthoritativeStateStore>,
    ) -> Result<(Self, HubHandle), HubServiceError> {
        config.validate()?;
        Self::new_with_state_store_and_lock(config, material, state_store, None)
    }

    fn restore_runtime_state(
        state: HubPersistentState,
        config: &HubServiceConfig,
        material: &HubProvisionedMaterial,
    ) -> Result<(String, DeviceRegistry, AuthoritativeOperationController), HubServiceError> {
        if state.registry.devices.len() != 1 {
            return Err(HubServiceError::CheckpointDeviceTrustMismatch);
        }
        let device_id = state.registry.devices[0].device_id.clone();
        let (mut registry, execution) = state
            .restore(config.admission_limits())
            .map_err(HubServiceError::Persistence)?;
        if registry
            .device_verifier(&device_id)
            .map_err(HubServiceError::Control)?
            != material.device_verifier
        {
            let rotation = material
                .device_rotation
                .as_ref()
                .ok_or(HubServiceError::CheckpointDeviceTrustMismatch)?;
            if rotation.device_id != device_id {
                return Err(HubServiceError::CheckpointDeviceTrustMismatch);
            }
            apply_device_key_rotation(&mut registry, rotation, rotation.rotation_epoch)
                .map_err(HubServiceError::Trust)?;
            if registry
                .device_verifier(&device_id)
                .map_err(HubServiceError::Control)?
                != material.device_verifier
            {
                return Err(HubServiceError::CheckpointDeviceTrustMismatch);
            }
        }
        Ok((device_id, registry, execution))
    }

    fn bootstrap_state(
        config: &HubServiceConfig,
        material: &HubProvisionedMaterial,
    ) -> Result<HubPersistentState, HubServiceError> {
        let mut registry = DeviceRegistry::default();
        registry.provision_trusted_device(material.device_verifier);
        let execution = AuthoritativeOperationController::new(config.admission_limits())
            .map_err(HubServiceError::Execution)?;
        Ok(HubPersistentState::capture(&registry, &execution))
    }

    fn new_with_state_store_and_lock(
        config: HubServiceConfig,
        material: HubProvisionedMaterial,
        state_store: Arc<dyn HubAuthoritativeStateStore>,
        state_lock: Option<StateDirectoryLock>,
    ) -> Result<(Self, HubHandle), HubServiceError> {
        let bootstrap_state = Self::bootstrap_state(&config, &material)?;

        // Validate the current exact snapshot before publishing a migration/writer fence.
        // A rejected historical checkpoint must remain byte-for-byte untouched.
        if let Some(current) = state_store
            .load_current()
            .map_err(HubServiceError::StateStore)?
        {
            let _ = Self::restore_runtime_state(current.state, &config, &material)?;
        }

        let acquired = state_store
            .acquire_writer(&bootstrap_state)
            .map_err(HubServiceError::StateStore)?;
        let (service, handle) = Self::assemble_from_acquired(
            config,
            material,
            HubStateStoreHandle::Sync(state_store),
            state_lock,
            acquired,
        )?;
        // Persist restart normalization/device rotation before accepting a session.
        service.persist_blocking()?;
        Ok((service, handle))
    }

    /// Construct a Hub over a network-capable authoritative state provider without blocking the
    /// Tokio worker that owns the Agent/northbound request path.
    pub async fn new_with_async_state_store(
        config: HubServiceConfig,
        material: HubProvisionedMaterial,
        state_store: Arc<dyn AsyncHubAuthoritativeStateStore>,
    ) -> Result<(Self, HubHandle), HubServiceError> {
        config.validate()?;
        let bootstrap_state = Self::bootstrap_state(&config, &material)?;
        if let Some(current) = state_store
            .load_current_async()
            .await
            .map_err(HubServiceError::StateStore)?
        {
            let _ = Self::restore_runtime_state(current.state, &config, &material)?;
        }
        let acquired = state_store
            .acquire_writer_async(&bootstrap_state)
            .await
            .map_err(HubServiceError::StateStore)?;
        let (service, handle) = Self::assemble_from_acquired(
            config,
            material,
            HubStateStoreHandle::Async(state_store),
            None,
            acquired,
        )?;
        service.persist_async().await?;
        Ok((service, handle))
    }

    fn assemble_from_acquired(
        config: HubServiceConfig,
        material: HubProvisionedMaterial,
        state_store: HubStateStoreHandle,
        state_lock: Option<StateDirectoryLock>,
        acquired: crate::v2_hub_state_store::DurableHubState,
    ) -> Result<(Self, HubHandle), HubServiceError> {
        let recovery_verifier = RecoveryVerifier::load_optional(&config.state_dir)
            .map_err(HubServiceError::OnlineRecovery)?;
        let writer = acquired.lease();
        let (device_id, registry, execution) =
            Self::restore_runtime_state(acquired.state, &config, &material)?;
        let committed_registry = registry.clone();
        let committed_execution = execution.clone();

        let ephemeral_refs = HubEphemeralRefRegistry::new(HubEphemeralRefLimits::default())
            .map_err(|_| HubServiceError::InvalidConfig("invalid ephemeral ref registry limits"))?;
        let managed_job_refs = HubManagedJobRefRegistry::new(HubManagedJobRefLimits::default())
            .map_err(|_| {
                HubServiceError::InvalidConfig("invalid managed-job ref registry limits")
            })?;
        let playwright_test_refs =
            HubManagedJobRefRegistry::new_with_prefix(HubManagedJobRefLimits::default(), "pwtest_")
                .map_err(|_| {
                    HubServiceError::InvalidConfig("invalid Playwright ref registry limits")
                })?;
        let session_slots = Arc::new(Semaphore::new(config.max_agent_sessions));
        let session_rate = crate::v2_limits::SlidingWindowRateLimit::new(
            config.max_agent_session_starts_per_minute,
            Duration::from_secs(60),
        )
        .map_err(|_| HubServiceError::InvalidConfig("invalid Agent session rate limit"))?;
        let inner = Arc::new(HubInner {
            config,
            material,
            device_id,
            state_store,
            _state_lock: state_lock,
            persistent: Mutex::new(PersistentHubState {
                registry,
                execution,
                writer,
                committed_registry,
                committed_execution,
            }),
            live: Mutex::new(None),
            observation_epoch: AtomicU64::new(0),
            draining: AtomicBool::new(false),
            writer_fenced: AtomicBool::new(false),
            semantic_constraint_snapshot: OnceLock::new(),
            last_checkpoint_bytes: AtomicUsize::new(0),
            session_slots,
            session_rate,
            recovery_verifier,
            recovery_runtime: Mutex::new(RecoveryRuntimeState::default()),
            ephemeral_refs: Mutex::new(ephemeral_refs),
            managed_job_refs: Mutex::new(managed_job_refs),
            playwright_test_refs: Mutex::new(playwright_test_refs),
        });
        let service = Self {
            inner: inner.clone(),
        };
        Ok((service, HubHandle { inner }))
    }

    pub fn device_id(&self) -> &str {
        &self.inner.device_id
    }

    async fn publicize_process_output_refs(
        &self,
        owner: &OperationOwner,
        operation_id: &str,
        generation: u64,
        capability_revision: u64,
        result: DeviceResult,
    ) -> Result<DeviceResult, HubServiceError> {
        let (output, incoming_public_refs, locators, shell) = match result {
            DeviceResult::Process {
                output,
                output_refs,
                agent_output_locators,
            } => (output, output_refs, agent_output_locators, false),
            DeviceResult::Shell {
                output,
                output_refs,
                agent_output_locators,
            } => (output, output_refs, agent_output_locators, true),
            other => return Ok(other),
        };

        // Public refs are Hub authority. An Agent may only return its private
        // locator metadata; accepting an Agent-supplied public ref would turn
        // an opaque identifier into forged northbound authority.
        if incoming_public_refs.is_some() {
            return Err(HubServiceError::UnexpectedResultType);
        }

        let mut public_refs = ProcessOutputRefs {
            stdout: None,
            stderr: None,
        };
        if let Some(locators) = locators {
            if locators.stdout.is_some() && !output.stdout_truncated
                || locators.stderr.is_some() && !output.stderr_truncated
            {
                return Err(HubServiceError::UnexpectedResultType);
            }
            let now_ms = unix_time_ms()?;
            let mut registry = self.inner.ephemeral_refs.lock().await;
            for (stream, locator) in [
                (ProcessOutputStream::Stdout, locators.stdout),
                (ProcessOutputStream::Stderr, locators.stderr),
            ] {
                let Some(locator) = locator else {
                    continue;
                };
                let kind = match stream {
                    ProcessOutputStream::Stdout => EphemeralDataKind::ProcessStdout,
                    ProcessOutputStream::Stderr => EphemeralDataKind::ProcessStderr,
                };
                if locator.retained_bytes == 0
                    || locator.retained_bytes
                        > u64::try_from(DEFAULT_MAX_RETAINED_OUTPUT_BYTES_PER_STREAM)
                            .map_err(|_| HubServiceError::UnexpectedResultType)?
                {
                    return Err(HubServiceError::UnexpectedResultType);
                }
                let minted = registry.mint(
                    owner.clone(),
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                    Some(operation_id),
                    kind,
                    &locator.locator,
                    locator.retained_bytes,
                    now_ms,
                );
                let public_ref = match minted {
                    Ok(public_ref) => Some(ProcessOutputRef {
                        output_ref: public_ref,
                        retained_bytes: locator.retained_bytes,
                        complete: locator.complete,
                    }),
                    Err(
                        HubEphemeralRefError::RefLimitExceeded
                        | HubEphemeralRefError::OwnerRefLimitExceeded
                        | HubEphemeralRefError::OwnerByteLimitExceeded
                        | HubEphemeralRefError::IdentifierCollision,
                    ) => {
                        tracing::warn!(
                            event = "v2_process_output_ref_refused",
                            operation_id,
                            device_id = %self.inner.device_id,
                            generation,
                            stream = match stream {
                                ProcessOutputStream::Stdout => "stdout",
                                ProcessOutputStream::Stderr => "stderr",
                            },
                            outcome = "inline_only",
                            error_code = minted.err().map(HubEphemeralRefError::safe_error_code).unwrap_or("ephemeral_ref_limit"),
                            "extended output public ref could not be minted; inline result remains authoritative"
                        );
                        None
                    }
                    Err(_) => return Err(HubServiceError::UnexpectedResultType),
                };
                match stream {
                    ProcessOutputStream::Stdout => public_refs.stdout = public_ref,
                    ProcessOutputStream::Stderr => public_refs.stderr = public_ref,
                }
            }
        }
        let public_refs = (public_refs.stdout.is_some() || public_refs.stderr.is_some())
            .then_some(Box::new(public_refs));
        Ok(if shell {
            DeviceResult::Shell {
                output,
                output_refs: public_refs,
                agent_output_locators: None,
            }
        } else {
            DeviceResult::Process {
                output,
                output_refs: public_refs,
                agent_output_locators: None,
            }
        })
    }

    fn persist_blocking(&self) -> Result<(), HubServiceError> {
        let mut persistent = self
            .inner
            .persistent
            .try_lock()
            .map_err(|_| HubServiceError::StateBusy)?;
        persist_locked_sync(&self.inner, &mut persistent)
    }

    async fn persist_async(&self) -> Result<(), HubServiceError> {
        let mut persistent = self.inner.persistent.lock().await;
        persist_locked(&self.inner, &mut persistent).await
    }

    async fn run_session(
        &self,
        mut inbound: Streaming<AgentFrame>,
        outbound: mpsc::Sender<Result<HubFrame, Status>>,
    ) -> Result<(), HubServiceError> {
        let hello = match next_agent(&mut inbound).await? {
            AgentToHub::Hello(hello) => hello,
            other => return Err(unexpected_agent_message("hello", &other)),
        };
        if self.inner.writer_fenced.load(Ordering::Acquire) {
            return Err(HubServiceError::StateBusy);
        }
        if self.inner.draining.load(Ordering::Acquire) {
            tracing::info!(
                event = "v2_agent_session_rejected",
                device_id = %self.inner.device_id,
                outcome = "rejected",
                error_code = "state_busy",
                "Agent session rejected because Hub shutdown drain is active"
            );
            return Err(HubServiceError::StateBusy);
        }
        if hello.device_id != self.inner.device_id {
            crate::v2_observability::agent_session_rejected(
                crate::v2_observability::SessionRejectReason::WrongDevice,
            );
            tracing::warn!(
                event = "v2_agent_session_rejected",
                device_id = %self.inner.device_id,
                outcome = "rejected",
                error_code = "wrong_device",
                "Agent session identity rejected"
            );
            return Err(HubServiceError::WrongDevice);
        }
        tracing::info!(
            event = "v2_agent_session_start",
            device_id = %self.inner.device_id,
            backend = %hello.capabilities.backend,
            outcome = "started",
            "Agent session handshake started"
        );
        let challenge = self.inner.material.hub_identity.challenge(&hello)?;
        send_hub(&outbound, HubToAgent::Challenge(challenge.clone())).await?;

        let proof = match next_agent(&mut inbound).await? {
            AgentToHub::Proof(proof) => proof,
            other => return Err(unexpected_agent_message("proof", &other)),
        };

        let session = {
            let mut persistent = self.inner.persistent.lock().await;
            verify_agent_proof(&persistent.registry, &hello, &challenge, &proof)?;
            let session = persistent
                .registry
                .connect(&self.inner.device_id, hello.capabilities.clone())?;
            persistent
                .execution
                .prune_terminal_before_generation(&self.inner.device_id, session.generation)?;
            // Generation advancement and safe replay-tombstone pruning must
            // survive a Hub crash before the Agent receives acceptance.
            persist_locked(&self.inner, &mut persistent).await?;
            session
        };

        let accepted_hub_time_ms = unix_time_ms()?;
        let accepted = self.inner.material.hub_identity.accept_session(
            &hello,
            &challenge,
            session.generation,
            session.capabilities.revision,
            accepted_hub_time_ms,
        )?;
        send_hub(&outbound, HubToAgent::Accepted(accepted)).await?;
        tracing::info!(
            event = "v2_agent_session_accepted",
            device_id = %self.inner.device_id,
            generation = session.generation,
            backend = %hello.capabilities.backend,
            outcome = "accepted",
            "Agent session accepted"
        );
        // Use the same monotonic-derived Hub clock for all grants in this
        // session. Re-reading wall time for each grant can make issued_at appear
        // a few milliseconds in the future relative to the Agent's signed
        // SessionAccepted clock anchor.
        let session_clock = TrustedSessionClock::new(accepted_hub_time_ms);

        let (command_tx, mut command_rx) = mpsc::channel(SESSION_QUEUE_DEPTH);
        let (supersede_tx, mut supersede_rx) = watch::channel(false);
        let prior = {
            let mut live = self.inner.live.lock().await;
            live.replace(LiveSession {
                generation: session.generation,
                capability_revision: session.capabilities.revision,
                command_tx,
                supersede: supersede_tx,
            })
        };
        if let Some(prior) = prior {
            tracing::info!(
                event = "v2_agent_session_superseded",
                device_id = %self.inner.device_id,
                generation = prior.generation,
                outcome = "superseded",
                "older Agent session superseded by a newer generation"
            );
            let _ = prior.supersede.send(true);
        }

        self.maybe_send_recovery_challenge(&outbound, session.generation, &session_clock)
            .await?;

        let result = self
            .run_session_loop(
                &mut inbound,
                outbound,
                hello,
                challenge,
                session.generation,
                session.capabilities.revision,
                &session_clock,
                &mut command_rx,
                &mut supersede_rx,
            )
            .await;
        self.cleanup_session(session.generation).await?;
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_session_loop(
        &self,
        inbound: &mut Streaming<AgentFrame>,
        outbound: mpsc::Sender<Result<HubFrame, Status>>,
        hello: AgentHello,
        challenge: HubChallenge,
        generation: u64,
        capability_revision: u64,
        session_clock: &TrustedSessionClock,
        command_rx: &mut mpsc::Receiver<HubRequest>,
        supersede_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), HubServiceError> {
        let mut pending: HashMap<String, PendingOperation> = HashMap::new();
        let mut queue_order: VecDeque<String> = VecDeque::new();
        let mut cancel_waiters: HashMap<
            String,
            oneshot::Sender<Result<CancellationDisposition, HubCommandError>>,
        > = HashMap::new();
        let mut backend_session_end_waiters: HashMap<String, BackendSessionEndWaiter> =
            HashMap::new();
        let mut handoff_waiters: HashMap<
            String,
            oneshot::Sender<Result<RemoteHandoffResponseKind, HubCommandError>>,
        > = HashMap::new();
        let heartbeat_deadline = tokio::time::sleep(self.inner.config.heartbeat_timeout);
        tokio::pin!(heartbeat_deadline);
        let reauth_deadline = tokio::time::sleep(
            self.inner.config.max_agent_session_lifetime
                - self.inner.config.agent_session_reauth_drain,
        );
        tokio::pin!(reauth_deadline);
        let session_hard_deadline =
            tokio::time::sleep(self.inner.config.max_agent_session_lifetime);
        tokio::pin!(session_hard_deadline);
        let mut session_reauth_requested = false;
        let mut generation_rollover_requested = false;
        // The durable execution controller still owns the semantic queue.
        // A promoted operation may wait here, not yet dispatched, while one
        // lifecycle control occupies the same Agent execution lane.
        let mut next_dispatch: Option<OperationRef> = None;
        let mut prefer_semantic = false;

        loop {
            let cleanup_in_flight = backend_session_end_waiters
                .values()
                .any(|waiter| waiter.sent);
            let semantic_in_flight = pending
                .values()
                .any(|operation| operation.envelope.is_some());
            if !cleanup_in_flight && !semantic_in_flight {
                // Wait for every already-admitted operation on the retired
                // context. Alternate eligible cleanup and semantic dispatch
                // when both exist, so neither side monopolizes the lane.
                let ready = if prefer_semantic && next_dispatch.is_some() {
                    None
                } else {
                    backend_session_end_waiters.iter_mut().find(|(id, waiter)| {
                        !waiter.sent && backend_session_end_ready(id, &pending)
                    })
                };
                if let Some((context_id, waiter)) = ready {
                    let remote = self.inner.material.hub_identity.backend_session_end(
                        &hello,
                        &challenge,
                        self.inner.device_id.clone(),
                        generation,
                        context_id.clone(),
                    )?;
                    send_hub(&outbound, HubToAgent::BackendSessionEnd(remote)).await?;
                    waiter.sent = true;
                    prefer_semantic = true;
                } else if let Some(operation) = next_dispatch.take() {
                    self.dispatch_next(
                        CompletionDecision::StartNext(operation),
                        &outbound,
                        &hello,
                        &challenge,
                        generation,
                        capability_revision,
                        session_clock,
                        &mut pending,
                        &mut queue_order,
                    )
                    .await?;
                    prefer_semantic = false;
                }
            }
            if !generation_rollover_requested
                && self.inner.last_checkpoint_bytes.load(Ordering::Acquire)
                    >= self.inner.config.checkpoint_generation_rollover_bytes
            {
                generation_rollover_requested = true;
                tracing::info!(
                    event = "v2_checkpoint_generation_rollover_requested",
                    device_id = %self.inner.device_id,
                    generation,
                    checkpoint_bytes = self.inner.last_checkpoint_bytes.load(Ordering::Acquire),
                    rollover_bytes = self.inner.config.checkpoint_generation_rollover_bytes,
                    outcome = "drain_existing",
                    "Hub checkpoint reached the generation rollover high-water mark; new operation admission is paused"
                );
            }
            if session_reauth_requested
                && pending.is_empty()
                && cancel_waiters.is_empty()
                && backend_session_end_waiters.is_empty()
                && handoff_waiters.is_empty()
            {
                tracing::info!(
                    event = "v2_agent_session_reauth",
                    device_id = %self.inner.device_id,
                    generation,
                    max_session_lifetime_secs = self.inner.config.max_agent_session_lifetime.as_secs(),
                    outcome = "reconnect",
                    "Agent session reauthentication drain completed; closing transport for a fresh handshake"
                );
                return Ok(());
            }
            if generation_rollover_requested
                && pending.is_empty()
                && backend_session_end_waiters.is_empty()
            {
                tracing::info!(
                    event = "v2_checkpoint_generation_rollover",
                    device_id = %self.inner.device_id,
                    generation,
                    checkpoint_bytes = self.inner.last_checkpoint_bytes.load(Ordering::Acquire),
                    outcome = "reconnect",
                    "Hub checkpoint high-water drain completed; closing Agent session for a fresh authenticated generation"
                );
                return Ok(());
            }

            tokio::select! {
                _ = &mut reauth_deadline, if !session_reauth_requested => {
                    session_reauth_requested = true;
                    crate::v2_observability::agent_session_reauth_requested();
                    tracing::warn!(
                        event = "v2_agent_session_reauth_requested",
                        device_id = %self.inner.device_id,
                        generation,
                        max_session_lifetime_secs = self.inner.config.max_agent_session_lifetime.as_secs(),
                        drain_window_secs = self.inner.config.agent_session_reauth_drain.as_secs(),
                        outcome = "drain_existing",
                        "Agent session is approaching its maximum lifetime; new operation admission is paused until a fresh handshake"
                    );
                }
                _ = &mut session_hard_deadline => {
                    crate::v2_observability::agent_session_lifetime_exceeded();
                    tracing::error!(
                        event = "v2_agent_session_lifetime_exceeded",
                        device_id = %self.inner.device_id,
                        generation,
                        max_session_lifetime_secs = self.inner.config.max_agent_session_lifetime.as_secs(),
                        pending_operations = pending.len(),
                        outcome = "terminated_fail_closed",
                        error_code = "session_lifetime_exceeded",
                        "Agent session reached its hard maximum lifetime; transport is being terminated"
                    );
                    return Ok(());
                }
                _ = &mut heartbeat_deadline => {
                    tracing::warn!(
                        event = "v2_hub_heartbeat_timeout",
                        device_id = %self.inner.device_id,
                        generation,
                        outcome = "reconnect",
                        error_code = "heartbeat_timeout",
                        "Agent heartbeat deadline expired"
                    );
                    return Err(HubServiceError::HeartbeatTimeout);
                }
                changed = supersede_rx.changed() => {
                    if changed.is_err() || *supersede_rx.borrow() {
                        return Ok(());
                    }
                }
                request = command_rx.recv() => {
                    let Some(request) = request else {
                        return Ok(());
                    };
                    match request {
                        HubRequest::Execute {
                            operation_id,
                            owner,
                            command,
                            metadata,
                            handoff,
                            reply,
                        } => {
                            if self.inner.draining.load(Ordering::Acquire) {
                                tracing::info!(
                                    event = "v2_operation_rejected",
                                    operation_id = %operation_id,
                                    device_id = %self.inner.device_id,
                                    generation,
                                    capability = crate::v2_observability::capability_name(command.capability()),
                                    outcome = "draining",
                                    error_code = "hub_draining",
                                    "operation rejected because Hub shutdown drain has started"
                                );
                                let _ = reply.send(Err(HubCommandError::Busy));
                                continue;
                            }
                            if session_reauth_requested {
                                tracing::info!(
                                    event = "v2_operation_rejected",
                                    operation_id = %operation_id,
                                    device_id = %self.inner.device_id,
                                    generation,
                                    capability = crate::v2_observability::capability_name(command.capability()),
                                    outcome = "session_reauthentication",
                                    error_code = "state_busy",
                                    "operation rejected while Hub drains the current Agent session for reauthentication"
                                );
                                let _ = reply.send(Err(HubCommandError::Busy));
                                continue;
                            }
                            if generation_rollover_requested {
                                tracing::info!(
                                    event = "v2_operation_rejected",
                                    operation_id = %operation_id,
                                    device_id = %self.inner.device_id,
                                    generation,
                                    capability = crate::v2_observability::capability_name(command.capability()),
                                    outcome = "generation_rollover",
                                    error_code = "state_busy",
                                    "operation rejected while Hub drains the current generation for checkpoint compaction"
                                );
                                let _ = reply.send(Err(HubCommandError::Busy));
                                continue;
                            }
                            if pending.contains_key(&operation_id) {
                                let _ = reply.send(Err(HubCommandError::OperationReplay));
                                continue;
                            }
                            let operation = OperationRef {
                                device_id: self.inner.device_id.clone(),
                                device_generation: generation,
                                operation_id: operation_id.clone(),
                            };
                            let expected_semantic_constraint_snapshot = metadata
                                .semantic_constraint
                                .as_ref()
                                .map(SemanticConstraintSnapshotIdentity::from_evidence);
                            let decision = {
                                let mut persistent = self.inner.persistent.lock().await;
                                match persistent.execution.prepare_with_metadata(
                                    operation,
                                    owner.clone(),
                                    command.capability(),
                                    *metadata,
                                    unix_time_ms()?,
                                ) {
                                    Ok(decision) => {
                                        let recovery_evidence_read = persistent
                                            .execution
                                            .is_recovery_evidence_read(&operation_id);
                                        persist_locked(&self.inner, &mut persistent).await?;
                                        Ok((decision, recovery_evidence_read))
                                    }
                                    Err(error) => Err(command_error_from_execution(error)),
                                }
                            };
                            let (decision, recovery_evidence_read) = match decision {
                                Ok(decision) => decision,
                                Err(error) => {
                                    tracing::warn!(
                                        event = "v2_operation_rejected",
                                        operation_id = %operation_id,
                                        device_id = %self.inner.device_id,
                                        generation,
                                        capability = crate::v2_observability::capability_name(command.capability()),
                                        outcome = "rejected",
                                        error_code = error.safe_error_code(),
                                        "operation admission rejected"
                                    );
                                    let _ = reply.send(Err(error));
                                    continue;
                                }
                            };
                            let admission_outcome = match &decision {
                                AdmissionDecision::StartNow(_) => "start_now",
                                AdmissionDecision::Queued { .. } => "queued",
                            };
                            tracing::info!(
                                event = "v2_operation_admitted",
                                operation_id = %operation_id,
                                device_id = %self.inner.device_id,
                                generation,
                                capability = crate::v2_observability::capability_name(command.capability()),
                                outcome = admission_outcome,
                                execution_lane = if recovery_evidence_read {
                                    "recovery_evidence_read"
                                } else {
                                    "normal"
                                },
                                "operation admitted"
                            );
                            pending.insert(operation_id.clone(), PendingOperation {
                                owner,
                                command: *command,
                                expected_semantic_constraint_snapshot,
                                handoff,
                                envelope: None,
                                reply,
                            });
                            match decision {
                                AdmissionDecision::StartNow(operation) => {
                                    next_dispatch = Some(operation);
                                }
                                AdmissionDecision::Queued { .. } => queue_order.push_back(operation_id),
                            }
                        }
                        HubRequest::Handoff { request_id, request, reply } => {
                            if handoff_waiters.contains_key(&request_id) {
                                let _ = reply.send(Err(HubCommandError::Rejected));
                                continue;
                            }
                            let remote = self.inner.material.hub_identity.remote_handoff_request(
                                &hello,
                                &challenge,
                                self.inner.device_id.clone(),
                                generation,
                                request_id.clone(),
                                request,
                            )?;
                            // Handoff authority is Agent-owned, but a stale Hub writer must not
                            // mutate it through an old live stream. Commit an unchanged authoritative
                            // snapshot under the current writer epoch immediately before enqueue.
                            self.fence_handoff_authority_change().await?;
                            handoff_waiters.insert(request_id, reply);
                            send_hub(&outbound, HubToAgent::HandoffRequest(remote)).await?;
                        }
                        HubRequest::Cancel { operation_id, owner, reply } => {
                            let decision = {
                                let mut persistent = self.inner.persistent.lock().await;
                                match persistent.execution.request_cancel(
                                    &operation_id,
                                    &owner,
                                    generation,
                                    unix_time_ms()?,
                                ) {
                                    Ok(decision) => {
                                        persist_locked(&self.inner, &mut persistent).await?;
                                        Ok(decision)
                                    }
                                    Err(error) => Err(command_error_from_execution(error)),
                                }
                            };
                            let decision = match decision {
                                Ok(decision) => decision,
                                Err(error) => {
                                    let _ = reply.send(Err(error));
                                    continue;
                                }
                            };
                            match decision {
                                CancellationDecision::CancelledBeforeDispatch { next } => {
                                    tracing::info!(
                                        event = "v2_cancellation_requested",
                                        operation_id = %operation_id,
                                        device_id = %self.inner.device_id,
                                        generation,
                                        outcome = "cancelled_before_dispatch",
                                        "operation cancelled before dispatch"
                                    );
                                    if let Some(operation) = pending.remove(&operation_id) {
                                        let _ = operation.reply.send(Err(HubCommandError::CancelledBeforeDispatch));
                                    }
                                    queue_order.retain(|queued| queued != &operation_id);
                                    let _ = reply.send(Ok(CancellationDisposition::CancelledBeforeExecution));
                                    if next_dispatch.as_ref().is_some_and(|op| op.operation_id == operation_id) {
                                        next_dispatch = None;
                                    }
                                    if let CompletionDecision::StartNext(operation) = next {
                                        next_dispatch = Some(operation);
                                    }
                                }
                                CancellationDecision::SendCancellation(operation) => {
                                    tracing::info!(
                                        event = "v2_cancellation_requested",
                                        operation_id = %operation.operation_id,
                                        device_id = %self.inner.device_id,
                                        generation,
                                        outcome = "propagated",
                                        "cancellation requested for dispatched operation"
                                    );
                                    let remote = self.inner.material.hub_identity.remote_cancel(
                                        &hello,
                                        &challenge,
                                        self.inner.device_id.clone(),
                                        generation,
                                        operation.operation_id.clone(),
                                    )?;
                                    cancel_waiters.insert(operation.operation_id, reply);
                                    send_hub(&outbound, HubToAgent::Cancel(remote)).await?;
                                }
                                CancellationDecision::AlreadyTerminal(_) => {
                                    let _ = reply.send(Ok(CancellationDisposition::AlreadyTerminal));
                                }
                            }
                        }
                        HubRequest::EndBackendSession { context_id, reply } => {
                            if backend_session_end_waiters.contains_key(&context_id) {
                                let _ = reply.send(Some(Err(HubCommandError::Rejected)));
                                continue;
                            }
                            // Bound outstanding lifecycle controls as well as
                            // semantic operations. No new execution lane.
                            if backend_session_end_waiters.len() >= MAX_BACKEND_SESSION_END_WAITERS {
                                let _ = reply.send(Some(Err(HubCommandError::Busy)));
                                continue;
                            }
                            backend_session_end_waiters.insert(context_id, BackendSessionEndWaiter { reply, sent: false });
                        }
                    }
                }
                message = inbound.message() => {
                    let frame = match message.map_err(HubServiceError::Status)? {
                        Some(frame) => frame,
                        None => {
                            return Ok(());
                        }
                    };
                    self.ensure_current_generation(generation).await?;
                    match decode_agent_frame(frame).map_err(HubServiceError::Carrier)? {
                        AgentToHub::Heartbeat(heartbeat) => {
                            {
                                let persistent = self.inner.persistent.lock().await;
                                verify_agent_heartbeat(&persistent.registry, &hello, &challenge, &heartbeat)?;
                            }
                            if heartbeat.device_generation != generation {
                                return Err(HubServiceError::StaleSession);
                            }
                            let ack = self.inner.material.hub_identity.heartbeat_ack(
                                &hello,
                                &challenge,
                                &heartbeat,
                                session_clock.now_ms(),
                            )?;
                            send_hub(&outbound, HubToAgent::HeartbeatAck(ack)).await?;
                            heartbeat_deadline.as_mut().reset(tokio::time::Instant::now() + self.inner.config.heartbeat_timeout);
                            self.maybe_send_recovery_challenge(
                                &outbound,
                                generation,
                                session_clock,
                            )
                            .await?;
                        }
                        AgentToHub::Result(result) => {
                            if let CompletionDecision::StartNext(operation) = self.handle_result(
                                result,
                                &outbound,
                                &hello,
                                &challenge,
                                generation,
                                capability_revision,
                                session_clock,
                                &mut pending,
                                &mut queue_order,
                            ).await? {
                                next_dispatch = Some(operation);
                            }
                        }
                        AgentToHub::ReconciliationReport(report) => {
                            self.handle_reconciliation_report(
                                report,
                                &hello,
                                &challenge,
                                generation,
                            )
                            .await?;
                        }
                        AgentToHub::BackendSessionEnded(ack) => {
                            {
                                let persistent = self.inner.persistent.lock().await;
                                verify_remote_backend_session_ended(
                                    &persistent.registry,
                                    &hello,
                                    &challenge,
                                    &ack,
                                )?;
                            }
                            if ack.device_generation != generation {
                                return Err(HubServiceError::StaleSession);
                            }
                            let Some(waiter) = backend_session_end_waiters.remove(&ack.context_id).filter(|waiter| waiter.sent) else {
                                return Err(HubServiceError::UnexpectedMessage {
                                    expected: "backend_session_end_ack",
                                    got: "unmatched_backend_session_end_ack",
                                });
                            };
                            let _ = waiter.reply.send(Some(Ok(ack.ended)));
                        }
                        AgentToHub::RecoveryAuthorization(authorization) => {
                            let disposition = self
                                .handle_recovery_authorization(
                                    authorization,
                                    &outbound,
                                    generation,
                                    session_clock,
                                )
                                .await?;
                            if disposition == RecoverySessionDisposition::Reconnect {
                                tracing::info!(
                                    event = "v2_recovery_generation_rollover_requested",
                                    device_id = %self.inner.device_id,
                                    generation,
                                    outcome = "reconnect",
                                    "current-state acceptance requires a fresh Agent generation before mutation resume"
                                );
                                return Ok(());
                            }
                        }
                        AgentToHub::HandoffResponse(response) => {
                            {
                                let persistent = self.inner.persistent.lock().await;
                                verify_remote_handoff_response(
                                    &persistent.registry,
                                    &hello,
                                    &challenge,
                                    &response,
                                )?;
                            }
                            if response.device_generation != generation {
                                return Err(HubServiceError::StaleSession);
                            }
                            let Some(reply) = handoff_waiters.remove(&response.request_id) else {
                                return Err(HubServiceError::UnexpectedMessage {
                                    expected: "handoff_response",
                                    got: "unmatched_handoff_response",
                                });
                            };
                            let _ = reply.send(Ok(response.response));
                        }
                        AgentToHub::IndeterminateAck(ack) => {
                            self.handle_indeterminate_ack(
                                ack,
                                &outbound,
                                &hello,
                                &challenge,
                                generation,
                                session_clock,
                                &mut pending,
                                &mut queue_order,
                            ).await?;
                        }
                        AgentToHub::CancellationAck(ack) => {
                            self.handle_cancellation_ack(
                                ack,
                                &outbound,
                                &hello,
                                &challenge,
                                generation,
                                session_clock,
                                &mut pending,
                                &mut queue_order,
                                &mut cancel_waiters,
                            ).await?;
                        }
                        other => return Err(unexpected_agent_message("session_message", &other)),
                    }
                }
            }
        }
    }

    async fn fence_handoff_authority_change(&self) -> Result<(), HubServiceError> {
        if self.inner.writer_fenced.load(Ordering::Acquire) {
            return Err(HubServiceError::StateBusy);
        }
        let mut persistent = self.inner.persistent.lock().await;
        persist_locked(&self.inner, &mut persistent).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_operation(
        &self,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        hello: &AgentHello,
        challenge: &HubChallenge,
        generation: u64,
        capability_revision: u64,
        session_clock: &TrustedSessionClock,
        operation_id: &str,
        pending: &mut HashMap<String, PendingOperation>,
    ) -> Result<DispatchOutcome, HubServiceError> {
        let _latency = crate::v2_observability::StageTimer::start(
            crate::v2_observability::LatencyStage::HubDispatch,
        );
        let (owner, device_command, expected_semantic_constraint_snapshot, handoff) = {
            let operation = pending
                .get(operation_id)
                .ok_or(HubServiceError::PendingOperationMissing)?;
            (
                operation.owner.clone(),
                operation.command.clone(),
                operation.expected_semantic_constraint_snapshot.clone(),
                operation.handoff.clone(),
            )
        };
        if self.inner.draining.load(Ordering::Acquire) {
            return self
                .cancel_for_shutdown_drain(operation_id, &owner, generation, pending)
                .await;
        }

        let command = CommandEnvelope {
            schema_version: CONTROL_SCHEMA_VERSION,
            device_id: self.inner.device_id.clone(),
            device_generation: generation,
            capability_revision,
            operation_id: operation_id.to_owned(),
            command: device_command,
        };
        let grant_result = {
            let _latency = crate::v2_observability::StageTimer::start(
                crate::v2_observability::LatencyStage::HubGrantSigning,
            );
            self.inner
                .material
                .grant_signer
                .issue_for_device_capability(
                    &self.inner.device_id,
                    command.command.capability(),
                    session_clock
                        .now_ms()
                        .saturating_sub(GRANT_ISSUED_AT_SAFETY_MS),
                    DEFAULT_GRANT_TTL_MS,
                )
                .await
        };
        let grant = match grant_result {
            Ok(grant) => grant,
            Err(error) => {
                return self
                    .reject_for_grant_signer(operation_id, &owner, generation, pending, &error)
                    .await;
            }
        };
        let dispatch_binding = if command.command.is_read_only() {
            None
        } else {
            Some(OperationDispatchBinding::new(
                capability_revision,
                grant.payload.grant_id.clone(),
            )?)
        };
        let remote = self
            .inner
            .material
            .hub_identity
            .remote_command_with_handoff(hello, challenge, command.clone(), grant, handoff)?;

        // Re-check the drain gate immediately before the durable side-effect boundary.
        if self.inner.draining.load(Ordering::Acquire) {
            return self
                .cancel_for_shutdown_drain(operation_id, &owner, generation, pending)
                .await;
        }

        if !semantic_constraint_snapshot_is_current(
            &self.inner,
            expected_semantic_constraint_snapshot.as_ref(),
        ) {
            return self
                .reject_for_semantic_constraint_snapshot(operation_id, &owner, generation, pending)
                .await;
        }

        // Persist `Dispatched` before putting bytes on the network. A crash after
        // this point can conservatively restore as indeterminate, but can never
        // restore a command that may have executed as runnable.
        {
            let mut persistent = self.inner.persistent.lock().await;
            persistent.execution.mark_dispatched_with_binding(
                operation_id,
                &owner,
                generation,
                dispatch_binding.clone(),
                unix_time_ms()?,
            )?;
            persist_locked(&self.inner, &mut persistent).await?;
        }
        let capability = command.command.capability();
        pending
            .get_mut(operation_id)
            .ok_or(HubServiceError::PendingOperationMissing)?
            .envelope = Some(command);

        match send_command_hub(outbound, HubToAgent::Command(remote)).await {
            Ok(()) => {
                tracing::info!(
                    event = "v2_operation_dispatched",
                    operation_id,
                    device_id = %self.inner.device_id,
                    generation,
                    capability = crate::v2_observability::capability_name(capability),
                    outcome = "dispatched",
                    "operation dispatched to Agent"
                );
                Ok(DispatchOutcome::Sent)
            }
            Err(failure) => {
                let Some(binding) = dispatch_binding.as_ref() else {
                    return Err(failure.into_service_error());
                };
                let evidence = failure.evidence();
                let next = self
                    .commit_hub_pre_enqueue_non_delivery(
                        operation_id,
                        &owner,
                        generation,
                        binding,
                        evidence,
                    )
                    .await?;

                if let Some(operation) = pending.remove(operation_id) {
                    let _ = operation
                        .reply
                        .send(Err(HubCommandError::ConfirmedNotExecuted));
                }

                tracing::warn!(
                    event = "v2_operation_pre_enqueue_non_delivery",
                    operation_id,
                    device_id = %self.inner.device_id,
                    generation,
                    capability = crate::v2_observability::capability_name(capability),
                    outcome = "confirmed_not_executed",
                    error_code = failure.safe_error_code(),
                    evidence = ?evidence,
                    old_operation_replayed = false,
                    "Hub authoritatively proved the command was not accepted by the outbound path"
                );

                if failure.closes_session() {
                    Err(HubServiceError::OutboundClosed)
                } else {
                    Ok(DispatchOutcome::Rejected(next))
                }
            }
        }
    }

    async fn commit_hub_pre_enqueue_non_delivery(
        &self,
        operation_id: &str,
        owner: &OperationOwner,
        generation: u64,
        dispatch_binding: &OperationDispatchBinding,
        evidence: ExecutionEvidence,
    ) -> Result<CompletionDecision, HubServiceError> {
        let now_ms = unix_time_ms()?;
        let mut persistent = self.inner.persistent.lock().await;
        let mut candidate = persistent.execution.clone();
        let (next, _) = candidate.resolve_hub_pre_enqueue_non_delivery(
            operation_id,
            owner,
            generation,
            dispatch_binding,
            evidence,
            now_ms,
        )?;

        if let Err(error) =
            persist_execution_candidate_locked(&self.inner, &mut persistent, candidate).await
        {
            tracing::error!(
                event = "v2_pre_enqueue_non_delivery_commit_failed",
                operation_id,
                device_id = %self.inner.device_id,
                generation,
                outcome = "failed_closed",
                error_code = error.safe_error_code(),
                "Hub pre-enqueue non-delivery proof could not be committed; operation remains fail-closed"
            );
            return Err(error);
        }
        Ok(next)
    }

    async fn reject_for_semantic_constraint_snapshot(
        &self,
        operation_id: &str,
        owner: &OperationOwner,
        generation: u64,
        pending: &mut HashMap<String, PendingOperation>,
    ) -> Result<DispatchOutcome, HubServiceError> {
        let next = {
            let mut persistent = self.inner.persistent.lock().await;
            let decision = persistent.execution.request_cancel(
                operation_id,
                owner,
                generation,
                unix_time_ms()?,
            )?;
            persist_locked(&self.inner, &mut persistent).await?;
            match decision {
                CancellationDecision::CancelledBeforeDispatch { next } => next,
                CancellationDecision::AlreadyTerminal(_) => CompletionDecision::Idle,
                CancellationDecision::SendCancellation(_) => {
                    return Err(HubServiceError::StateBusy);
                }
            }
        };
        if let Some(operation) = pending.remove(operation_id) {
            let _ = operation
                .reply
                .send(Err(HubCommandError::SemanticConstraintSnapshotStale));
        }
        tracing::warn!(
            event = "v2_semantic_constraint_snapshot_stale",
            operation_id,
            device_id = %self.inner.device_id,
            generation,
            outcome = "cancelled_before_dispatch",
            error_code = "semantic_constraint_snapshot_stale",
            "semantic constraint snapshot changed before provider dispatch"
        );
        Ok(DispatchOutcome::Rejected(next))
    }

    async fn reject_for_grant_signer(
        &self,
        operation_id: &str,
        owner: &OperationOwner,
        generation: u64,
        pending: &mut HashMap<String, PendingOperation>,
        error: &GrantSignerError,
    ) -> Result<DispatchOutcome, HubServiceError> {
        let next = {
            let mut persistent = self.inner.persistent.lock().await;
            let decision = persistent.execution.request_cancel(
                operation_id,
                owner,
                generation,
                unix_time_ms()?,
            )?;
            persist_locked(&self.inner, &mut persistent).await?;
            match decision {
                CancellationDecision::CancelledBeforeDispatch { next } => next,
                CancellationDecision::AlreadyTerminal(_) => CompletionDecision::Idle,
                CancellationDecision::SendCancellation(_) => {
                    return Err(HubServiceError::StateBusy);
                }
            }
        };
        if let Some(operation) = pending.remove(operation_id) {
            let _ = operation
                .reply
                .send(Err(HubCommandError::GrantSigningUnavailable));
        }
        crate::v2_observability::grant_signing_failed();
        tracing::error!(
            event = "v2_grant_signing_failed",
            operation_id,
            device_id = %self.inner.device_id,
            generation,
            outcome = "cancelled_before_dispatch",
            error_code = error.safe_error_code(),
            "grant signer did not authorize a token; operation cancelled before Agent dispatch"
        );
        Ok(DispatchOutcome::Rejected(next))
    }

    async fn cancel_for_shutdown_drain(
        &self,
        operation_id: &str,
        owner: &OperationOwner,
        generation: u64,
        pending: &mut HashMap<String, PendingOperation>,
    ) -> Result<DispatchOutcome, HubServiceError> {
        let next = {
            let mut persistent = self.inner.persistent.lock().await;
            let decision = persistent.execution.request_cancel(
                operation_id,
                owner,
                generation,
                unix_time_ms()?,
            )?;
            persist_locked(&self.inner, &mut persistent).await?;
            match decision {
                CancellationDecision::CancelledBeforeDispatch { next } => next,
                CancellationDecision::AlreadyTerminal(_) => CompletionDecision::Idle,
                CancellationDecision::SendCancellation(_) => {
                    return Err(HubServiceError::StateBusy);
                }
            }
        };
        if let Some(operation) = pending.remove(operation_id) {
            let _ = operation
                .reply
                .send(Err(HubCommandError::CancelledBeforeDispatch));
        }
        tracing::info!(
            event = "v2_operation_rejected",
            operation_id,
            device_id = %self.inner.device_id,
            generation,
            outcome = "draining",
            error_code = "hub_draining",
            "undispatched operation cancelled during Hub shutdown drain"
        );
        Ok(DispatchOutcome::Rejected(next))
    }

    async fn handle_reconciliation_report(
        &self,
        report: RemoteReconciliationReport,
        hello: &AgentHello,
        challenge: &HubChallenge,
        generation: u64,
    ) -> Result<(), HubServiceError> {
        if report.reporting_generation != generation {
            return Err(HubServiceError::StaleSession);
        }
        let now_ms = unix_time_ms()?;
        let mut persistent = self.inner.persistent.lock().await;
        verify_remote_reconciliation_report(&persistent.registry, hello, challenge, &report)?;

        // Reconciliation is deliberately transactional with respect to durable Hub
        // state. The live authoritative controller is not changed until a complete
        // candidate state has been committed to disk.
        let mut candidate = persistent.execution.clone();
        let mut resolved = Vec::new();
        let mut operator_required = Vec::new();

        for evidence in &report.terminal_evidence {
            let operation_id = evidence.operation.operation_id.as_str();
            if candidate.state(operation_id) != Some(HubOperationState::Indeterminate) {
                // Old evidence can remain in the bounded Agent journal across later
                // reconnects. A terminal/unknown operation is therefore an
                // idempotent stale duplicate, never a reason to replay or mutate.
                continue;
            }

            if evidence.operation.device_id != self.inner.device_id
                || evidence.operation.device_generation >= generation
            {
                candidate.mark_reconciliation_operator_required(operation_id)?;
                operator_required.push(operation_id.to_owned());
                continue;
            }

            match candidate.reconcile_authoritative_terminal(evidence, now_ms) {
                Ok((_next, receipt)) => {
                    resolved.push((
                        operation_id.to_owned(),
                        evidence.capability,
                        receipt.terminal_state,
                    ));
                }
                Err(crate::v2_m0_execution::ExecutionError::OwnershipFenceMismatch)
                | Err(crate::v2_m0_execution::ExecutionError::InvalidOperation)
                | Err(crate::v2_m0_execution::ExecutionError::InvalidTransition) => {
                    // A signed Agent claim that does not exactly bind to the Hub's
                    // operation/device/generation/fence/capability record is not
                    // authoritative for this quarantine. Escalate; never retry.
                    candidate.mark_reconciliation_operator_required(operation_id)?;
                    operator_required.push(operation_id.to_owned());
                }
                Err(error) => return Err(HubServiceError::Execution(error)),
            }
        }

        // The report is the Agent's complete bounded authoritative journal for
        // this newly authenticated session. If an auto-reconciling quarantine has
        // no exact proof in it, no protocol-defined proof source remains in this
        // Agent state; retain quarantine and surface an explicit evidence gap.
        let remaining = candidate.quarantine_inspections()?;
        let mut evidence_gaps = Vec::new();
        for inspection in remaining {
            if inspection.operation.device_id == self.inner.device_id
                && inspection.reconciliation_status == ReconciliationStatus::AutoReconciling
            {
                candidate.mark_reconciliation_evidence_gap(&inspection.operation.operation_id)?;
                evidence_gaps.push(inspection.operation.operation_id);
            }
        }

        persist_execution_candidate_locked(&self.inner, &mut persistent, candidate).await?;
        // Only now can quarantine disappear from the live authoritative state.
        drop(persistent);

        for (operation_id, capability, terminal_state) in resolved {
            tracing::info!(
                event = "v2_operation_auto_resolved",
                operation_id,
                device_id = %self.inner.device_id,
                generation,
                capability = crate::v2_observability::capability_name(capability),
                terminal_state = ?terminal_state,
                outcome = "auto_resolved",
                "authoritative Agent terminal evidence reconciled quarantined operation without replay"
            );
        }
        for operation_id in operator_required {
            tracing::warn!(
                event = "v2_operation_reconciliation_operator_required",
                operation_id,
                device_id = %self.inner.device_id,
                generation,
                outcome = "operator_required",
                error_code = "reconciliation_binding_mismatch",
                "signed reconciliation evidence did not match the exact Hub authority binding; quarantine retained"
            );
        }
        for operation_id in evidence_gaps {
            tracing::warn!(
                event = "v2_operation_reconciliation_evidence_gap",
                operation_id,
                device_id = %self.inner.device_id,
                generation,
                outcome = "unrecoverable_evidence_gap",
                error_code = "reconciliation_evidence_unavailable",
                "Agent journal has no authoritative terminal proof for quarantined operation; quarantine retained"
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_result(
        &self,
        result: RemoteResult,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        hello: &AgentHello,
        challenge: &HubChallenge,
        generation: u64,
        capability_revision: u64,
        session_clock: &TrustedSessionClock,
        pending: &mut HashMap<String, PendingOperation>,
        queue_order: &mut VecDeque<String>,
    ) -> Result<CompletionDecision, HubServiceError> {
        {
            let persistent = self.inner.persistent.lock().await;
            verify_remote_result(&persistent.registry, hello, challenge, &result)?;
        }
        let operation_id = result.result.operation_id.clone();
        if !pending.contains_key(&operation_id) {
            crate::v2_observability::stale_result_rejected();
            tracing::warn!(
                event = "v2_stale_result_rejected",
                operation_id = %operation_id,
                device_id = %self.inner.device_id,
                generation,
                outcome = "rejected",
                error_code = "pending_operation_missing",
                "verified result has no pending operation in this session"
            );
            return Err(HubServiceError::PendingOperationMissing);
        }
        let operation = pending
            .get(&operation_id)
            .ok_or(HubServiceError::PendingOperationMissing)?;
        let command = operation
            .envelope
            .as_ref()
            .ok_or(HubServiceError::PendingOperationMissing)?;
        validate_command_result(command, &result.result)?;
        let owner = operation.owner.clone();
        let capability = operation.command.capability();
        let device_result = self
            .publicize_process_output_refs(
                &owner,
                &operation_id,
                generation,
                capability_revision,
                result.result.result.clone(),
            )
            .await?;

        if matches!(
            device_result,
            DeviceResult::Error {
                code: crate::v2_m0::DeviceErrorCode::BackendOutcomeIndeterminate
            }
        ) {
            let recovery_evidence_read = {
                let persistent = self.inner.persistent.lock().await;
                persistent
                    .execution
                    .is_recovery_evidence_read(&operation_id)
            };
            if recovery_evidence_read {
                let (next, _receipt) = {
                    let mut persistent = self.inner.persistent.lock().await;
                    let settled = persistent
                        .execution
                        .mark_recovery_read_interrupted(&operation_id, unix_time_ms()?)?;
                    persist_locked(&self.inner, &mut persistent).await?;
                    settled
                };
                crate::v2_observability::operation_completed(
                    capability,
                    crate::v2_observability::OperationOutcome::Failed,
                );
                tracing::warn!(
                    event = "v2_recovery_evidence_read_failed",
                    operation_id = %operation_id,
                    device_id = %self.inner.device_id,
                    generation,
                    capability = crate::v2_observability::capability_name(capability),
                    outcome = "failed_safe",
                    error_code = "backend_outcome_unproven",
                    "recovery evidence read failed without changing the existing quarantine"
                );
                if let Some(operation) = pending.remove(&operation_id) {
                    let _ = operation.reply.send(Err(HubCommandError::Remote(
                        crate::v2_m0::DeviceErrorCode::BackendOutcomeIndeterminate,
                    )));
                }
                return Ok(next);
            }
            let cancelled_queued = {
                let mut persistent = self.inner.persistent.lock().await;
                persistent.execution.mark_indeterminate(
                    &operation_id,
                    &owner,
                    generation,
                    IndeterminateReason::BackendOutcomeUnproven,
                    unix_time_ms()?,
                )?;
                let cancelled: Vec<_> = pending
                    .keys()
                    .filter(|pending_id| {
                        pending_id.as_str() != operation_id
                            && persistent.execution.state(pending_id)
                                == Some(HubOperationState::Cancelled)
                    })
                    .cloned()
                    .collect();
                persist_locked(&self.inner, &mut persistent).await?;
                cancelled
            };
            for cancelled_id in cancelled_queued {
                queue_order.retain(|queued| queued != &cancelled_id);
                if let Some(operation) = pending.remove(&cancelled_id) {
                    let _ = operation
                        .reply
                        .send(Err(HubCommandError::CancelledBeforeDispatch));
                }
            }
            if let Some(operation) = pending.remove(&operation_id) {
                let _ = operation
                    .reply
                    .send(Err(HubCommandError::DeviceIndeterminate {
                        operation_id: operation_id.clone(),
                    }));
            }
            crate::v2_observability::operation_indeterminate(
                IndeterminateReason::BackendOutcomeUnproven,
            );
            emit_quarantine_created_alert(
                &operation_id,
                &self.inner.device_id,
                generation,
                Some(capability),
                IndeterminateReason::BackendOutcomeUnproven,
            );
            tracing::warn!(
                event = "v2_operation_indeterminate",
                operation_id = %operation_id,
                device_id = %self.inner.device_id,
                generation,
                capability = crate::v2_observability::capability_name(capability),
                outcome = "quarantined",
                indeterminate_reason = crate::v2_observability::indeterminate_reason_name(
                    IndeterminateReason::BackendOutcomeUnproven
                ),
                error_code = "backend_outcome_unproven",
                "backend returned no proof of completion after a mutating dispatch; device quarantined"
            );
            self.maybe_send_recovery_challenge(outbound, generation, session_clock)
                .await?;
            return Ok(CompletionDecision::Idle);
        }

        let (terminal_state, evidence) = terminal_evidence_for_device_result(&device_result)
            .ok_or(HubServiceError::UnexpectedResultType)?;
        let recoverable_result = recoverable_result_for(capability, &device_result);
        let (next, receipt) = {
            let mut persistent = self.inner.persistent.lock().await;
            let settled = persistent.execution.finalize(
                &operation_id,
                &owner,
                generation,
                terminal_state,
                evidence,
                unix_time_ms()?,
            )?;
            if let Some(result) = recoverable_result {
                persistent.execution.attach_recoverable_result(
                    &operation_id,
                    &owner,
                    generation,
                    result,
                )?;
            }
            persist_locked(&self.inner, &mut persistent).await?;
            settled
        };
        let outcome = match terminal_state {
            HubOperationState::Completed => crate::v2_observability::OperationOutcome::Completed,
            HubOperationState::Cancelled => crate::v2_observability::OperationOutcome::Cancelled,
            _ => crate::v2_observability::OperationOutcome::Failed,
        };
        crate::v2_observability::operation_completed(capability, outcome);
        tracing::info!(
            event = if terminal_state == HubOperationState::Completed {
                "v2_operation_completed"
            } else {
                "v2_operation_failed"
            },
            operation_id = %operation_id,
            device_id = %self.inner.device_id,
            generation,
            capability = crate::v2_observability::capability_name(capability),
            outcome = match outcome {
                crate::v2_observability::OperationOutcome::Completed => "completed",
                crate::v2_observability::OperationOutcome::Failed => "failed",
                crate::v2_observability::OperationOutcome::Cancelled => "cancelled",
            },
            "operation reached a durable terminal state"
        );
        if let Some(operation) = pending.remove(&operation_id) {
            let response = match device_result {
                DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
                result => Ok(HubCommandResult {
                    operation_id: operation_id.clone(),
                    result,
                    receipt,
                }),
            };
            let _ = operation.reply.send(response);
        }
        Ok(next)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_next(
        &self,
        next: CompletionDecision,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        hello: &AgentHello,
        challenge: &HubChallenge,
        generation: u64,
        capability_revision: u64,
        session_clock: &TrustedSessionClock,
        pending: &mut HashMap<String, PendingOperation>,
        queue_order: &mut VecDeque<String>,
    ) -> Result<(), HubServiceError> {
        let mut next = next;
        while let CompletionDecision::StartNext(operation) = next {
            queue_order.retain(|queued| queued != &operation.operation_id);
            match self
                .dispatch_operation(
                    outbound,
                    hello,
                    challenge,
                    generation,
                    capability_revision,
                    session_clock,
                    &operation.operation_id,
                    pending,
                )
                .await?
            {
                DispatchOutcome::Sent => break,
                DispatchOutcome::Rejected(following) => next = following,
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_indeterminate_ack(
        &self,
        ack: RemoteIndeterminateAck,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        hello: &AgentHello,
        challenge: &HubChallenge,
        generation: u64,
        session_clock: &TrustedSessionClock,
        pending: &mut HashMap<String, PendingOperation>,
        queue_order: &mut VecDeque<String>,
    ) -> Result<(), HubServiceError> {
        if ack.device_generation != generation {
            return Err(HubServiceError::StaleSession);
        }
        {
            let persistent = self.inner.persistent.lock().await;
            verify_remote_indeterminate_ack(&persistent.registry, hello, challenge, &ack)?;
        }
        let reason = match ack.cause {
            RemoteIndeterminateCause::BackendTimedOut => IndeterminateReason::BackendTimedOut,
        };
        let existing_state = {
            let persistent = self.inner.persistent.lock().await;
            persistent.execution.state(&ack.operation_id)
        };
        if matches!(
            existing_state,
            Some(
                HubOperationState::Indeterminate
                    | HubOperationState::Completed
                    | HubOperationState::Failed
                    | HubOperationState::Cancelled
            )
        ) {
            tracing::warn!(
                event = "v2_hub_late_indeterminate_ack_ignored",
                operation_id = %ack.operation_id,
                ?existing_state,
                indeterminate_reason = crate::v2_observability::indeterminate_reason_name(reason),
                "verified late/duplicate indeterminate acknowledgement cannot mutate terminal or quarantined state"
            );
            return Ok(());
        }

        let operation = pending
            .get(&ack.operation_id)
            .ok_or(HubServiceError::PendingOperationMissing)?;
        let owner = operation.owner.clone();
        let capability = operation.command.capability();
        let recovery_evidence_read = {
            let persistent = self.inner.persistent.lock().await;
            persistent
                .execution
                .is_recovery_evidence_read(&ack.operation_id)
        };

        let cancelled_queued = {
            let mut persistent = self.inner.persistent.lock().await;
            if !matches!(
                persistent.execution.state(&ack.operation_id),
                Some(HubOperationState::Dispatched | HubOperationState::CancelRequested)
            ) {
                return Err(HubServiceError::StateBusy);
            }
            if recovery_evidence_read {
                let _ = persistent
                    .execution
                    .mark_recovery_read_interrupted(&ack.operation_id, unix_time_ms()?)?;
            } else {
                persistent.execution.mark_indeterminate(
                    &ack.operation_id,
                    &owner,
                    generation,
                    reason,
                    unix_time_ms()?,
                )?;
            }
            let cancelled: Vec<_> = pending
                .keys()
                .filter(|operation_id| {
                    operation_id.as_str() != ack.operation_id
                        && persistent.execution.state(operation_id)
                            == Some(HubOperationState::Cancelled)
                })
                .cloned()
                .collect();
            persist_locked(&self.inner, &mut persistent).await?;
            cancelled
        };

        for operation_id in cancelled_queued {
            queue_order.retain(|queued| queued != &operation_id);
            if let Some(operation) = pending.remove(&operation_id) {
                let _ = operation
                    .reply
                    .send(Err(HubCommandError::CancelledBeforeDispatch));
            }
        }
        queue_order.retain(|queued| queued != &ack.operation_id);
        if let Some(operation) = pending.remove(&ack.operation_id) {
            let response = if recovery_evidence_read {
                Err(HubCommandError::Remote(
                    crate::v2_m0::DeviceErrorCode::BackendOutcomeIndeterminate,
                ))
            } else {
                Err(HubCommandError::DeviceIndeterminate {
                    operation_id: ack.operation_id.clone(),
                })
            };
            let _ = operation.reply.send(response);
        }

        if recovery_evidence_read {
            crate::v2_observability::operation_completed(
                capability,
                crate::v2_observability::OperationOutcome::Failed,
            );
            tracing::warn!(
                event = "v2_recovery_evidence_read_failed",
                operation_id = %ack.operation_id,
                device_id = %self.inner.device_id,
                generation,
                outcome = "failed_safe",
                error_code = "backend_timed_out",
                "recovery evidence read timed out without changing an existing quarantine"
            );
        } else {
            crate::v2_observability::operation_indeterminate(reason);
            emit_quarantine_created_alert(
                &ack.operation_id,
                &self.inner.device_id,
                generation,
                Some(capability),
                reason,
            );
            tracing::warn!(
                event = "v2_operation_indeterminate",
                operation_id = %ack.operation_id,
                device_id = %self.inner.device_id,
                generation,
                capability = crate::v2_observability::capability_name(capability),
                outcome = "quarantined",
                indeterminate_reason = crate::v2_observability::indeterminate_reason_name(reason),
                error_code = "backend_timed_out",
                "signed Agent acknowledgement preserved backend timeout as the indeterminate cause"
            );
            self.maybe_send_recovery_challenge(outbound, generation, session_clock)
                .await?;
        }
        Ok(())
    }

    // Cancellation verification needs both authenticated-session context and the two
    // operation waiter maps; keep that state explicit instead of hiding it in a broad context bag.
    #[allow(clippy::too_many_arguments)]
    async fn handle_cancellation_ack(
        &self,
        ack: RemoteCancellationAck,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        hello: &AgentHello,
        challenge: &HubChallenge,
        generation: u64,
        session_clock: &TrustedSessionClock,
        pending: &mut HashMap<String, PendingOperation>,
        queue_order: &mut VecDeque<String>,
        cancel_waiters: &mut HashMap<
            String,
            oneshot::Sender<Result<CancellationDisposition, HubCommandError>>,
        >,
    ) -> Result<(), HubServiceError> {
        if ack.device_generation != generation {
            return Err(HubServiceError::StaleSession);
        }
        {
            let persistent = self.inner.persistent.lock().await;
            verify_remote_cancellation_ack(&persistent.registry, hello, challenge, &ack)?;
        }
        tracing::info!(
            event = "v2_cancellation_acknowledged",
            operation_id = %ack.operation_id,
            device_id = %self.inner.device_id,
            generation,
            outcome = crate::v2_observability::cancellation_disposition_name(&ack.disposition),
            "Agent cancellation acknowledgement verified"
        );
        if ack.disposition == CancellationDisposition::IndeterminateAfterPropagation
            && !pending.contains_key(&ack.operation_id)
        {
            let state = {
                let persistent = self.inner.persistent.lock().await;
                persistent.execution.state(&ack.operation_id)
            };
            if matches!(
                state,
                Some(
                    HubOperationState::Indeterminate
                        | HubOperationState::Completed
                        | HubOperationState::Failed
                        | HubOperationState::Cancelled
                )
            ) {
                tracing::warn!(
                    event = "v2_hub_late_cancellation_ack_ignored",
                    operation_id = %ack.operation_id,
                    ?state,
                    "verified late/duplicate cancellation acknowledgement cannot mutate terminal or quarantined state"
                );
                if let Some(waiter) = cancel_waiters.remove(&ack.operation_id) {
                    let _ = waiter.send(Ok(ack.disposition));
                }
                return Ok(());
            }
        }
        if ack.disposition == CancellationDisposition::IndeterminateAfterPropagation {
            let owner = pending
                .get(&ack.operation_id)
                .ok_or(HubServiceError::PendingOperationMissing)?
                .owner
                .clone();
            let recovery_capability = pending
                .get(&ack.operation_id)
                .ok_or(HubServiceError::PendingOperationMissing)?
                .command
                .capability();
            let recovery_evidence_read = {
                let persistent = self.inner.persistent.lock().await;
                persistent
                    .execution
                    .is_recovery_evidence_read(&ack.operation_id)
            };
            let cancelled_queued = {
                let mut persistent = self.inner.persistent.lock().await;
                if matches!(
                    persistent.execution.state(&ack.operation_id),
                    Some(HubOperationState::Dispatched | HubOperationState::CancelRequested)
                ) {
                    if recovery_evidence_read {
                        let _ = persistent
                            .execution
                            .mark_recovery_read_interrupted(&ack.operation_id, unix_time_ms()?)?;
                    } else {
                        persistent.execution.mark_indeterminate(
                            &ack.operation_id,
                            &owner,
                            generation,
                            IndeterminateReason::CancellationUnproven,
                            unix_time_ms()?,
                        )?;
                    }
                }
                let cancelled: Vec<_> = pending
                    .keys()
                    .filter(|operation_id| {
                        operation_id.as_str() != ack.operation_id
                            && persistent.execution.state(operation_id)
                                == Some(HubOperationState::Cancelled)
                    })
                    .cloned()
                    .collect();
                persist_locked(&self.inner, &mut persistent).await?;
                cancelled
            };
            for operation_id in cancelled_queued {
                queue_order.retain(|queued| queued != &operation_id);
                if let Some(operation) = pending.remove(&operation_id) {
                    let _ = operation
                        .reply
                        .send(Err(HubCommandError::CancelledBeforeDispatch));
                }
            }
            if let Some(operation) = pending.remove(&ack.operation_id) {
                let response = if recovery_evidence_read {
                    Err(HubCommandError::Remote(
                        crate::v2_m0::DeviceErrorCode::BackendOutcomeIndeterminate,
                    ))
                } else {
                    Err(HubCommandError::DeviceIndeterminate {
                        operation_id: ack.operation_id.clone(),
                    })
                };
                let _ = operation.reply.send(response);
            }
            if recovery_evidence_read {
                crate::v2_observability::operation_completed(
                    recovery_capability,
                    crate::v2_observability::OperationOutcome::Failed,
                );
                tracing::warn!(
                    event = "v2_recovery_evidence_read_failed",
                    operation_id = %ack.operation_id,
                    device_id = %self.inner.device_id,
                    generation,
                    outcome = "failed_safe",
                    error_code = "cancellation_unproven",
                    "recovery evidence read cancellation remained side-effect safe; existing quarantine retained"
                );
            } else {
                crate::v2_observability::operation_indeterminate(
                    IndeterminateReason::CancellationUnproven,
                );
                emit_quarantine_created_alert(
                    &ack.operation_id,
                    &self.inner.device_id,
                    generation,
                    None,
                    IndeterminateReason::CancellationUnproven,
                );
                tracing::warn!(
                    event = "v2_operation_indeterminate",
                    operation_id = %ack.operation_id,
                    device_id = %self.inner.device_id,
                    generation,
                    outcome = "quarantined",
                    indeterminate_reason = crate::v2_observability::indeterminate_reason_name(
                        IndeterminateReason::CancellationUnproven
                    ),
                    error_code = "cancellation_unproven",
                    "backend cancellation was propagated but side-effect interruption is unproven; device quarantined"
                );
                self.maybe_send_recovery_challenge(outbound, generation, session_clock)
                    .await?;
            }
        }
        if let Some(waiter) = cancel_waiters.remove(&ack.operation_id) {
            let _ = waiter.send(Ok(ack.disposition));
        }
        Ok(())
    }

    async fn maybe_send_recovery_challenge(
        &self,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        generation: u64,
        session_clock: &TrustedSessionClock,
    ) -> Result<(), HubServiceError> {
        if self.inner.recovery_verifier.is_none() {
            return Ok(());
        }
        let subject = {
            let persistent = self.inner.persistent.lock().await;
            if let Some(quarantine) = persistent
                .execution
                .quarantine(&self.inner.device_id)
                .cloned()
            {
                Some((RecoveryPhase::QuarantineResolution, quarantine, None))
            } else if let Some(barrier) = persistent
                .execution
                .mutation_resume_barrier(&self.inner.device_id)
                .cloned()
            {
                if generation <= barrier.accepted_generation {
                    None
                } else {
                    Some((
                        RecoveryPhase::MutationResume,
                        DesktopQuarantine {
                            device_id: barrier.device_id.clone(),
                            operation_id: barrier.source_operation_id.clone(),
                            device_generation: barrier.source_device_generation,
                            owner: OperationOwner::local_hub(),
                            reason: IndeterminateReason::BackendOutcomeUnproven,
                            since_ms: barrier.created_at_ms,
                        },
                        Some(barrier),
                    ))
                }
            } else {
                None
            }
        };
        let Some((phase, quarantine_like, barrier)) = subject else {
            return Ok(());
        };
        let now_ms = session_clock.now_ms();
        let fingerprint = match barrier.as_ref() {
            Some(barrier) => mutation_resume_barrier_fingerprint(barrier),
            None => quarantine_fingerprint(&quarantine_like),
        };
        {
            let runtime = self.inner.recovery_runtime.lock().await;
            if runtime.pending.as_ref().is_some_and(|pending| {
                pending.phase == phase
                    && pending.current_generation == generation
                    && pending.quarantine_fingerprint == fingerprint
                    && now_ms <= pending.expires_at_ms
            }) {
                return Ok(());
            }
        }
        let challenge = match barrier.as_ref() {
            Some(barrier) => build_mutation_resume_challenge(
                &self.inner.material.hub_identity,
                barrier,
                generation,
                now_ms,
            ),
            None => build_recovery_challenge(
                &self.inner.material.hub_identity,
                &quarantine_like,
                generation,
                now_ms,
            ),
        }
        .map_err(HubServiceError::OnlineRecovery)?;
        let first_warning = {
            let mut runtime = self.inner.recovery_runtime.lock().await;
            let first_warning = runtime.last_warned_subject != Some((phase, fingerprint));
            runtime.pending = Some(challenge.clone());
            runtime.last_resolved = None;
            if first_warning {
                runtime.last_warned_subject = Some((phase, fingerprint));
            }
            first_warning
        };
        send_hub(outbound, HubToAgent::RecoveryChallenge(challenge.clone())).await?;
        if first_warning {
            tracing::warn!(
                event = "v2_recovery_challenge_issued",
                operation_id = %challenge.operation_id,
                device_id = %challenge.device_id,
                generation,
                quarantine_generation = challenge.quarantine_generation,
                recovery_phase = recovery_phase_name(challenge.phase),
                outcome = if challenge.phase == RecoveryPhase::MutationResume {
                    "mutation_resume_required"
                } else {
                    "local_user_action_required"
                },
                "online recovery challenge issued for local-user action"
            );
        } else {
            tracing::debug!(
                event = "v2_recovery_challenge_reissued",
                operation_id = %challenge.operation_id,
                device_id = %challenge.device_id,
                generation,
                recovery_phase = recovery_phase_name(challenge.phase),
                outcome = "unchanged_challenge_refreshed",
                "unchanged online recovery challenge refreshed without repeated operator warning"
            );
        }
        Ok(())
    }

    async fn handle_recovery_authorization(
        &self,
        authorization: RecoveryAuthorization,
        outbound: &mpsc::Sender<Result<HubFrame, Status>>,
        generation: u64,
        session_clock: &TrustedSessionClock,
    ) -> Result<RecoverySessionDisposition, HubServiceError> {
        let verifier =
            self.inner
                .recovery_verifier
                .clone()
                .ok_or(HubServiceError::OnlineRecovery(
                    RecoveryError::KeyUnavailable,
                ))?;

        let (pending, duplicate_ack) = {
            let runtime = self.inner.recovery_runtime.lock().await;
            let duplicate = runtime
                .last_resolved
                .as_ref()
                .filter(|(accepted, _)| accepted.request_id == authorization.request_id)
                .cloned();
            (runtime.pending.clone(), duplicate)
        };
        if let Some((accepted, ack)) = duplicate_ack {
            if accepted != authorization {
                return Err(HubServiceError::OnlineRecovery(
                    RecoveryError::ChallengeMismatch,
                ));
            }
            send_hub(outbound, HubToAgent::RecoveryResolved(ack)).await?;
            return Ok(
                if accepted.phase == RecoveryPhase::QuarantineResolution
                    && accepted.decision == RecoveryDecision::CurrentStateAccepted
                    && accepted.current_state_policy
                        == Some(RetirementPolicy::AcknowledgedUnknownPointerClickV1)
                {
                    RecoverySessionDisposition::Reconnect
                } else {
                    RecoverySessionDisposition::Continue
                },
            );
        }
        let pending = pending.ok_or(HubServiceError::OnlineRecovery(
            RecoveryError::ChallengeMismatch,
        ))?;
        verifier
            .verify_authorization(&pending, &authorization, session_clock.now_ms())
            .map_err(HubServiceError::OnlineRecovery)?;
        if authorization.current_generation != generation {
            return Err(HubServiceError::StaleSession);
        }

        let resolved_at_ms = session_clock.now_ms();
        let mut retirement_capacity = None;
        let mut force_reconnect = false;
        {
            let mut persistent = self.inner.persistent.lock().await;
            let rollback = persistent.execution.snapshot_for_restart();
            match authorization.phase {
                RecoveryPhase::QuarantineResolution => {
                    let quarantine = persistent
                        .execution
                        .quarantine(&self.inner.device_id)
                        .cloned()
                        .ok_or(HubServiceError::OnlineRecovery(
                            RecoveryError::ChallengeMismatch,
                        ))?;
                    if quarantine.operation_id != authorization.operation_id
                        || quarantine.device_generation != authorization.quarantine_generation
                        || quarantine_fingerprint(&quarantine)
                            != authorization.quarantine_fingerprint
                    {
                        return Err(HubServiceError::OnlineRecovery(
                            RecoveryError::ChallengeMismatch,
                        ));
                    }
                    match authorization.decision {
                        RecoveryDecision::ConfirmedCompleted => {
                            let resolver = OperationOwner::new(
                                "cumg://local-user-recovery",
                                verifier.key_id(),
                            )?;
                            persistent.execution.resolve_indeterminate(
                                &authorization.operation_id,
                                resolver,
                                IndeterminateResolution::ConfirmedCompleted,
                                authorization.evidence.clone(),
                                resolved_at_ms,
                            )?;
                        }
                        RecoveryDecision::ConfirmedNotExecuted => {
                            let resolver = OperationOwner::new(
                                "cumg://local-user-recovery",
                                verifier.key_id(),
                            )?;
                            persistent.execution.resolve_indeterminate(
                                &authorization.operation_id,
                                resolver,
                                IndeterminateResolution::ConfirmedNotExecuted,
                                authorization.evidence.clone(),
                                resolved_at_ms,
                            )?;
                        }
                        RecoveryDecision::CurrentStateAccepted => {
                            let current_session = persistent
                                .registry
                                .current_session(&self.inner.device_id)
                                .map_err(HubServiceError::Control)?;
                            if current_session.generation != authorization.current_generation {
                                return Err(HubServiceError::StaleSession);
                            }
                            let policy = authorization.current_state_policy.ok_or(
                                HubServiceError::OnlineRecovery(RecoveryError::ChallengeMismatch),
                            )?;
                            match persistent.execution.accept_current_state(
                                &authorization.operation_id,
                                policy,
                                authorization.evidence.clone(),
                                authorization.current_generation,
                                resolved_at_ms,
                            ) {
                                Ok(_) => {
                                    retirement_capacity =
                                        Some(persistent.execution.retirement_capacity());
                                    force_reconnect = policy
                                        == RetirementPolicy::AcknowledgedUnknownPointerClickV1;
                                }
                                Err(
                                    crate::v2_m0_execution::ExecutionError::RetirementCapacityExhausted,
                                ) => {
                                    crate::v2_observability::retirement_capacity_exhausted();
                                    tracing::warn!(
                                        event = "v2_retirement_capacity_exhausted",
                                        outcome = "rejected",
                                        "current-state acceptance refused because permanent replay tombstone capacity is exhausted"
                                    );
                                    return Err(HubServiceError::Execution(
                                        crate::v2_m0_execution::ExecutionError::RetirementCapacityExhausted,
                                    ));
                                }
                                Err(error) => return Err(HubServiceError::Execution(error)),
                            }
                        }
                        RecoveryDecision::MutationsResumed => {
                            return Err(HubServiceError::OnlineRecovery(
                                RecoveryError::ChallengeMismatch,
                            ));
                        }
                    }
                }
                RecoveryPhase::MutationResume => {
                    if authorization.decision != RecoveryDecision::MutationsResumed
                        || authorization.current_state_policy.is_some()
                    {
                        return Err(HubServiceError::OnlineRecovery(
                            RecoveryError::ChallengeMismatch,
                        ));
                    }
                    let barrier = persistent
                        .execution
                        .mutation_resume_barrier(&self.inner.device_id)
                        .cloned()
                        .ok_or(HubServiceError::OnlineRecovery(
                            RecoveryError::ChallengeMismatch,
                        ))?;
                    if barrier.source_operation_id != authorization.operation_id
                        || barrier.source_device_generation != authorization.quarantine_generation
                        || mutation_resume_barrier_fingerprint(&barrier)
                            != authorization.quarantine_fingerprint
                        || authorization.current_generation <= barrier.accepted_generation
                    {
                        return Err(HubServiceError::OnlineRecovery(
                            RecoveryError::ChallengeMismatch,
                        ));
                    }
                    persistent.execution.resume_mutations(
                        &self.inner.device_id,
                        &authorization.operation_id,
                        RetirementAuthority::LocalUserPresence,
                        authorization.current_generation,
                        authorization.evidence.clone(),
                        resolved_at_ms,
                    )?;
                }
            }
            if let Err(error) = persist_locked(&self.inner, &mut persistent).await {
                persistent.execution = AuthoritativeOperationController::restore_after_restart(
                    self.inner.config.admission_limits(),
                    rollback,
                )?;
                return Err(error);
            }
        }

        let ack = build_recovery_resolved(
            &self.inner.material.hub_identity,
            &authorization,
            resolved_at_ms,
        )
        .map_err(HubServiceError::OnlineRecovery)?;
        {
            let mut runtime = self.inner.recovery_runtime.lock().await;
            runtime.pending = None;
            runtime.last_resolved = Some((authorization.clone(), ack.clone()));
        }
        if let Some(capacity) = retirement_capacity {
            crate::v2_observability::retirement_capacity_observed(capacity);
        }
        match authorization.phase {
            RecoveryPhase::QuarantineResolution => {
                crate::v2_observability::quarantine_resolved();
                tracing::info!(
                    event = "v2_quarantine_resolved_online",
                    operation_id = %authorization.operation_id,
                    device_id = %authorization.device_id,
                    generation,
                    quarantine_generation = authorization.quarantine_generation,
                    recovery_key_id = %verifier.key_id(),
                    recovery_phase = recovery_phase_name(authorization.phase),
                    audit_assessment = match authorization.audit_assessment {
                        RecoveryAuditAssessment::Completed => "completed",
                        RecoveryAuditAssessment::NotExecuted => "not_executed",
                        RecoveryAuditAssessment::Inconclusive => "inconclusive",
                    },
                    outcome = recovery_decision_name(authorization.decision),
                    mutation_resume_required = force_reconnect,
                    "local-user-authorized online recovery durably cleared desktop quarantine without replay"
                );
            }
            RecoveryPhase::MutationResume => {
                tracing::info!(
                    event = "v2_mutation_resume_authorized",
                    operation_id = %authorization.operation_id,
                    device_id = %authorization.device_id,
                    generation,
                    recovery_key_id = %verifier.key_id(),
                    recovery_phase = recovery_phase_name(authorization.phase),
                    outcome = recovery_decision_name(authorization.decision),
                    "local-user-authorized mutation resume durably re-armed fresh effectful admission"
                );
            }
        }
        send_hub(outbound, HubToAgent::RecoveryResolved(ack)).await?;
        Ok(if force_reconnect {
            RecoverySessionDisposition::Reconnect
        } else {
            RecoverySessionDisposition::Continue
        })
    }

    async fn ensure_current_generation(&self, generation: u64) -> Result<(), HubServiceError> {
        let persistent = self.inner.persistent.lock().await;
        let current = persistent.registry.current_session(&self.inner.device_id)?;
        if current.generation == generation {
            Ok(())
        } else {
            tracing::warn!(
                event = "v2_stale_session_rejected",
                device_id = %self.inner.device_id,
                generation,
                outcome = "rejected",
                error_code = "generation_mismatch",
                "message from stale Agent session generation rejected"
            );
            Err(HubServiceError::StaleSession)
        }
    }

    async fn cleanup_session(&self, generation: u64) -> Result<(), HubServiceError> {
        let is_current = {
            let live = self.inner.live.lock().await;
            live.as_ref()
                .is_some_and(|live| live.generation == generation)
        };
        if is_current {
            let mut live = self.inner.live.lock().await;
            if live
                .as_ref()
                .is_some_and(|live| live.generation == generation)
            {
                *live = None;
            }
        }

        let mut persistent = self.inner.persistent.lock().await;
        // Always settle operations belonging to this transport generation, even
        // if a newer session already superseded it. Dispatched work becomes
        // indeterminate; queued/not-yet-dispatched work is cancelled.
        let operations: Vec<_> = persistent
            .execution
            .snapshot_for_restart()
            .operations
            .into_iter()
            .filter(|operation| operation.operation.device_generation == generation)
            .collect();
        let mut connection_lost_indeterminate = Vec::new();
        let mut recovery_reads_interrupted = Vec::new();
        for operation in operations {
            let operation_id = operation.operation.operation_id;
            match persistent.execution.state(&operation_id) {
                Some(HubOperationState::Dispatched | HubOperationState::CancelRequested) => {
                    persistent
                        .execution
                        .mark_connection_lost(&operation_id, unix_time_ms()?)?;
                    if operation.execution_lane == OperationExecutionLane::RecoveryEvidenceRead {
                        recovery_reads_interrupted
                            .push((operation_id.clone(), operation.capability));
                    } else {
                        connection_lost_indeterminate
                            .push((operation_id.clone(), operation.capability));
                    }
                }
                Some(HubOperationState::Queued | HubOperationState::ActiveNotDispatched) => {
                    let _ = persistent.execution.request_cancel(
                        &operation_id,
                        &operation.owner,
                        generation,
                        unix_time_ms()?,
                    )?;
                }
                _ => {}
            }
        }

        if is_current
            && persistent
                .registry
                .current_session(&self.inner.device_id)
                .is_ok_and(|session| session.generation == generation)
        {
            persistent.registry.disconnect(&self.inner.device_id)?;
        }
        persist_locked(&self.inner, &mut persistent).await?;
        for (operation_id, capability) in recovery_reads_interrupted {
            crate::v2_observability::operation_completed(
                capability,
                crate::v2_observability::OperationOutcome::Failed,
            );
            tracing::warn!(
                event = "v2_recovery_evidence_read_failed",
                operation_id = %operation_id,
                device_id = %self.inner.device_id,
                generation,
                capability = crate::v2_observability::capability_name(capability),
                outcome = "failed_safe",
                error_code = "connection_lost",
                "recovery evidence read lost transport without changing the existing quarantine"
            );
        }
        for (operation_id, capability) in connection_lost_indeterminate {
            crate::v2_observability::operation_indeterminate(IndeterminateReason::ConnectionLost);
            emit_quarantine_created_alert(
                &operation_id,
                &self.inner.device_id,
                generation,
                Some(capability),
                IndeterminateReason::ConnectionLost,
            );
            tracing::warn!(
                event = "v2_operation_indeterminate",
                operation_id = %operation_id,
                device_id = %self.inner.device_id,
                generation,
                capability = crate::v2_observability::capability_name(capability),
                outcome = "quarantined",
                indeterminate_reason = crate::v2_observability::indeterminate_reason_name(
                    IndeterminateReason::ConnectionLost
                ),
                error_code = "connection_lost",
                "connection loss left dispatched operation indeterminate; device quarantined"
            );
        }
        tracing::info!(
            event = "v2_agent_session_ended",
            device_id = %self.inner.device_id,
            generation,
            outcome = if is_current { "disconnected" } else { "superseded" },
            "Agent session cleanup completed"
        );
        Ok(())
    }
}

impl HubHandle {
    pub fn device_id(&self) -> &str {
        &self.inner.device_id
    }

    /// Close the Hub admission gate before a planned shutdown. Existing work
    /// that has already crossed the dispatch boundary remains connected so the
    /// Agent can provide terminal evidence during the bounded drain window.
    pub fn begin_shutdown_drain(&self) -> bool {
        !self.inner.draining.swap(true, Ordering::AcqRel)
    }

    pub fn is_shutdown_draining(&self) -> bool {
        self.inner.draining.load(Ordering::Acquire)
    }

    /// Wait until all already-admitted work reaches a durable terminal or
    /// indeterminate state. The binary wraps this in an operator-configured
    /// timeout; timeout never changes the fail-closed restart semantics.
    pub async fn wait_for_shutdown_drain(&self) {
        loop {
            let unsettled = {
                let persistent = self.inner.persistent.lock().await;
                persistent
                    .execution
                    .has_unsettled_work(&self.inner.device_id)
            };
            if !unsettled {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Close the currently authenticated Agent stream after a planned shutdown
    /// drain has completed (or its bounded timeout has expired). The session
    /// cleanup path remains authoritative: if work is still dispatched, closing
    /// the stream preserves the existing fail-closed Indeterminate + quarantine
    /// semantics instead of treating transport shutdown as terminal evidence.
    pub async fn close_live_session_for_shutdown(&self) -> bool {
        let supersede = {
            let live = self.inner.live.lock().await;
            live.as_ref().map(|session| session.supersede.clone())
        };
        supersede.is_some_and(|sender| sender.send(true).is_ok())
    }

    pub async fn is_online(&self) -> bool {
        self.inner.live.lock().await.is_some()
    }

    pub async fn current_generation(&self) -> Option<u64> {
        self.inner
            .live
            .lock()
            .await
            .as_ref()
            .map(|session| session.generation)
    }

    /// Return the currently connected Agent's versioned capability advertisement.
    ///
    /// `None` means the Agent is offline or its live registry entry is unavailable.
    /// Callers must still rely on command-session validation at dispatch time because
    /// a reconnect can change generation/revision after this observation.
    pub async fn current_capabilities(&self) -> Option<CapabilityAdvertisement> {
        let persistent = self.inner.persistent.lock().await;
        persistent
            .registry
            .current_session(&self.inner.device_id)
            .ok()
            .map(|session| session.capabilities)
    }

    /// Atomically observe the current Agent generation and capability advertisement.
    /// Stateful northbound workflow bindings must use this rather than reading the
    /// generation and capability revision in separate lock acquisitions.
    pub async fn current_session_binding(&self) -> Option<(u64, CapabilityAdvertisement)> {
        let persistent = self.inner.persistent.lock().await;
        persistent
            .registry
            .current_session(&self.inner.device_id)
            .ok()
            .map(|session| (session.generation, session.capabilities))
    }

    /// Maintenance only: skip a busy durable registry rather than delay a
    /// foreground request while holding the northbound interaction guard.
    pub(crate) fn try_current_session_binding(&self) -> Option<(u64, CapabilityAdvertisement)> {
        let persistent = self.inner.persistent.try_lock().ok()?;
        persistent
            .registry
            .current_session(&self.inner.device_id)
            .ok()
            .map(|session| (session.generation, session.capabilities))
    }

    pub async fn start_command(
        &self,
        command: DeviceCommand,
    ) -> Result<HubPendingCommand, HubCommandError> {
        self.start_command_as(OperationOwner::local_hub(), command)
            .await
    }

    pub async fn start_command_as(
        &self,
        owner: OperationOwner,
        command: DeviceCommand,
    ) -> Result<HubPendingCommand, HubCommandError> {
        self.start_command_as_with_id(owner, random_operation_id(), command)
            .await
    }

    /// Installs one immutable semantic-constraint snapshot identity for this Hub runtime.
    /// Re-installing the exact revision+digest is idempotent; any different snapshot
    /// requires a reviewed Hub restart and cannot hot-widen the running authority.
    pub fn install_semantic_constraint_snapshot(
        &self,
        revision: u64,
        digest: &str,
    ) -> Result<(), HubCommandError> {
        if revision == 0
            || digest.len() != 64
            || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(HubCommandError::Rejected);
        }
        let requested = SemanticConstraintSnapshotIdentity {
            revision,
            digest: digest.to_owned(),
        };
        if let Some(current) = self.inner.semantic_constraint_snapshot.get() {
            return if current == &requested {
                Ok(())
            } else {
                Err(HubCommandError::Rejected)
            };
        }
        match self
            .inner
            .semantic_constraint_snapshot
            .set(requested.clone())
        {
            Ok(()) => Ok(()),
            Err(_) if self.inner.semantic_constraint_snapshot.get() == Some(&requested) => Ok(()),
            Err(_) => Err(HubCommandError::Rejected),
        }
    }

    /// Allocates a CUMG logical operation identity before command admission.
    pub fn new_operation_id(&self) -> String {
        random_operation_id()
    }

    async fn managed_job_session_fence(&self) -> Result<(u64, u64), HubCommandError> {
        let live = self.inner.live.lock().await;
        let session = live.as_ref().ok_or(HubCommandError::AgentOffline)?;
        Ok((session.generation, session.capability_revision))
    }

    async fn resolve_managed_job_ref(
        &self,
        owner: &OperationOwner,
        job_ref: &str,
    ) -> Result<(String, u64, u64), HubCommandError> {
        if job_ref.trim().is_empty() {
            return Err(HubCommandError::Rejected);
        }
        let (generation, capability_revision) = self.managed_job_session_fence().await?;
        let resolved = {
            let mut refs = self.inner.managed_job_refs.lock().await;
            refs.resolve_owned(
                job_ref,
                owner,
                &self.inner.device_id,
                generation,
                capability_revision,
                unix_time_ms().map_err(|_| HubCommandError::Rejected)?,
            )
            .map_err(|_| HubCommandError::Rejected)?
        };
        Ok((resolved.agent_locator, generation, capability_revision))
    }

    pub async fn managed_job_start_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        request: ProcessRequest,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubManagedJobStartResult, HubCommandError> {
        if request.timeout_ms == 0 || request.timeout_ms > MAX_MANAGED_JOB_LIFETIME_MS {
            return Err(HubCommandError::Rejected);
        }
        let (generation, capability_revision) = self.managed_job_session_fence().await?;
        let now_ms = unix_time_ms().map_err(|_| HubCommandError::Rejected)?;
        let expires_at_ms = now_ms
            .saturating_add(request.timeout_ms)
            .saturating_add(MANAGED_JOB_REF_TERMINAL_RETENTION_MS);
        // Reserve Hub-owned authority before dispatch. Capacity/collision failure is
        // therefore pre-dispatch and can never strand a successfully started Agent job.
        let job_ref = self
            .inner
            .managed_job_refs
            .lock()
            .await
            .reserve(
                owner.clone(),
                &self.inner.device_id,
                generation,
                capability_revision,
                &operation_id,
                expires_at_ms,
                now_ms,
            )
            .map_err(|_| HubCommandError::Rejected)?;

        let pending = match self
            .start_command_as_with_id_and_metadata_for_session(
                owner.clone(),
                operation_id.clone(),
                DeviceCommand::ManagedJobStart { request },
                metadata,
                (generation, capability_revision),
            )
            .await
        {
            Ok(pending) => pending,
            Err(error) => {
                self.inner.managed_job_refs.lock().await.release_unbound(
                    &job_ref,
                    &owner,
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                );
                return Err(error);
            }
        };
        let result = match pending.wait().await {
            Ok(result) => result,
            Err(error) => {
                self.inner.managed_job_refs.lock().await.release_unbound(
                    &job_ref,
                    &owner,
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                );
                return Err(error);
            }
        };
        match result.result {
            DeviceResult::ManagedJobStarted {
                agent_locator,
                status,
            } => {
                if validate_managed_job_status(&status).is_err()
                    || agent_locator.is_empty()
                    || agent_locator.len() > 512
                {
                    self.inner.managed_job_refs.lock().await.release_unbound(
                        &job_ref,
                        &owner,
                        &self.inner.device_id,
                        generation,
                        capability_revision,
                    );
                    return Err(HubCommandError::UnexpectedResult);
                }
                let bind_result = self.inner.managed_job_refs.lock().await.bind(
                    &job_ref,
                    &owner,
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                    &operation_id,
                    &agent_locator,
                    unix_time_ms().map_err(|_| HubCommandError::Rejected)?,
                );
                if bind_result.is_err() {
                    self.inner.managed_job_refs.lock().await.release_unbound(
                        &job_ref,
                        &owner,
                        &self.inner.device_id,
                        generation,
                        capability_revision,
                    );
                    // A current-schema Agent returned a valid start result after a
                    // pre-reserved authority slot, so bind failure is a protocol
                    // invariant violation. Do not expose an unusable reference.
                    return Err(HubCommandError::Indeterminate);
                }
                Ok(HubManagedJobStartResult {
                    operation_id: result.operation_id,
                    job_ref,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => {
                self.inner.managed_job_refs.lock().await.release_unbound(
                    &job_ref,
                    &owner,
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                );
                Err(HubCommandError::Remote(code))
            }
            _ => {
                self.inner.managed_job_refs.lock().await.release_unbound(
                    &job_ref,
                    &owner,
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                );
                Err(HubCommandError::UnexpectedResult)
            }
        }
    }

    pub async fn managed_job_status_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        job_ref: &str,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubManagedJobStatusResult, HubCommandError> {
        let (locator, generation, capability_revision) =
            self.resolve_managed_job_ref(&owner, job_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::ManagedJobStatus { locator },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::ManagedJobStatus { status } => {
                validate_managed_job_status(&status)?;
                Ok(HubManagedJobStatusResult {
                    operation_id: result.operation_id,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn managed_job_output_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        job_ref: &str,
        read: HubManagedJobOutputRead,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubManagedJobOutputResult, HubCommandError> {
        if read.max_bytes == 0
            || read.max_bytes
                > u64::try_from(MAX_MANAGED_JOB_OUTPUT_READ_BYTES)
                    .map_err(|_| HubCommandError::Rejected)?
        {
            return Err(HubCommandError::Rejected);
        }
        let (locator, generation, capability_revision) =
            self.resolve_managed_job_ref(&owner, job_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::ManagedJobOutput {
                    locator,
                    stream: read.stream,
                    offset: read.offset,
                    max_bytes: read.max_bytes,
                },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::ManagedJobOutput {
                stream: returned_stream,
                range,
            } if returned_stream == read.stream => {
                validate_managed_job_output(&range, read.offset, read.max_bytes)?;
                Ok(HubManagedJobOutputResult {
                    operation_id: result.operation_id,
                    stream: read.stream,
                    range,
                    receipt: result.receipt,
                })
            }
            DeviceResult::ManagedJobOutput { .. } => Err(HubCommandError::UnexpectedResult),
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn managed_job_renew_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        job_ref: &str,
        lease_ms: u64,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubManagedJobStatusResult, HubCommandError> {
        if lease_ms == 0 || lease_ms > MAX_MANAGED_JOB_LEASE_MS {
            return Err(HubCommandError::Rejected);
        }
        let (locator, generation, capability_revision) =
            self.resolve_managed_job_ref(&owner, job_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::ManagedJobRenew { locator, lease_ms },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::ManagedJobRenewed { status } => {
                validate_managed_job_status(&status)?;
                Ok(HubManagedJobStatusResult {
                    operation_id: result.operation_id,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn managed_job_stop_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        job_ref: &str,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubManagedJobStatusResult, HubCommandError> {
        let (locator, generation, capability_revision) =
            self.resolve_managed_job_ref(&owner, job_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::ManagedJobStop { locator },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::ManagedJobStopped { status } => {
                validate_managed_job_status(&status)?;
                Ok(HubManagedJobStatusResult {
                    operation_id: result.operation_id,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    async fn resolve_playwright_test_ref(
        &self,
        owner: &OperationOwner,
        test_ref: &str,
    ) -> Result<(String, u64, u64), HubCommandError> {
        if test_ref.trim().is_empty() {
            return Err(HubCommandError::Rejected);
        }
        let (generation, capability_revision) = self.managed_job_session_fence().await?;
        let resolved = {
            let mut refs = self.inner.playwright_test_refs.lock().await;
            refs.resolve_owned(
                test_ref,
                owner,
                &self.inner.device_id,
                generation,
                capability_revision,
                unix_time_ms().map_err(|_| HubCommandError::Rejected)?,
            )
            .map_err(|_| HubCommandError::Rejected)?
        };
        Ok((resolved.agent_locator, generation, capability_revision))
    }

    pub async fn playwright_test_start_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        request: PlaywrightTestRequest,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubPlaywrightTestStartResult, HubCommandError> {
        if request.hard_lifetime_ms == 0
            || request.hard_lifetime_ms > MAX_PLAYWRIGHT_TEST_LIFETIME_MS
        {
            return Err(HubCommandError::Rejected);
        }
        let (generation, capability_revision) = self.managed_job_session_fence().await?;
        let now_ms = unix_time_ms().map_err(|_| HubCommandError::Rejected)?;
        let expires_at_ms = now_ms
            .saturating_add(request.hard_lifetime_ms)
            .saturating_add(MANAGED_JOB_REF_TERMINAL_RETENTION_MS);
        let test_ref = self
            .inner
            .playwright_test_refs
            .lock()
            .await
            .reserve(
                owner.clone(),
                &self.inner.device_id,
                generation,
                capability_revision,
                &operation_id,
                expires_at_ms,
                now_ms,
            )
            .map_err(|_| HubCommandError::Rejected)?;

        let pending = match self
            .start_command_as_with_id_and_metadata_for_session(
                owner.clone(),
                operation_id.clone(),
                DeviceCommand::PlaywrightTestStart { request },
                metadata,
                (generation, capability_revision),
            )
            .await
        {
            Ok(pending) => pending,
            Err(error) => {
                self.inner
                    .playwright_test_refs
                    .lock()
                    .await
                    .release_unbound(
                        &test_ref,
                        &owner,
                        &self.inner.device_id,
                        generation,
                        capability_revision,
                    );
                return Err(error);
            }
        };
        let result = match pending.wait().await {
            Ok(result) => result,
            Err(error) => {
                self.inner
                    .playwright_test_refs
                    .lock()
                    .await
                    .release_unbound(
                        &test_ref,
                        &owner,
                        &self.inner.device_id,
                        generation,
                        capability_revision,
                    );
                return Err(error);
            }
        };
        match result.result {
            DeviceResult::PlaywrightTestStarted {
                agent_locator,
                status,
            } => {
                if validate_playwright_test_status(&status).is_err()
                    || agent_locator.is_empty()
                    || agent_locator.len() > 512
                {
                    self.inner
                        .playwright_test_refs
                        .lock()
                        .await
                        .release_unbound(
                            &test_ref,
                            &owner,
                            &self.inner.device_id,
                            generation,
                            capability_revision,
                        );
                    return Err(HubCommandError::UnexpectedResult);
                }
                let bind_result = self.inner.playwright_test_refs.lock().await.bind(
                    &test_ref,
                    &owner,
                    &self.inner.device_id,
                    generation,
                    capability_revision,
                    &operation_id,
                    &agent_locator,
                    unix_time_ms().map_err(|_| HubCommandError::Rejected)?,
                );
                if bind_result.is_err() {
                    self.inner
                        .playwright_test_refs
                        .lock()
                        .await
                        .release_unbound(
                            &test_ref,
                            &owner,
                            &self.inner.device_id,
                            generation,
                            capability_revision,
                        );
                    return Err(HubCommandError::Indeterminate);
                }
                Ok(HubPlaywrightTestStartResult {
                    operation_id: result.operation_id,
                    test_ref,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => {
                self.inner
                    .playwright_test_refs
                    .lock()
                    .await
                    .release_unbound(
                        &test_ref,
                        &owner,
                        &self.inner.device_id,
                        generation,
                        capability_revision,
                    );
                Err(HubCommandError::Remote(code))
            }
            _ => {
                self.inner
                    .playwright_test_refs
                    .lock()
                    .await
                    .release_unbound(
                        &test_ref,
                        &owner,
                        &self.inner.device_id,
                        generation,
                        capability_revision,
                    );
                Err(HubCommandError::UnexpectedResult)
            }
        }
    }

    pub async fn playwright_test_status_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        test_ref: &str,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubPlaywrightTestStatusResult, HubCommandError> {
        let (locator, generation, capability_revision) =
            self.resolve_playwright_test_ref(&owner, test_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::PlaywrightTestStatus { locator },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::PlaywrightTestStatus { status } => {
                validate_playwright_test_status(&status)?;
                Ok(HubPlaywrightTestStatusResult {
                    operation_id: result.operation_id,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn playwright_test_output_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        test_ref: &str,
        read: HubPlaywrightTestOutputRead,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubPlaywrightTestOutputResult, HubCommandError> {
        if read.max_bytes == 0
            || read.max_bytes
                > u64::try_from(MAX_PLAYWRIGHT_OUTPUT_READ_BYTES)
                    .map_err(|_| HubCommandError::Rejected)?
        {
            return Err(HubCommandError::Rejected);
        }
        let (locator, generation, capability_revision) =
            self.resolve_playwright_test_ref(&owner, test_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::PlaywrightTestOutput {
                    locator,
                    stream: read.stream,
                    offset: read.offset,
                    max_bytes: read.max_bytes,
                },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::PlaywrightTestOutput {
                stream: returned_stream,
                range,
            } if returned_stream == read.stream => {
                validate_managed_job_output(&range, read.offset, read.max_bytes)?;
                Ok(HubPlaywrightTestOutputResult {
                    operation_id: result.operation_id,
                    stream: read.stream,
                    range,
                    receipt: result.receipt,
                })
            }
            DeviceResult::PlaywrightTestOutput { .. } => Err(HubCommandError::UnexpectedResult),
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn playwright_test_stop_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        test_ref: &str,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubPlaywrightTestStatusResult, HubCommandError> {
        let (locator, generation, capability_revision) =
            self.resolve_playwright_test_ref(&owner, test_ref).await?;
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                operation_id,
                DeviceCommand::PlaywrightTestStop { locator },
                metadata,
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::PlaywrightTestStopped { status } => {
                validate_playwright_test_status(&status)?;
                Ok(HubPlaywrightTestStatusResult {
                    operation_id: result.operation_id,
                    status,
                    receipt: result.receipt,
                })
            }
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn start_command_as_with_id(
        &self,
        owner: OperationOwner,
        operation_id: String,
        command: DeviceCommand,
    ) -> Result<HubPendingCommand, HubCommandError> {
        self.start_command_as_with_id_and_metadata(
            owner,
            operation_id,
            command,
            OperationAdmissionMetadata::empty(),
        )
        .await
    }

    pub async fn start_command_as_with_id_and_metadata(
        &self,
        owner: OperationOwner,
        operation_id: String,
        command: DeviceCommand,
        metadata: OperationAdmissionMetadata,
    ) -> Result<HubPendingCommand, HubCommandError> {
        self.start_command_as_with_id_and_metadata_inner(
            owner,
            operation_id,
            command,
            metadata,
            CommandSessionFence::None,
            None,
        )
        .await
    }

    /// Starts only if the live session still matches the generation/revision that an external
    /// authority gate just observed. CUMG admission and exact-capability grants remain authoritative.
    pub async fn start_command_as_with_id_and_metadata_for_session(
        &self,
        owner: OperationOwner,
        operation_id: String,
        command: DeviceCommand,
        metadata: OperationAdmissionMetadata,
        expected_session: (u64, u64),
    ) -> Result<HubPendingCommand, HubCommandError> {
        self.start_command_as_with_id_and_metadata_inner(
            owner,
            operation_id,
            command,
            metadata,
            CommandSessionFence::Session {
                generation: expected_session.0,
                capability_revision: expected_session.1,
            },
            None,
        )
        .await
    }

    pub async fn start_command_as_with_id_and_metadata_for_handoff(
        &self,
        owner: OperationOwner,
        operation_id: String,
        command: DeviceCommand,
        metadata: OperationAdmissionMetadata,
        handoff: RemoteHandoffAuthority,
    ) -> Result<HubPendingCommand, HubCommandError> {
        self.start_command_as_with_id_and_metadata_inner(
            owner,
            operation_id,
            command,
            metadata,
            CommandSessionFence::Handoff(handoff),
            None,
        )
        .await
    }

    /// Insert into the ordinary inbox without waiting for queue capacity
    /// while the northbound lifecycle guard is held.
    pub(crate) async fn try_start_guarded_command(
        &self,
        owner: OperationOwner,
        operation_id: String,
        command: DeviceCommand,
        metadata: OperationAdmissionMetadata,
        guard: GuardedCommandFence,
    ) -> Result<HubPendingCommand, HubCommandError> {
        let fence = match (guard.handoff, guard.session) {
            (Some(authority), expected)
                if expected.is_none_or(|session| {
                    (authority.generation, authority.capability_revision) == session
                }) =>
            {
                CommandSessionFence::Handoff(authority)
            }
            (Some(_), _) => return Err(HubCommandError::SessionSuperseded),
            (None, Some((generation, capability_revision))) => CommandSessionFence::Session {
                generation,
                capability_revision,
            },
            (None, None) => CommandSessionFence::None,
        };
        self.start_command_as_with_id_and_metadata_inner(
            owner,
            operation_id,
            command,
            metadata,
            fence,
            Some(guard.observation_epoch),
        )
        .await
    }

    pub(crate) fn observation_epoch(&self) -> u64 {
        self.inner.observation_epoch.load(Ordering::Acquire)
    }

    // Call only while holding the live-session mutex and an inbox permit.
    // Refuse rather than wrap if the process-local counter is exhausted.
    fn advance_observation_epoch(&self, retire: bool) -> Result<u64, HubCommandError> {
        let epoch = self.observation_epoch();
        if !retire {
            return Ok(epoch);
        }
        let next = epoch.checked_add(1).ok_or(HubCommandError::Rejected)?;
        self.inner.observation_epoch.store(next, Ordering::Release);
        Ok(next)
    }

    pub(crate) async fn handoff_request(
        &self,
        request: RemoteHandoffRequestKind,
    ) -> Result<RemoteHandoffResponseKind, HubCommandError> {
        self.handoff_request_guarded(request, None, || Ok(())).await
    }

    /// The caller may acquire a synchronous selection guard after all async
    /// preflight/queue waits. Keep it through inbox insertion, not across I/O.
    pub(crate) async fn handoff_request_guarded<G>(
        &self,
        request: RemoteHandoffRequestKind,
        expected_session: Option<(u64, u64)>,
        guard: impl FnOnce() -> Result<G, HubCommandError>,
    ) -> Result<RemoteHandoffResponseKind, HubCommandError> {
        if self.inner.writer_fenced.load(Ordering::Acquire) {
            return Err(HubCommandError::Busy);
        }
        if request.requires_agent_idle() {
            let persistent = self.inner.persistent.lock().await;
            if request.starts_human_control()
                && let Some(quarantine) = persistent.execution.quarantine(&self.inner.device_id)
            {
                return Err(HubCommandError::DeviceIndeterminate {
                    operation_id: quarantine.operation_id.clone(),
                });
            }
            if request.starts_human_control()
                && let Some(barrier) = persistent
                    .execution
                    .mutation_resume_barrier(&self.inner.device_id)
            {
                return Err(HubCommandError::MutationResumeRequired {
                    operation_id: barrier.source_operation_id.clone(),
                });
            }
            if persistent
                .execution
                .has_unsettled_work(&self.inner.device_id)
            {
                return Err(HubCommandError::Busy);
            }
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let request_id = random_handoff_request_id();
        let retire = request.requires_agent_idle();
        let tx = {
            let live = self.inner.live.lock().await;
            live.as_ref()
                .map(|session| session.command_tx.clone())
                .ok_or(HubCommandError::AgentOffline)?
        };
        let permit = tx
            .reserve()
            .await
            .map_err(|_| HubCommandError::AgentOffline)?;
        {
            let live = self.inner.live.lock().await;
            let session = live.as_ref().ok_or(HubCommandError::AgentOffline)?;
            if !session.command_tx.same_channel(&tx)
                || expected_session.is_some_and(|(generation, revision)| {
                    session.generation != generation || session.capability_revision != revision
                })
            {
                return Err(HubCommandError::SessionSuperseded);
            }
            if self.inner.writer_fenced.load(Ordering::Acquire) {
                return Err(HubCommandError::Busy);
            }
            let _selection_guard = guard()?;
            self.advance_observation_epoch(retire)?;
            permit.send(HubRequest::Handoff {
                request_id,
                request,
                reply: reply_tx,
            });
        }
        reply_rx.await.map_err(|_| HubCommandError::SessionClosed)?
    }

    async fn start_command_as_with_id_and_metadata_inner(
        &self,
        owner: OperationOwner,
        operation_id: String,
        command: DeviceCommand,
        metadata: OperationAdmissionMetadata,
        session_fence: CommandSessionFence,
        expected_observation_epoch: Option<u64>,
    ) -> Result<HubPendingCommand, HubCommandError> {
        if self.inner.draining.load(Ordering::Acquire)
            || self.inner.writer_fenced.load(Ordering::Acquire)
        {
            return Err(HubCommandError::Busy);
        }
        if operation_id.is_empty() {
            return Err(HubCommandError::Rejected);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let expected_session = session_fence.expected_session();
        let try_only = expected_observation_epoch.is_some();
        let retire = command.retires_device_ui_observations();
        let request = HubRequest::Execute {
            operation_id: operation_id.clone(),
            owner,
            command: Box::new(command),
            metadata: Box::new(metadata),
            handoff: session_fence.handoff(),
            reply: reply_tx,
        };
        let tx = {
            let live = if try_only {
                self.inner
                    .live
                    .try_lock()
                    .map_err(|_| HubCommandError::Busy)?
            } else {
                self.inner.live.lock().await
            };
            let session = live.as_ref().ok_or(HubCommandError::AgentOffline)?;
            if expected_session.is_some_and(|(generation, revision)| {
                session.generation != generation || session.capability_revision != revision
            }) {
                return Err(HubCommandError::SessionSuperseded);
            }
            if try_only {
                if expected_observation_epoch.is_some_and(|epoch| epoch != self.observation_epoch())
                {
                    return Err(HubCommandError::Busy);
                }
                // Reserve before advancing the fence, so a full inbox
                // cannot retire refs. The guard covers only local work.
                let permit = session
                    .command_tx
                    .try_reserve()
                    .map_err(|error| match error {
                        mpsc::error::TrySendError::Full(_) => HubCommandError::Busy,
                        mpsc::error::TrySendError::Closed(_) => HubCommandError::AgentOffline,
                    })?;
                let observation_epoch = self.advance_observation_epoch(retire)?;
                permit.send(request);
                return Ok(HubPendingCommand {
                    operation_id,
                    observation_epoch,
                    reply: reply_rx,
                });
            }
            session.command_tx.clone()
        };
        // Ordinary producers wait for capacity outside the lock, then
        // join the same insertion/observation fence as guarded commands.
        let permit = tx
            .reserve()
            .await
            .map_err(|_| HubCommandError::AgentOffline)?;
        let observation_epoch = {
            let live = self.inner.live.lock().await;
            let session = live.as_ref().ok_or(HubCommandError::AgentOffline)?;
            if !session.command_tx.same_channel(&tx)
                || expected_session.is_some_and(|(generation, revision)| {
                    session.generation != generation || session.capability_revision != revision
                })
            {
                return Err(HubCommandError::SessionSuperseded);
            }
            let epoch = self.advance_observation_epoch(retire)?;
            permit.send(request);
            epoch
        };
        Ok(HubPendingCommand {
            operation_id,
            observation_epoch,
            reply: reply_rx,
        })
    }

    pub async fn start_process(
        &self,
        request: ProcessRequest,
    ) -> Result<HubPendingProcess, HubCommandError> {
        let pending = self
            .start_command(DeviceCommand::ExecuteProcess { request })
            .await?;
        Ok(HubPendingProcess {
            operation_id: pending.operation_id.clone(),
            pending,
        })
    }

    pub async fn execute_process(
        &self,
        request: ProcessRequest,
    ) -> Result<HubProcessResult, HubCommandError> {
        self.start_process(request).await?.wait().await
    }

    pub async fn start_shell(
        &self,
        request: ShellRequest,
    ) -> Result<HubPendingShell, HubCommandError> {
        let pending = self.start_command(DeviceCommand::Shell { request }).await?;
        Ok(HubPendingShell {
            operation_id: pending.operation_id.clone(),
            pending,
        })
    }

    pub async fn execute_shell(
        &self,
        request: ShellRequest,
    ) -> Result<HubShellResult, HubCommandError> {
        self.start_shell(request).await?.wait().await
    }

    pub async fn read_process_output_ref_as(
        &self,
        owner: OperationOwner,
        output_ref: &str,
        offset: u64,
        max_bytes: Option<u64>,
    ) -> Result<HubProcessOutputRange, HubCommandError> {
        if output_ref.is_empty() {
            return Err(HubCommandError::Rejected);
        }
        let max_bytes = max_bytes.unwrap_or(8 * 1024);
        if max_bytes == 0
            || max_bytes
                > u64::try_from(DEFAULT_MAX_AGENT_EPHEMERAL_READ_BYTES)
                    .map_err(|_| HubCommandError::Rejected)?
        {
            return Err(HubCommandError::Rejected);
        }

        let (generation, capability_revision) = {
            let live = self.inner.live.lock().await;
            let session = live.as_ref().ok_or(HubCommandError::AgentOffline)?;
            (session.generation, session.capability_revision)
        };
        let resolved = {
            let mut refs = self.inner.ephemeral_refs.lock().await;
            refs.resolve_owned(
                output_ref,
                &owner,
                &self.inner.device_id,
                generation,
                capability_revision,
                unix_time_ms().map_err(|_| HubCommandError::Rejected)?,
            )
            .map_err(HubCommandError::EphemeralRef)?
        };
        let source_operation_id = resolved
            .operation_id
            .clone()
            .ok_or(HubCommandError::Rejected)?;
        if offset > resolved.bytes {
            return Err(HubCommandError::Rejected);
        }
        let expected_retained_bytes = resolved.bytes;
        let stream = match resolved.kind {
            EphemeralDataKind::ProcessStdout => ProcessOutputStream::Stdout,
            EphemeralDataKind::ProcessStderr => ProcessOutputStream::Stderr,
            EphemeralDataKind::DirectoryContinuation => return Err(HubCommandError::Rejected),
        };

        {
            let persistent = self.inner.persistent.lock().await;
            if let Some(quarantine) = persistent.execution.quarantine(&self.inner.device_id)
                && quarantine.operation_id != source_operation_id
            {
                return Err(HubCommandError::DeviceIndeterminate {
                    operation_id: quarantine.operation_id.clone(),
                });
            }
        }

        let command = DeviceCommand::ReadProcessOutput {
            locator: resolved.agent_locator().to_owned(),
            source_operation_id: source_operation_id.clone(),
            stream,
            offset,
            max_bytes,
        };
        let result = self
            .start_command_as_with_id_and_metadata_for_session(
                owner,
                random_operation_id(),
                command,
                OperationAdmissionMetadata::empty(),
                (generation, capability_revision),
            )
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::ProcessOutputRange {
                bytes,
                stream,
                source_operation_id,
                offset,
                next_offset,
                total_bytes,
                eof,
            } if total_bytes == expected_retained_bytes
                && next_offset <= expected_retained_bytes =>
            {
                Ok(HubProcessOutputRange {
                    bytes,
                    stream,
                    source_operation_id,
                    offset,
                    next_offset,
                    total_bytes,
                    eof,
                })
            }
            DeviceResult::ProcessOutputRange { .. } => Err(HubCommandError::UnexpectedResult),
            DeviceResult::Error { code } => Err(HubCommandError::Remote(code)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn read_file(
        &self,
        path: impl Into<String>,
    ) -> Result<(Vec<u8>, bool), HubCommandError> {
        let (bytes, truncated, _, _) = self.read_file_range(path, 0, None).await?;
        Ok((bytes, truncated))
    }

    pub async fn read_file_range(
        &self,
        path: impl Into<String>,
        offset: u64,
        max_bytes: Option<u64>,
    ) -> Result<(Vec<u8>, bool, u64, Option<u64>), HubCommandError> {
        let result = self
            .start_command(DeviceCommand::ReadFile {
                path: path.into(),
                offset,
                max_bytes,
            })
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::FileContents {
                bytes,
                truncated,
                offset,
                next_offset,
            } => Ok((bytes, truncated, offset, next_offset)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    pub async fn list_directory(
        &self,
        path: impl Into<String>,
    ) -> Result<(Vec<DirectoryEntry>, bool), HubCommandError> {
        let (entries, truncated, _) = self.list_directory_page(path, None).await?;
        Ok((entries, truncated))
    }

    pub async fn list_directory_page(
        &self,
        path: impl Into<String>,
        after: Option<String>,
    ) -> Result<(Vec<DirectoryEntry>, bool, Option<String>), HubCommandError> {
        let result = self
            .start_command(DeviceCommand::ListDirectory {
                path: path.into(),
                after,
            })
            .await?
            .wait()
            .await?;
        match result.result {
            DeviceResult::DirectoryEntries {
                entries,
                truncated,
                next_cursor,
                ..
            } => Ok((entries, truncated, next_cursor)),
            _ => Err(HubCommandError::UnexpectedResult),
        }
    }

    /// End backend-owned interaction state without creating a semantic device
    /// operation, grant, replay identity, or quarantine transition. Callers must
    /// validate CUMG context ownership before invoking this lifecycle control.
    /// Nonblocking lifecycle admission. A receiver is returned only after
    /// insertion, and can be retained independently of the HTTP caller.
    pub(crate) fn try_end_backend_interaction_session(
        &self,
        context_id: String,
        after_generation: Option<u64>,
    ) -> Result<(u64, BackendCleanupReceiver), HubCommandError> {
        let (reply, receiver) = watch::channel(None);
        let live = self
            .inner
            .live
            .try_lock()
            .map_err(|_| HubCommandError::Busy)?;
        let session = live.as_ref().ok_or(HubCommandError::AgentOffline)?;
        if after_generation.is_some_and(|prior| session.generation <= prior) {
            return Err(HubCommandError::SessionSuperseded);
        }
        session
            .command_tx
            .try_send(HubRequest::EndBackendSession { context_id, reply })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => HubCommandError::Busy,
                mpsc::error::TrySendError::Closed(_) => HubCommandError::AgentOffline,
            })?;
        Ok((session.generation, receiver))
    }

    pub async fn cancel(
        &self,
        operation_id: impl Into<String>,
    ) -> Result<CancellationDisposition, HubCommandError> {
        self.cancel_as(OperationOwner::local_hub(), operation_id)
            .await
    }

    pub async fn cancel_as(
        &self,
        owner: OperationOwner,
        operation_id: impl Into<String>,
    ) -> Result<CancellationDisposition, HubCommandError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let tx = {
            let live = self.inner.live.lock().await;
            live.as_ref()
                .map(|session| session.command_tx.clone())
                .ok_or(HubCommandError::AgentOffline)?
        };
        tx.send(HubRequest::Cancel {
            operation_id: operation_id.into(),
            owner,
            reply: reply_tx,
        })
        .await
        .map_err(|_| HubCommandError::AgentOffline)?;
        reply_rx.await.map_err(|_| HubCommandError::SessionClosed)?
    }

    pub async fn resolve_indeterminate(
        &self,
        operation_id: &str,
        resolver: OperationOwner,
        decision: IndeterminateResolution,
        evidence: impl Into<String>,
    ) -> Result<ExecutionReceipt, HubCommandError> {
        let mut persistent = self.inner.persistent.lock().await;
        // Resolution is the one transition that re-opens a quarantined desktop.
        // Preserve the exact fail-closed state so a checkpoint failure cannot
        // leave memory reusable while durable state still says unresolved.
        let rollback = persistent.execution.snapshot_for_restart();
        let (_next, receipt) = persistent
            .execution
            .resolve_indeterminate(
                operation_id,
                resolver,
                decision.clone(),
                evidence,
                unix_time_ms().map_err(|_| HubCommandError::Rejected)?,
            )
            .map_err(command_error_from_execution)?;
        if persist_locked(&self.inner, &mut persistent).await.is_err() {
            persistent.execution = AuthoritativeOperationController::restore_after_restart(
                self.inner.config.admission_limits(),
                rollback,
            )
            .map_err(|_| HubCommandError::Rejected)?;
            return Err(HubCommandError::Rejected);
        }
        crate::v2_observability::quarantine_resolved();
        tracing::info!(
            event = "v2_quarantine_resolved",
            operation_id,
            device_id = %self.inner.device_id,
            generation = receipt.operation.device_generation,
            capability = crate::v2_observability::capability_name(receipt.capability),
            outcome = crate::v2_observability::resolution_name(&decision),
            "indeterminate operation explicitly resolved; quarantine cleared"
        );
        Ok(receipt)
    }

    pub async fn desktop_quarantine(&self) -> Option<DesktopQuarantine> {
        let persistent = self.inner.persistent.lock().await;
        persistent
            .execution
            .quarantine(&self.inner.device_id)
            .cloned()
    }

    pub async fn operation_receipt(&self, operation_id: &str) -> Option<ExecutionReceipt> {
        let persistent = self.inner.persistent.lock().await;
        persistent.execution.receipt(operation_id).cloned()
    }

    pub async fn operation_recovery_as(
        &self,
        owner: OperationOwner,
        operation_id: &str,
    ) -> Result<OperationRecoverySnapshot, HubCommandError> {
        let persistent = self.inner.persistent.lock().await;
        persistent
            .execution
            .recovery_for_owner(operation_id, &owner)
            .map_err(command_error_from_execution)
    }

    pub async fn resolution_records(&self) -> Vec<ResolutionRecord> {
        let persistent = self.inner.persistent.lock().await;
        persistent.execution.resolutions().to_vec()
    }

    pub async fn retirement_records(&self) -> Vec<RetirementRecord> {
        let persistent = self.inner.persistent.lock().await;
        persistent.execution.retirements().to_vec()
    }
}

#[cfg(test)]
#[path = "v2_m1_hub_online_recovery_tests.rs"]
mod online_recovery_tests;

#[tonic::async_trait]
impl AgentControl for SingleDeviceHub {
    type OpenSessionStream = Pin<Box<dyn Stream<Item = Result<HubFrame, Status>> + Send + 'static>>;

    async fn open_session(
        &self,
        request: Request<Streaming<AgentFrame>>,
    ) -> Result<Response<Self::OpenSessionStream>, Status> {
        if !self.inner.session_rate.try_acquire() {
            crate::v2_observability::agent_session_rejected(
                crate::v2_observability::SessionRejectReason::RateLimit,
            );
            tracing::warn!(
                event = "v2_agent_session_rejected",
                outcome = "rejected",
                error_code = "rate_limit",
                "Agent session start rate exceeded"
            );
            return Err(Status::resource_exhausted(
                "Agent session start rate exceeded",
            ));
        }
        let permit = self
            .inner
            .session_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                crate::v2_observability::agent_session_rejected(
                    crate::v2_observability::SessionRejectReason::ConcurrencyLimit,
                );
                tracing::warn!(
                    event = "v2_agent_session_rejected",
                    outcome = "rejected",
                    error_code = "concurrency_limit",
                    "Agent session concurrency exceeded"
                );
                Status::resource_exhausted("Agent session concurrency exceeded")
            })?;
        crate::v2_observability::agent_session_started();
        let (outbound_tx, outbound_rx) = mpsc::channel(SESSION_QUEUE_DEPTH);
        let service = self.clone();
        tokio::spawn(
            async move {
                let _permit = permit;
                if let Err(error) = service
                    .run_session(request.into_inner(), outbound_tx.clone())
                    .await
                {
                    tracing::warn!(
                        event = "v2_hub_session_error",
                        device_id = %service.inner.device_id,
                        outcome = "ended",
                        error_code = error.safe_error_code(),
                        "V2 Hub Agent session ended with error"
                    );
                    let _ = outbound_tx.send(Err(error.grpc_status())).await;
                }
            }
            .instrument(tracing::info_span!("v2_agent_session")),
        );
        Ok(Response::new(Box::pin(ReceiverStream::new(outbound_rx))))
    }
}

fn emit_quarantine_created_alert(
    operation_id: &str,
    device_id: &str,
    generation: u64,
    capability: Option<DeviceCapability>,
    reason: IndeterminateReason,
) {
    crate::v2_observability::quarantine_created();
    tracing::error!(
        event = "v2_quarantine_created",
        operation_id,
        device_id,
        generation,
        capability = capability
            .map(crate::v2_observability::capability_name)
            .unwrap_or("unknown"),
        outcome = "operator_action_required",
        indeterminate_reason = crate::v2_observability::indeterminate_reason_name(reason),
        error_code = "device_indeterminate",
        "device quarantined; explicit operator resolution is required before reuse"
    );
}

fn committed_state_bytes(state: &HubPersistentState) -> usize {
    serde_json::to_vec(state)
        .map(|payload| payload.len())
        .unwrap_or(usize::MAX)
}

fn finalize_hub_state_commit(
    inner: &HubInner,
    lease: HubWriterLease,
    result: Result<crate::v2_hub_state_store::DurableHubState, HubStateStoreError>,
) -> Result<crate::v2_hub_state_store::DurableHubState, HubServiceError> {
    match result {
        Ok(committed) => {
            inner
                .last_checkpoint_bytes
                .store(committed_state_bytes(&committed.state), Ordering::Release);
            Ok(committed)
        }
        Err(error) => {
            if error.fences_current_writer() {
                inner.writer_fenced.store(true, Ordering::Release);
            }
            crate::v2_observability::persistence_failure(
                crate::v2_observability::PersistenceComponent::Hub,
            );
            tracing::error!(
                event = "v2_persistence_failure",
                device_id = %inner.device_id,
                writer_epoch = lease.epoch.0,
                expected_revision = lease.revision.0,
                outcome = "failed_closed",
                error_code = error.safe_error_code(),
                component = "hub",
                "Hub authoritative state commit failed"
            );
            Err(HubServiceError::StateStore(error))
        }
    }
}

fn commit_hub_state_sync(
    inner: &HubInner,
    lease: HubWriterLease,
    state: &HubPersistentState,
) -> Result<crate::v2_hub_state_store::DurableHubState, HubServiceError> {
    let HubStateStoreHandle::Sync(store) = &inner.state_store else {
        return Err(HubServiceError::InvalidConfig(
            "async Hub state store cannot use blocking persistence",
        ));
    };
    finalize_hub_state_commit(inner, lease, store.compare_and_commit(lease, state))
}

async fn commit_hub_state(
    inner: &HubInner,
    lease: HubWriterLease,
    state: &HubPersistentState,
) -> Result<crate::v2_hub_state_store::DurableHubState, HubServiceError> {
    let result = match &inner.state_store {
        HubStateStoreHandle::Sync(store) => store.compare_and_commit(lease, state),
        HubStateStoreHandle::Async(store) => store.compare_and_commit_async(lease, state).await,
    };
    finalize_hub_state_commit(inner, lease, result)
}

fn persist_locked_sync(
    inner: &HubInner,
    persistent: &mut PersistentHubState,
) -> Result<(), HubServiceError> {
    let _latency = crate::v2_observability::StageTimer::start(
        crate::v2_observability::LatencyStage::HubPersistence,
    );
    let state = HubPersistentState::capture(&persistent.registry, &persistent.execution);
    match commit_hub_state_sync(inner, persistent.writer, &state) {
        Ok(committed) => {
            persistent.writer = committed.lease();
            persistent.committed_registry = persistent.registry.clone();
            persistent.committed_execution = persistent.execution.clone();
            Ok(())
        }
        Err(error) => {
            persistent.registry = persistent.committed_registry.clone();
            persistent.execution = persistent.committed_execution.clone();
            Err(error)
        }
    }
}

async fn persist_locked(
    inner: &HubInner,
    persistent: &mut PersistentHubState,
) -> Result<(), HubServiceError> {
    let _latency = crate::v2_observability::StageTimer::start(
        crate::v2_observability::LatencyStage::HubPersistence,
    );
    let state = HubPersistentState::capture(&persistent.registry, &persistent.execution);
    match commit_hub_state(inner, persistent.writer, &state).await {
        Ok(committed) => {
            persistent.writer = committed.lease();
            persistent.committed_registry = persistent.registry.clone();
            persistent.committed_execution = persistent.execution.clone();
            Ok(())
        }
        Err(error) => {
            // Never let a mutation exist only in live memory. The caller receives the failure and
            // the live authority is restored to the last state that this writer durably committed.
            persistent.registry = persistent.committed_registry.clone();
            persistent.execution = persistent.committed_execution.clone();
            Err(error)
        }
    }
}

async fn persist_execution_candidate_locked(
    inner: &HubInner,
    persistent: &mut PersistentHubState,
    candidate: AuthoritativeOperationController,
) -> Result<(), HubServiceError> {
    let _latency = crate::v2_observability::StageTimer::start(
        crate::v2_observability::LatencyStage::HubPersistence,
    );
    let state = HubPersistentState::capture(&persistent.registry, &candidate);
    let committed = commit_hub_state(inner, persistent.writer, &state).await?;
    // Candidate state is promoted to live authority only after the provider's read-after-commit
    // verification succeeds.
    persistent.execution = candidate;
    persistent.writer = committed.lease();
    persistent.committed_registry = persistent.registry.clone();
    persistent.committed_execution = persistent.execution.clone();
    Ok(())
}

async fn next_agent(inbound: &mut Streaming<AgentFrame>) -> Result<AgentToHub, HubServiceError> {
    let frame = inbound
        .message()
        .await
        .map_err(HubServiceError::Status)?
        .ok_or(HubServiceError::InboundClosed)?;
    decode_agent_frame(frame).map_err(HubServiceError::Carrier)
}

fn unexpected_agent_message(expected: &'static str, message: &AgentToHub) -> HubServiceError {
    let got = message.kind();
    tracing::warn!(
        event = "v2_protocol_message_rejected",
        outcome = "rejected",
        error_code = "unexpected_message",
        expected_message = expected,
        message_kind = got,
        "unexpected Agent protocol message rejected"
    );
    HubServiceError::UnexpectedMessage { expected, got }
}

async fn send_command_hub(
    sender: &mpsc::Sender<Result<HubFrame, Status>>,
    message: HubToAgent,
) -> Result<(), HubCommandSendError> {
    let _latency = crate::v2_observability::StageTimer::start(
        crate::v2_observability::LatencyStage::HubEncodeEnqueue,
    );
    let frame = encode_hub_frame(&message).map_err(HubCommandSendError::EncodeBeforeEnqueue)?;
    sender
        .send(Ok(frame))
        .await
        .map_err(|_| HubCommandSendError::OutboundClosedBeforeEnqueue)
}

async fn send_hub(
    sender: &mpsc::Sender<Result<HubFrame, Status>>,
    message: HubToAgent,
) -> Result<(), HubServiceError> {
    sender
        .send(Ok(
            encode_hub_frame(&message).map_err(HubServiceError::Carrier)?
        ))
        .await
        .map_err(|_| HubServiceError::OutboundClosed)
}

fn recoverable_result_for(
    capability: DeviceCapability,
    result: &DeviceResult,
) -> Option<RecoverableOperationResult> {
    match (capability, result) {
        (DeviceCapability::ExecuteProcess, DeviceResult::Process { output, .. }) => {
            Some(RecoverableOperationResult::Process {
                output: output.clone(),
            })
        }
        (DeviceCapability::Shell, DeviceResult::Shell { output, .. }) => {
            Some(RecoverableOperationResult::Shell {
                output: output.clone(),
            })
        }
        (
            DeviceCapability::ExecuteProcess | DeviceCapability::Shell,
            DeviceResult::Error { code },
        ) => Some(RecoverableOperationResult::Error { code: *code }),
        (capability, _)
            if !matches!(capability.class(), crate::v2_m0::CapabilityClass::Observe) =>
        {
            Some(RecoverableOperationResult::EffectfulStatus)
        }
        _ => None,
    }
}

fn command_error_from_execution(error: crate::v2_m0_execution::ExecutionError) -> HubCommandError {
    use crate::v2_m0_execution::ExecutionError;
    match error {
        ExecutionError::OperationReplay => HubCommandError::OperationReplay,
        ExecutionError::BackpressureRejected | ExecutionError::AgentBusy => HubCommandError::Busy,
        ExecutionError::DeviceIndeterminate { operation_id } => {
            HubCommandError::DeviceIndeterminate { operation_id }
        }
        ExecutionError::MutationResumeRequired { operation_id } => {
            HubCommandError::MutationResumeRequired { operation_id }
        }
        ExecutionError::UnknownOperation => HubCommandError::UnknownOperation,
        _ => HubCommandError::Rejected,
    }
}

fn unix_time_ms() -> Result<u64, HubServiceError> {
    Ok(u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| HubServiceError::SystemClockBeforeEpoch)?
            .as_millis(),
    )
    .unwrap_or(u64::MAX))
}

fn validate_managed_job_status(status: &ManagedJobStatus) -> Result<(), HubCommandError> {
    if status.lease_remaining_ms > MAX_MANAGED_JOB_LEASE_MS
        || status.hard_lifetime_remaining_ms > MAX_MANAGED_JOB_LIFETIME_MS
    {
        return Err(HubCommandError::UnexpectedResult);
    }
    Ok(())
}

fn validate_playwright_test_status(status: &PlaywrightTestStatus) -> Result<(), HubCommandError> {
    validate_managed_job_status(&status.job)?;
    if status.artifact_count > 4096 || status.artifact_total_bytes > 512 * 1024 * 1024 {
        return Err(HubCommandError::UnexpectedResult);
    }
    Ok(())
}

fn validate_managed_job_output(
    range: &ManagedJobOutputRange,
    requested_offset: u64,
    max_bytes: u64,
) -> Result<(), HubCommandError> {
    if range.requested_offset != requested_offset
        || range.earliest_available_offset > range.total_bytes
        || range.next_offset > range.total_bytes
        || range
            .total_bytes
            .saturating_sub(range.earliest_available_offset)
            > u64::try_from(DEFAULT_MANAGED_JOB_OUTPUT_BYTES_PER_STREAM)
                .map_err(|_| HubCommandError::UnexpectedResult)?
        || u64::try_from(range.bytes.len()).map_err(|_| HubCommandError::UnexpectedResult)?
            > max_bytes
        || range.gap_before_range != (requested_offset < range.earliest_available_offset)
        || range.history_truncated != (range.earliest_available_offset > 0)
        || (range.eof && range.next_offset < range.total_bytes)
    {
        return Err(HubCommandError::UnexpectedResult);
    }
    let start = requested_offset
        .max(range.earliest_available_offset)
        .min(range.total_bytes);
    let expected_next = start.saturating_add(
        u64::try_from(range.bytes.len()).map_err(|_| HubCommandError::UnexpectedResult)?,
    );
    if expected_next != range.next_offset {
        return Err(HubCommandError::UnexpectedResult);
    }
    Ok(())
}

fn random_operation_id() -> String {
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    let mut output = String::from("op_");
    for byte in random {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn random_handoff_request_id() -> String {
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    let mut output = String::from("handoff_req_");
    for byte in random {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[derive(Clone, PartialEq, Eq)]
pub enum HubCommandError {
    AgentOffline,
    SessionSuperseded,
    SessionClosed,
    CancelledBeforeDispatch,
    ConfirmedNotExecuted,
    SemanticConstraintSnapshotStale,
    OperationReplay,
    Busy,
    UnknownOperation,
    DeviceIndeterminate { operation_id: String },
    MutationResumeRequired { operation_id: String },
    Rejected,
    GrantSigningUnavailable,
    EphemeralRef(HubEphemeralRefError),
    Remote(DeviceErrorCode),
    UnexpectedResult,
    Indeterminate,
}

impl SafeErrorCode for HubCommandError {
    fn safe_error_code(&self) -> &'static str {
        match self {
            Self::AgentOffline => "agent_offline",
            Self::SessionSuperseded => "session_superseded",
            Self::SessionClosed => "session_closed",
            Self::CancelledBeforeDispatch => "cancelled_before_dispatch",
            Self::ConfirmedNotExecuted => "confirmed_not_executed",
            Self::SemanticConstraintSnapshotStale => "semantic_constraint_snapshot_stale",
            Self::OperationReplay => "operation_replay",
            Self::Busy => "busy",
            Self::UnknownOperation => "unknown_operation",
            Self::DeviceIndeterminate { .. } | Self::Indeterminate => "device_indeterminate",
            Self::MutationResumeRequired { .. } => "mutation_resume_required",
            Self::Rejected => "rejected",
            Self::GrantSigningUnavailable => "grant_signing_unavailable",
            Self::EphemeralRef(error) => error.safe_error_code(),
            Self::Remote(_) => "remote_error",
            Self::UnexpectedResult => "unexpected_result",
        }
    }
}

impl fmt::Debug for HubCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.safe_error_code())
    }
}

impl fmt::Display for HubCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.safe_error_code())
    }
}

impl std::error::Error for HubCommandError {}

pub enum HubServiceError {
    InvalidConfig(&'static str),
    Persistence(PersistenceError),
    StateStore(HubStateStoreError),
    OnlineRecovery(RecoveryError),
    StateDirectoryLock(StateDirectoryLockError),
    Control(crate::v2_m0::ControlError),
    Execution(crate::v2_m0_execution::ExecutionError),
    Transport(crate::v2_m0_transport::TransportError),
    Trust(crate::v2_m0_trust::TrustError),
    Carrier(crate::v2_m1_grpc::GrpcCarrierError),
    Status(Status),
    WrongDevice,
    StaleSession,
    InboundClosed,
    OutboundClosed,
    HeartbeatTimeout,
    UnexpectedMessage {
        expected: &'static str,
        got: &'static str,
    },
    UnexpectedResultType,
    PendingOperationMissing,
    CheckpointDeviceTrustMismatch,
    StateBusy,
    SystemClockBeforeEpoch,
}

impl From<crate::v2_m0::ControlError> for HubServiceError {
    fn from(error: crate::v2_m0::ControlError) -> Self {
        Self::Control(error)
    }
}

impl From<crate::v2_m0_execution::ExecutionError> for HubServiceError {
    fn from(error: crate::v2_m0_execution::ExecutionError) -> Self {
        Self::Execution(error)
    }
}

impl From<crate::v2_m0_transport::TransportError> for HubServiceError {
    fn from(error: crate::v2_m0_transport::TransportError) -> Self {
        Self::Transport(error)
    }
}

impl HubServiceError {
    fn grpc_status(&self) -> Status {
        match self {
            Self::HeartbeatTimeout
            | Self::InboundClosed
            | Self::OutboundClosed
            | Self::Status(_) => Status::unavailable("Agent session transport unavailable"),
            Self::WrongDevice | Self::CheckpointDeviceTrustMismatch => {
                Status::permission_denied("Agent identity rejected")
            }
            Self::Transport(crate::v2_m0_transport::TransportError::UnsupportedSchema {
                ..
            }) => Status::failed_precondition(
                crate::v2_m1_grpc::HUB_AGENT_SCHEMA_INCOMPATIBLE_MESSAGE,
            ),
            Self::Transport(_) => Status::failed_precondition("Agent protocol rejected"),
            _ => Status::failed_precondition("Agent session rejected"),
        }
    }
}

impl SafeErrorCode for HubServiceError {
    fn safe_error_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "invalid_config",
            Self::Persistence(error) => error.safe_error_code(),
            Self::StateStore(error) => error.safe_error_code(),
            Self::OnlineRecovery(error) => error.safe_code(),
            Self::StateDirectoryLock(StateDirectoryLockError::Busy) => "state_directory_busy",
            Self::StateDirectoryLock(_) => "state_directory_lock_error",
            Self::Control(_) => "control_error",
            Self::Execution(_) => "execution_error",
            Self::Transport(crate::v2_m0_transport::TransportError::UnsupportedSchema {
                ..
            }) => "hub_agent_schema_incompatible",
            Self::Transport(_) => "protocol_error",
            Self::Trust(_) => "trust_error",
            Self::Carrier(_) => "carrier_error",
            Self::Status(_) => "grpc_status",
            Self::WrongDevice => "wrong_device",
            Self::StaleSession => "stale_session",
            Self::InboundClosed => "inbound_closed",
            Self::OutboundClosed => "outbound_closed",
            Self::HeartbeatTimeout => "heartbeat_timeout",
            Self::UnexpectedMessage { .. } => "unexpected_message",
            Self::UnexpectedResultType => "unexpected_result_type",
            Self::PendingOperationMissing => "pending_operation_missing",
            Self::CheckpointDeviceTrustMismatch => "checkpoint_device_trust_mismatch",
            Self::StateBusy => "state_busy",
            Self::SystemClockBeforeEpoch => "system_clock_before_epoch",
        }
    }
}

impl fmt::Debug for HubServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMessage { expected, got } => f
                .debug_struct("unexpected_message")
                .field("expected", expected)
                .field("got", got)
                .finish(),
            _ => f.write_str(self.safe_error_code()),
        }
    }
}

impl fmt::Display for HubServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for HubServiceError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_m0::DeviceIdentity;
    use crate::v2_m0::GrantAuthority;
    use crate::v2_m0_transport::RemoteHandoffOperatorCommand;
    use crate::v2_m0_trust::build_device_key_rotation;
    use crate::v2_m1_persistence::CheckpointStore;

    #[test]
    fn unsupported_hub_agent_schema_has_bounded_specific_grpc_status() {
        let error =
            HubServiceError::Transport(crate::v2_m0_transport::TransportError::UnsupportedSchema {
                got: 4,
            });
        let status = error.grpc_status();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            status.message(),
            crate::v2_m1_grpc::HUB_AGENT_SCHEMA_INCOMPATIBLE_MESSAGE
        );
        assert_eq!(error.safe_error_code(), "hub_agent_schema_incompatible");
    }
    fn test_state_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cumg-v2-hub-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }

    #[test]
    fn session_lifetime_requires_a_strictly_smaller_nonzero_reauth_drain() {
        let base = HubServiceConfig {
            state_dir: test_state_dir("session-lifetime-config"),
            heartbeat_timeout: Duration::from_secs(5),
            max_agent_session_lifetime: Duration::from_secs(60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 1,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 30,
        };
        assert!(base.validate().is_ok());

        let mut equal = base.clone();
        equal.agent_session_reauth_drain = equal.max_agent_session_lifetime;
        assert!(matches!(
            equal.validate(),
            Err(HubServiceError::InvalidConfig(_))
        ));

        let mut zero = base.clone();
        zero.agent_session_reauth_drain = Duration::ZERO;
        assert!(matches!(
            zero.validate(),
            Err(HubServiceError::InvalidConfig(_))
        ));

        let _ = std::fs::remove_dir_all(base.state_dir);
    }

    #[test]
    fn backend_cleanup_waits_for_every_pending_contextual_command() {
        use crate::v2_browser_runtime::BrowserBackendCommand;
        let context = "ctx_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "ctx_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let entry = |command| PendingOperation {
            owner: OperationOwner::local_hub(),
            command,
            expected_semantic_constraint_snapshot: None,
            handoff: None,
            envelope: None,
            reply: oneshot::channel().0,
        };
        let mut pending = HashMap::from([
            (
                "native".to_owned(),
                entry(DeviceCommand::InspectWindowContextual {
                    context_id: context.into(),
                    process_id: 1,
                    window_id: 2,
                    query: None,
                    max_elements: 2,
                    max_depth: 2,
                    include_screenshot: false,
                }),
            ),
            (
                "browser".to_owned(),
                entry(DeviceCommand::Browser {
                    command: BrowserBackendCommand::Bind {
                        context_id: context.into(),
                        process_id: 1,
                        window_id: 2,
                    },
                }),
            ),
            (
                "stage".to_owned(),
                entry(DeviceCommand::StageBrowserUploadFile {
                    context_id: context.into(),
                    file_name: "fixture.txt".into(),
                    data_base64: crate::v2_m0::BrowserUploadPayload::after_contract_validation(
                        "YQ==".into(),
                    ),
                    expected_bytes: 1,
                }),
            ),
            ("unrelated".to_owned(), entry(DeviceCommand::ScreenGeometry)),
        ]);
        assert!(backend_session_end_ready(other, &pending));
        assert!(!backend_session_end_ready(context, &pending));
        for id in ["native", "browser"] {
            pending.remove(id);
            assert!(!backend_session_end_ready(context, &pending));
        }
        pending.remove("stage");
        assert!(backend_session_end_ready(context, &pending));
        assert_eq!(pending.len(), 1);
    }

    #[tokio::test]
    async fn second_backend_session_fence_rejects_stale_generation_or_revision_without_dispatch() {
        let state_dir = test_state_dir("second-backend-session-fence");
        let device = DeviceIdentity::generate();
        let (_hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();

        let second_backend = CapabilityAdvertisement {
            backend: "macos-mcp".into(),
            backend_version: "0.4.0".into(),
            platform: "macos".into(),
            capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
            revision: 41,
            supported: vec![
                DeviceCapability::ListApplications,
                DeviceCapability::PointerClick,
                DeviceCapability::MovePointer,
            ],
        };
        let (command_tx, mut command_rx) = mpsc::channel(4);
        let (supersede, _supersede_rx) = watch::channel(false);
        {
            let mut live = handle.inner.live.lock().await;
            *live = Some(LiveSession {
                generation: 7,
                capability_revision: second_backend.revision,
                command_tx,
                supersede,
            });
        }

        for (operation_id, expected_session) in [
            (
                "op-second-backend-stale-generation",
                (6, second_backend.revision),
            ),
            (
                "op-second-backend-stale-revision",
                (7, second_backend.revision - 1),
            ),
        ] {
            let result = handle
                .start_command_as_with_id_and_metadata_for_session(
                    OperationOwner::local_hub(),
                    operation_id.to_owned(),
                    DeviceCommand::PointerClick {
                        x: 10,
                        y: 20,
                        button: crate::v2_m0::PointerButton::Left,
                    },
                    OperationAdmissionMetadata::empty(),
                    expected_session,
                )
                .await;
            assert!(matches!(result, Err(HubCommandError::SessionSuperseded)));
            assert!(matches!(
                command_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
        }

        let submit = |expected_session| {
            handle.try_start_guarded_command(
                OperationOwner::local_hub(),
                random_operation_id(),
                DeviceCommand::ScreenGeometry,
                OperationAdmissionMetadata::empty(),
                GuardedCommandFence {
                    session: Some(expected_session),
                    observation_epoch: handle.observation_epoch(),
                    handoff: None,
                },
            )
        };
        assert!(matches!(
            submit((6, second_backend.revision)).await,
            Err(HubCommandError::SessionSuperseded)
        ));
        assert!(command_rx.try_recv().is_err());
        // A contended live mutex or full inbox never waits under the outer
        // interaction guard, and does not enqueue the rejected request.
        let held = handle.inner.live.lock().await;
        assert!(matches!(
            submit((7, second_backend.revision)).await,
            Err(HubCommandError::Busy)
        ));
        drop(held);
        for _ in 0..4 {
            assert!(submit((7, second_backend.revision)).await.is_ok());
        }
        assert!(matches!(
            submit((7, second_backend.revision)).await,
            Err(HubCommandError::Busy)
        ));
        for _ in 0..4 {
            assert!(matches!(
                command_rx.try_recv(),
                Ok(HubRequest::Execute { .. })
            ));
        }
        assert!(command_rx.try_recv().is_err());
        let initial = handle.observation_epoch();
        let read = handle
            .start_command(DeviceCommand::ScreenGeometry)
            .await
            .unwrap();
        assert_eq!(read.observation_epoch, initial);
        assert!(matches!(
            command_rx.try_recv(),
            Ok(HubRequest::Execute { .. })
        ));
        let direct = handle
            .start_command(DeviceCommand::PointerClick {
                x: 1,
                y: 2,
                button: crate::v2_m0::PointerButton::Left,
            })
            .await
            .unwrap();
        assert_eq!(direct.observation_epoch, initial + 1);
        assert!(matches!(
            command_rx.try_recv(),
            Ok(HubRequest::Execute { .. })
        ));
        assert!(matches!(
            handle
                .try_start_guarded_command(
                    OperationOwner::local_hub(),
                    random_operation_id(),
                    DeviceCommand::ScreenGeometry,
                    OperationAdmissionMetadata::empty(),
                    GuardedCommandFence {
                        session: Some((7, second_backend.revision)),
                        observation_epoch: initial,
                        handoff: None
                    },
                )
                .await,
            Err(HubCommandError::Busy)
        ));
        assert!(command_rx.try_recv().is_err());
        // A full inbox must not change the observation epoch even for a
        // potentially effectful command.
        for _ in 0..4 {
            submit((7, second_backend.revision)).await.unwrap();
        }
        assert!(matches!(
            handle
                .try_start_guarded_command(
                    OperationOwner::local_hub(),
                    random_operation_id(),
                    DeviceCommand::PointerClick {
                        x: 1,
                        y: 2,
                        button: crate::v2_m0::PointerButton::Left
                    },
                    OperationAdmissionMetadata::empty(),
                    GuardedCommandFence {
                        session: Some((7, second_backend.revision)),
                        observation_epoch: initial + 1,
                        handoff: None
                    },
                )
                .await,
            Err(HubCommandError::Busy)
        ));
        assert_eq!(handle.observation_epoch(), initial + 1);
        for _ in 0..4 {
            assert!(matches!(
                command_rx.try_recv(),
                Ok(HubRequest::Execute { .. })
            ));
        }
        // Test the actual Hub Handoff inbox boundary without impersonating
        // an Agent acknowledgement: dropping the receiver's reply proves
        // only insertion/retirement, not successful Human control.
        use crate::v2_m0_transport::RemoteHandoffOperatorCommand;
        for (command, expected) in [
            (RemoteHandoffOperatorCommand::Status, initial + 1),
            (RemoteHandoffOperatorCommand::Begin, initial + 2),
        ] {
            let request = RemoteHandoffRequestKind::Operator {
                command,
                authority: None,
            };
            let call = handle.handoff_request(request);
            let observe = async {
                let received = command_rx.recv().await.unwrap();
                assert!(matches!(received, HubRequest::Handoff { .. }));
                assert_eq!(handle.observation_epoch(), expected);
                drop(received);
            };
            let (outcome, ()) = tokio::join!(call, observe);
            assert!(matches!(outcome, Err(HubCommandError::SessionClosed)));
        }
        // Exercise the production coordinator and real Hub inbox together.
        // Force selection capture before a capacity wait, then invalidate,
        // replace, expire, or supersede it before allowing insertion.
        use crate::{
            v2_handoff_coordinator::{
                HandoffAdmission, HandoffCoordinator, HandoffOperatorCommand,
                HandoffOperatorControlError, HandoffSessionFence,
            },
            v2_m0_trust::AuthenticatedClientPrincipal,
        };
        let coordinator = HandoffCoordinator::agent_owned(handle.clone());
        let principal =
            AuthenticatedClientPrincipal::new("https://issuer.example", "operator-fixture")
                .unwrap();
        let context_id = "ctx_0123456789abcdef0123456789abcdef";
        let selection_session = Some(HandoffSessionFence {
            generation: 7,
            capability_revision: second_backend.revision,
        });
        let publish = |ttl| {
            let command = DeviceCommand::InspectWindowContextual {
                context_id: context_id.to_owned(),
                process_id: 12,
                window_id: 34,
                query: None,
                max_elements: 20,
                max_depth: 5,
                include_screenshot: false,
            };
            let binding = coordinator
                .prepare_admission(
                    &principal,
                    handle.device_id(),
                    7,
                    second_backend.revision,
                    &command,
                    Some(ttl),
                )
                .unwrap();
            coordinator.publish_admitted_selection(
                &HandoffAdmission {
                    binding,
                    verification: None,
                    verification_local_to_agent: true,
                },
                Some(ttl),
            );
        };
        let epoch = handle.observation_epoch();
        for case in [
            "closed",
            "observed_closed",
            "replaced",
            "expired",
            "superseded",
            "generation",
        ] {
            for _ in 0..4 {
                submit((7, second_backend.revision)).await.unwrap();
            }
            publish(if case == "expired" {
                Duration::from_millis(300)
            } else {
                Duration::from_secs(5)
            });
            let admitted = case != "observed_closed";
            let selection_handle = coordinator
                .issue_operator_context_handle(admitted, selection_session)
                .unwrap();
            let call = coordinator.operator_control_for_context(
                if admitted {
                    HandoffOperatorCommand::Begin
                } else {
                    HandoffOperatorCommand::RecoverReissue
                },
                selection_session,
                &selection_handle,
            );
            tokio::pin!(call);
            // Poll once into the full inbox's reserve wait, without a timing race.
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(call.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            match case {
                "closed" | "observed_closed" => coordinator.invalidate_context(context_id),
                "replaced" => publish(Duration::from_secs(5)),
                "expired" => tokio::time::sleep(Duration::from_millis(350)).await,
                "superseded" => {
                    handle
                        .inner
                        .live
                        .lock()
                        .await
                        .as_mut()
                        .unwrap()
                        .capability_revision += 1;
                }
                "generation" => {
                    handle.inner.live.lock().await.as_mut().unwrap().generation += 1;
                }
                _ => unreachable!(),
            }
            for _ in 0..4 {
                assert!(matches!(
                    command_rx.try_recv(),
                    Ok(HubRequest::Execute { .. })
                ));
            }
            let outcome = tokio::time::timeout(Duration::from_secs(2), call)
                .await
                .unwrap();
            if matches!(case, "superseded" | "generation") {
                assert!(matches!(
                    outcome,
                    Err(HandoffOperatorControlError::Runtime(_))
                ));
                let mut live = handle.inner.live.lock().await;
                let live = live.as_mut().unwrap();
                live.capability_revision = second_backend.revision;
                live.generation = 7;
            } else {
                assert!(
                    matches!(
                        outcome,
                        Err(HandoffOperatorControlError::NoFreshExactWindow)
                    ),
                    "{case}"
                );
            }
            assert!(
                command_rx.try_recv().is_err(),
                "{case}: no stale operator request may enter the inbox"
            );
            assert_eq!(
                handle.observation_epoch(),
                epoch,
                "{case}: refusal must not retire observations"
            );
        }
        // Positive control: a fresh exact selection reaches the same inbox.
        publish(Duration::from_secs(5));
        let call = coordinator.operator_control(HandoffOperatorCommand::Begin, selection_session);
        let observe = async {
            let request = command_rx.recv().await.unwrap();
            assert!(matches!(request, HubRequest::Handoff { .. }));
            assert_eq!(handle.observation_epoch(), epoch + 1);
            drop(request);
        };
        let (outcome, ()) = tokio::join!(call, observe);
        assert!(matches!(
            outcome,
            Err(HandoffOperatorControlError::Runtime(_))
        ));
        drop(coordinator);
        drop(handle);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn second_backend_post_dispatch_unproven_result_is_durable_quarantine_without_replay() {
        let state_dir = test_state_dir("second-backend-post-dispatch-unproven");
        let device = DeviceIdentity::generate();
        let hub_identity = HubIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: hub_identity.clone(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let config = HubServiceConfig {
            state_dir: state_dir.clone(),
            heartbeat_timeout: Duration::from_secs(5),
            max_agent_session_lifetime: Duration::from_secs(60 * 60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 1,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 30,
        };
        let (hub, handle) = SingleDeviceHub::new(config.clone(), material.clone()).unwrap();
        let device_id = hub.inner.device_id.clone();
        let capability_revision = 41;
        let hello = AgentHello::new(
            device_id.clone(),
            CapabilityAdvertisement {
                backend: "macos-mcp".into(),
                backend_version: "0.4.0".into(),
                platform: "macos".into(),
                capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                revision: capability_revision,
                supported: vec![
                    DeviceCapability::ListApplications,
                    DeviceCapability::PointerClick,
                    DeviceCapability::MovePointer,
                ],
            },
        );
        let challenge = hub_identity.challenge(&hello).unwrap();
        let owner = OperationOwner::local_hub();
        let operation_id = "op-second-backend-unproven".to_owned();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: device_id.clone(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    DeviceCapability::PointerClick,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let mut pending = HashMap::from([(
            operation_id.clone(),
            PendingOperation {
                owner: owner.clone(),
                command: DeviceCommand::PointerClick {
                    x: 10,
                    y: 20,
                    button: crate::v2_m0::PointerButton::Left,
                },
                expected_semantic_constraint_snapshot: None,
                handoff: None,
                envelope: None,
                reply: reply_tx,
            },
        )]);
        let mut queue_order = VecDeque::new();
        let (outbound, mut outbound_rx) = mpsc::channel(4);
        assert!(matches!(
            hub.dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                capability_revision,
                &TrustedSessionClock::new(10),
                &operation_id,
                &mut pending,
            )
            .await
            .unwrap(),
            DispatchOutcome::Sent
        ));
        assert!(
            outbound_rx.recv().await.is_some(),
            "effectful command must be accepted by the Hub outbound queue before ambiguity"
        );

        let remote = crate::v2_m0_transport::build_remote_result(
            &device,
            &hello,
            &challenge,
            crate::v2_m0::CommandResultEnvelope {
                schema_version: CONTROL_SCHEMA_VERSION,
                device_id: device_id.clone(),
                device_generation: 1,
                capability_revision,
                operation_id: operation_id.clone(),
                result: DeviceResult::Error {
                    code: DeviceErrorCode::BackendOutcomeIndeterminate,
                },
            },
        )
        .unwrap();
        hub.handle_result(
            remote,
            &outbound,
            &hello,
            &challenge,
            1,
            capability_revision,
            &TrustedSessionClock::new(10),
            &mut pending,
            &mut queue_order,
        )
        .await
        .unwrap();

        assert!(pending.is_empty());
        assert!(matches!(
            reply_rx.await.unwrap(),
            Err(HubCommandError::DeviceIndeterminate { operation_id: id }) if id == operation_id
        ));
        {
            let mut persistent = handle.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(&operation_id),
                Some(HubOperationState::Indeterminate)
            );
            let quarantine = persistent.execution.quarantine(&device_id).unwrap();
            assert_eq!(
                quarantine.reason,
                IndeterminateReason::BackendOutcomeUnproven
            );
            assert!(persistent.execution.auto_resolutions().is_empty());
            assert!(matches!(
                persistent.execution.prepare(
                    OperationRef {
                        device_id: device_id.clone(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    DeviceCapability::PointerClick,
                    3,
                ),
                Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
            ));
        }

        // Restart/reconnect cannot reinterpret the missing provider proof as
        // non-execution, and the old operation is never re-enqueued.
        drop(hub);
        drop(handle);
        let (restarted, restarted_handle) = SingleDeviceHub::new(config, material).unwrap();
        let persistent = restarted_handle.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(&operation_id),
            Some(HubOperationState::Indeterminate)
        );
        let quarantine = persistent.execution.quarantine(&device_id).unwrap();
        assert_eq!(
            quarantine.reason,
            IndeterminateReason::BackendOutcomeUnproven
        );
        assert!(persistent.execution.auto_resolutions().is_empty());
        drop(persistent);
        drop(restarted);
        drop(restarted_handle);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn semantic_constraint_snapshot_is_immutable_and_stale_admission_cancels_before_dispatch()
    {
        use crate::v2_execution_safety::{
            OperationAdmissionMetadata, SemanticConstraintAdmissionEvidence,
        };

        let immutable_state = test_state_dir("semantic-snapshot-immutable");
        let device = DeviceIdentity::generate();
        let (_hub, immutable_handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: immutable_state.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        immutable_handle
            .install_semantic_constraint_snapshot(7, &digest_a)
            .unwrap();
        immutable_handle
            .install_semantic_constraint_snapshot(7, &digest_a)
            .unwrap();
        assert_eq!(
            immutable_handle.install_semantic_constraint_snapshot(7, &digest_b),
            Err(HubCommandError::Rejected)
        );
        assert_eq!(
            immutable_handle.install_semantic_constraint_snapshot(8, &digest_a),
            Err(HubCommandError::Rejected)
        );
        drop(immutable_handle);
        let _ = std::fs::remove_dir_all(immutable_state);

        let state_dir = test_state_dir("semantic-snapshot-stale");
        let device = DeviceIdentity::generate();
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();

        let operation_id = "op-semantic-snapshot-stale".to_owned();
        let owner = OperationOwner::local_hub();
        let admitted = SemanticConstraintAdmissionEvidence {
            revision: 7,
            snapshot_digest: digest_a.clone(),
            kind: "type_text_max_utf8_bytes".into(),
            rule_id: "text-small".into(),
        };
        let expected = SemanticConstraintSnapshotIdentity::from_evidence(&admitted);
        let metadata = OperationAdmissionMetadata {
            audit: Default::default(),
            request_fingerprint: None,
            evidence_envelope: None,
            recovery_target: None,
            semantic_constraint: Some(admitted),
        };
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare_with_metadata(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    DeviceCapability::TypeText,
                    metadata,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }
        handle
            .install_semantic_constraint_snapshot(8, &digest_b)
            .unwrap();
        assert!(!semantic_constraint_snapshot_is_current(
            &hub.inner,
            Some(&expected),
        ));

        let (reply_tx, reply_rx) = oneshot::channel();
        let mut pending = HashMap::from([(
            operation_id.clone(),
            PendingOperation {
                owner: owner.clone(),
                command: DeviceCommand::TypeText {
                    text: "approved".into(),
                },
                expected_semantic_constraint_snapshot: Some(expected),
                handoff: None,
                envelope: None,
                reply: reply_tx,
            },
        )]);
        let outcome = hub
            .reject_for_semantic_constraint_snapshot(&operation_id, &owner, 1, &mut pending)
            .await
            .unwrap();
        assert!(matches!(outcome, DispatchOutcome::Rejected(_)));
        assert!(pending.is_empty());
        assert_eq!(
            reply_rx.await.unwrap(),
            Err(HubCommandError::SemanticConstraintSnapshotStale)
        );
        let persistent = handle.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(&operation_id),
            Some(HubOperationState::Cancelled)
        );
        assert!(
            persistent
                .execution
                .quarantine(handle.device_id())
                .is_none()
        );
        let snapshot = persistent.execution.snapshot_for_restart();
        let record = snapshot
            .operations
            .iter()
            .find(|record| record.operation.operation_id == operation_id)
            .unwrap();
        assert_eq!(record.dispatched_at_ms, None);
        assert!(record.dispatch_binding.is_none());
        assert_eq!(record.semantic_constraint.as_ref().unwrap().revision, 7);
        assert_eq!(
            record.semantic_constraint.as_ref().unwrap().snapshot_digest,
            digest_a
        );
        drop(persistent);
        drop(hub);
        drop(handle);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[test]
    fn startup_exclusively_owns_the_state_directory_until_all_handles_drop() {
        let state_dir = test_state_dir("state-lock");
        let config = HubServiceConfig {
            state_dir: state_dir.clone(),
            heartbeat_timeout: Duration::from_secs(5),
            max_agent_session_lifetime: Duration::from_secs(60 * 60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 1,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 30,
        };
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: DeviceIdentity::generate().verifying_key(),
            device_rotation: None,
        };
        let (first, first_handle) = SingleDeviceHub::new(config.clone(), material.clone()).unwrap();
        assert!(matches!(
            SingleDeviceHub::new(config.clone(), material.clone()),
            Err(HubServiceError::StateDirectoryLock(
                StateDirectoryLockError::Busy
            ))
        ));
        drop(first);
        assert!(matches!(
            SingleDeviceHub::new(config.clone(), material.clone()),
            Err(HubServiceError::StateDirectoryLock(
                StateDirectoryLockError::Busy
            ))
        ));
        drop(first_handle);
        let (restarted, restarted_handle) = SingleDeviceHub::new(config, material).unwrap();
        drop(restarted);
        drop(restarted_handle);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[test]
    fn startup_preserves_stable_device_id_across_dual_signed_device_rotation() {
        let state_dir = test_state_dir("device-rotation");
        let config = HubServiceConfig {
            state_dir: state_dir.clone(),
            heartbeat_timeout: Duration::from_secs(5),
            max_agent_session_lifetime: Duration::from_secs(60 * 60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 1,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 30,
        };
        let old_device = DeviceIdentity::generate();
        let hub_identity = HubIdentity::generate();
        let grants = GrantAuthority::generate();
        let (first, _) = SingleDeviceHub::new(
            config.clone(),
            HubProvisionedMaterial {
                hub_identity: hub_identity.clone(),
                grant_signer: grants.clone().into(),
                device_verifier: old_device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let stable_device_id = first.device_id().to_owned();
        drop(first);

        let new_device = DeviceIdentity::generate();
        let rotation =
            build_device_key_rotation(&stable_device_id, &old_device, &new_device, 1).unwrap();
        let (rotated, _) = SingleDeviceHub::new(
            config.clone(),
            HubProvisionedMaterial {
                hub_identity: hub_identity.clone(),
                grant_signer: grants.clone().into(),
                device_verifier: new_device.verifying_key(),
                device_rotation: Some(rotation),
            },
        )
        .unwrap();
        assert_eq!(rotated.device_id(), stable_device_id);
        drop(rotated);

        let (restarted, _) = SingleDeviceHub::new(
            config,
            HubProvisionedMaterial {
                hub_identity,
                grant_signer: grants.into(),
                device_verifier: new_device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        assert_eq!(restarted.device_id(), stable_device_id);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn signed_backend_timeout_ack_preserves_timeout_quarantine_reason() {
        let state_dir = test_state_dir("backend-timeout-ack");
        let device = DeviceIdentity::generate();
        let hub_identity = HubIdentity::generate();
        let (hub, _handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: hub_identity.clone(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let device_id = hub.inner.device_id.clone();
        let hello = AgentHello::new(
            device_id.clone(),
            CapabilityAdvertisement {
                backend: "fixture".into(),
                backend_version: "1".into(),
                platform: "test".into(),
                capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                revision: 1,
                supported: vec![DeviceCapability::TypeText],
            },
        );
        let challenge = hub_identity.challenge(&hello).unwrap();
        let owner = OperationOwner::local_hub();
        let operation_id = "op_timeout_ack_0123456789abcdef".to_owned();
        {
            let mut persistent = hub.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: device_id.clone(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    DeviceCapability::TypeText,
                    1,
                )
                .unwrap();
            persistent
                .execution
                .mark_dispatched(&operation_id, &owner, 1, 2)
                .unwrap();
            persist_locked(&hub.inner, &mut persistent).await.unwrap();
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut pending = HashMap::from([(
            operation_id.clone(),
            PendingOperation {
                owner,
                command: DeviceCommand::TypeText {
                    text: "redacted".into(),
                },
                expected_semantic_constraint_snapshot: None,
                handoff: None,
                envelope: None,
                reply: reply_tx,
            },
        )]);
        let mut queue_order = VecDeque::new();
        let (outbound, _outbound_rx) = mpsc::channel(4);
        let ack = crate::v2_m0_transport::build_remote_indeterminate_ack(
            &device,
            &hello,
            &challenge,
            1,
            operation_id.clone(),
            RemoteIndeterminateCause::BackendTimedOut,
        )
        .unwrap();

        hub.handle_indeterminate_ack(
            ack,
            &outbound,
            &hello,
            &challenge,
            1,
            &TrustedSessionClock::new(10),
            &mut pending,
            &mut queue_order,
        )
        .await
        .unwrap();

        assert!(pending.is_empty());
        assert!(matches!(
            reply_rx.await.unwrap(),
            Err(HubCommandError::DeviceIndeterminate { operation_id: id }) if id == operation_id
        ));
        let persistent = hub.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(&operation_id),
            Some(HubOperationState::Indeterminate)
        );
        let quarantine = persistent.execution.quarantine(&device_id).unwrap();
        assert_eq!(quarantine.reason, IndeterminateReason::BackendTimedOut);
        drop(persistent);
        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn handoff_begin_never_bypasses_desktop_quarantine() {
        let state_dir = test_state_dir("handoff-operator-quarantine");
        let device = DeviceIdentity::generate();
        let (_hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let owner = OperationOwner::local_hub();
        let operation_id = "op-handoff-quarantine".to_owned();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    crate::v2_m0::DeviceCapability::Shell,
                    1,
                )
                .unwrap();
            persistent
                .execution
                .mark_dispatched(&operation_id, &owner, 1, 2)
                .unwrap();
            persistent
                .execution
                .mark_connection_lost(&operation_id, 3)
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }

        assert_eq!(
            handle
                .handoff_request(RemoteHandoffRequestKind::Operator {
                    command: RemoteHandoffOperatorCommand::Begin,
                    authority: None,
                })
                .await,
            Err(HubCommandError::DeviceIndeterminate { operation_id })
        );
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn handoff_lifecycle_control_is_rejected_while_device_work_is_active() {
        let state_dir = test_state_dir("handoff-operator-busy");
        let device = DeviceIdentity::generate();
        let (_hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let owner = OperationOwner::local_hub();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: "op-handoff-operator-busy".into(),
                    },
                    owner,
                    crate::v2_m0::DeviceCapability::Shell,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }

        assert_eq!(
            handle
                .handoff_request(RemoteHandoffRequestKind::Operator {
                    command: RemoteHandoffOperatorCommand::Begin,
                    authority: None,
                })
                .await,
            Err(HubCommandError::Busy)
        );
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn shutdown_drain_closes_new_admission_gate() {
        let state_dir = test_state_dir("shutdown-drain-admission");
        let device = DeviceIdentity::generate();
        let (_hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();

        assert!(handle.begin_shutdown_drain());
        assert!(handle.is_shutdown_draining());
        assert!(!handle.begin_shutdown_drain());
        assert!(matches!(
            handle.start_command(DeviceCommand::ScreenGeometry).await,
            Err(HubCommandError::Busy)
        ));
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn shutdown_drain_waits_for_already_admitted_work_to_settle() {
        let state_dir = test_state_dir("shutdown-drain-wait");
        let device = DeviceIdentity::generate();
        let (_hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let owner = OperationOwner::local_hub();
        let operation_id = "op-shutdown-drain".to_owned();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    crate::v2_m0::DeviceCapability::ScreenGeometry,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }

        handle.begin_shutdown_drain();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), handle.wait_for_shutdown_drain())
                .await
                .is_err(),
            "drain must wait while admitted work is non-terminal"
        );

        {
            let mut persistent = handle.inner.persistent.lock().await;
            let decision = persistent
                .execution
                .request_cancel(&operation_id, &owner, 1, 2)
                .unwrap();
            assert!(matches!(
                decision,
                CancellationDecision::CancelledBeforeDispatch { .. }
            ));
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_millis(200), handle.wait_for_shutdown_drain())
            .await
            .expect("drain should finish after durable settlement");
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[test]
    fn process_policy_error_code_survives_hub_recovery_boundary() {
        for capability in [DeviceCapability::ExecuteProcess, DeviceCapability::Shell] {
            let result = DeviceResult::Error {
                code: DeviceErrorCode::WorkingDirectoryDenied,
            };
            assert_eq!(
                recoverable_result_for(capability, &result),
                Some(RecoverableOperationResult::Error {
                    code: DeviceErrorCode::WorkingDirectoryDenied,
                })
            );
        }
    }

    #[test]
    fn effectful_recovery_marker_never_copies_gui_or_browser_payloads() {
        assert_eq!(
            recoverable_result_for(DeviceCapability::TypeText, &DeviceResult::TypeTextCompleted,),
            Some(RecoverableOperationResult::EffectfulStatus)
        );
        assert_eq!(
            recoverable_result_for(
                DeviceCapability::PointerClick,
                &DeviceResult::PointerClickCompleted,
            ),
            Some(RecoverableOperationResult::EffectfulStatus)
        );
        assert_eq!(
            recoverable_result_for(
                DeviceCapability::ScreenGeometry,
                &DeviceResult::ScreenGeometry {
                    width_points: 100,
                    height_points: 100,
                    scale_factor_milli: 1000,
                },
            ),
            None
        );
        let encoded = serde_json::to_string(&RecoverableOperationResult::EffectfulStatus).unwrap();
        assert_eq!(encoded, r#"{"type":"effectful_status"}"#);
    }

    #[derive(Clone)]
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    struct CaptureSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureSink;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureSink(self.0.clone())
        }
    }

    #[test]
    fn unexpected_protocol_message_log_and_error_are_payload_free() {
        let marker = "RAW_STDOUT_SECRET_DO_NOT_LOG";
        let stderr_marker = "RAW_STDERR_SECRET_DO_NOT_LOG";
        let message = AgentToHub::Result(RemoteResult {
            schema_version: crate::v2_m0_transport::HUB_AGENT_SCHEMA_VERSION,
            result: crate::v2_m0::CommandResultEnvelope {
                schema_version: CONTROL_SCHEMA_VERSION,
                device_id: "dev-fixture".into(),
                device_generation: 7,
                capability_revision: 3,
                operation_id: "op-fixture".into(),
                result: DeviceResult::Process {
                    output: ProcessOutput {
                        exit_code: Some(1),
                        stdout: marker.into(),
                        stderr: stderr_marker.into(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 1,
                    },
                    output_refs: None,
                    agent_output_locators: None,
                },
            },
            signature: b"RAW_SIGNATURE_SECRET_DO_NOT_LOG".to_vec(),
        });
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_writer(CaptureWriter(bytes.clone()))
            .finish();
        let error = tracing::subscriber::with_default(subscriber, || {
            unexpected_agent_message("hello", &message)
        });
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        let rendered = format!("{error:?} {error}");
        for forbidden in [marker, stderr_marker, "RAW_SIGNATURE_SECRET_DO_NOT_LOG"] {
            assert!(!log.contains(forbidden), "log leaked marker {forbidden}");
            assert!(
                !rendered.contains(forbidden),
                "safe error leaked marker {forbidden}"
            );
        }
        assert!(log.contains("message_kind"));
        assert!(log.contains("result"));
        assert!(rendered.contains("got: \"result\"") || rendered.contains("got=result"));
    }

    #[test]
    fn quarantine_creation_emits_dedicated_error_alert_with_safe_correlation() {
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(CaptureWriter(bytes.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            emit_quarantine_created_alert(
                "op-alert-fixture",
                "dev-alert-fixture",
                7,
                Some(DeviceCapability::Shell),
                IndeterminateReason::ConnectionLost,
            );
        });
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        for expected in [
            "ERROR",
            "v2_quarantine_created",
            "op-alert-fixture",
            "dev-alert-fixture",
            "operator_action_required",
            "connection_lost",
        ] {
            assert!(
                log.contains(expected),
                "missing quarantine alert field {expected}"
            );
        }
    }

    #[test]
    fn indeterminate_and_resolution_events_keep_correlation_fields() {
        let source = include_str!("v2_m1_hub.rs");
        for event in ["v2_operation_indeterminate", "v2_quarantine_resolved"] {
            let start = source.find(event).expect("event exists");
            let end = (start + 1_200).min(source.len());
            let block = &source[start..end];
            for field in ["operation_id", "device_id", "generation"] {
                assert!(block.contains(field), "{event} missing {field}");
            }
        }
    }

    #[derive(Clone, Default)]
    struct AsyncMemoryHubStateStore {
        inner: crate::v2_hub_state_store::MemoryHubStateStore,
        fail_next_ambiguous_commit: Arc<AtomicBool>,
        fail_next_storage_full_commit: Arc<AtomicBool>,
    }

    impl AsyncMemoryHubStateStore {
        fn fail_next_unavailable_commit(&self) {
            self.inner.fail_next_commit();
        }

        fn fail_next_ambiguous_commit(&self) {
            self.fail_next_ambiguous_commit
                .store(true, Ordering::Release);
        }
    }

    #[async_trait::async_trait]
    impl AsyncHubAuthoritativeStateStore for AsyncMemoryHubStateStore {
        async fn load_current_async(
            &self,
        ) -> Result<Option<crate::v2_hub_state_store::DurableHubState>, HubStateStoreError>
        {
            self.inner.load_current()
        }

        async fn acquire_writer_async(
            &self,
            initial_state: &HubPersistentState,
        ) -> Result<crate::v2_hub_state_store::DurableHubState, HubStateStoreError> {
            self.inner.acquire_writer(initial_state)
        }

        async fn compare_and_commit_async(
            &self,
            lease: HubWriterLease,
            state: &HubPersistentState,
        ) -> Result<crate::v2_hub_state_store::DurableHubState, HubStateStoreError> {
            if self
                .fail_next_storage_full_commit
                .swap(false, Ordering::AcqRel)
            {
                return Err(HubStateStoreError::Persistence(PersistenceError::Io(
                    std::io::ErrorKind::StorageFull.into(),
                )));
            }
            let committed = self.inner.compare_and_commit(lease, state)?;
            if self
                .fail_next_ambiguous_commit
                .swap(false, Ordering::AcqRel)
            {
                return Err(HubStateStoreError::ReadAfterCommitMismatch);
            }
            Ok(committed)
        }
    }

    fn hosted_test_config(name: &str) -> HubServiceConfig {
        HubServiceConfig {
            state_dir: test_state_dir(name),
            heartbeat_timeout: Duration::from_secs(5),
            max_agent_session_lifetime: Duration::from_secs(60 * 60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 1,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 30,
        }
    }

    fn postgres_test_config_for_credentials(
        state_key: &str,
        user: &str,
        password: Option<&str>,
    ) -> Option<crate::v2_postgres_hub_state_store::PostgresHubStateStoreConfig> {
        std::env::var("CUMG_TEST_POSTGRES_URL").ok()?;
        let host = std::env::var("CUMG_TEST_POSTGRES_HOST").unwrap_or_else(|_| "127.0.0.1".into());
        let port = std::env::var("CUMG_TEST_POSTGRES_PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(5432);
        let database = std::env::var("CUMG_TEST_POSTGRES_DB").unwrap_or_else(|_| "cumg".into());
        let mut config = crate::v2_postgres_hub_state_store::PostgresHubStateStoreConfig::new(
            host, database, user, state_key,
        )
        .unwrap()
        .with_port(port)
        .unwrap()
        .with_timeouts(Duration::from_secs(5), Duration::from_secs(5))
        .unwrap();
        if let Some(password) = password {
            config = config.with_password(password).unwrap();
        }
        Some(config)
    }

    fn postgres_test_config(
        state_key: &str,
    ) -> Option<crate::v2_postgres_hub_state_store::PostgresHubStateStoreConfig> {
        let user = std::env::var("CUMG_TEST_POSTGRES_USER").unwrap_or_else(|_| "postgres".into());
        let password = std::env::var("CUMG_TEST_POSTGRES_PASSWORD").ok();
        postgres_test_config_for_credentials(state_key, &user, password.as_deref())
    }

    async fn postgres_admin_client() -> Option<tokio_postgres::Client> {
        let url = std::env::var("CUMG_TEST_POSTGRES_URL").ok()?;
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("CUMG_TEST_POSTGRES_URL is set but PostgreSQL is unavailable");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Some(client)
    }

    async fn prepare_postgres_test_schema() -> bool {
        let Ok(url) = std::env::var("CUMG_TEST_POSTGRES_URL") else {
            return false;
        };
        let Ok((client, connection)) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await
        else {
            panic!("CUMG_TEST_POSTGRES_URL is set but PostgreSQL is unavailable");
        };
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .batch_execute("SELECT pg_advisory_lock(391284);")
            .await
            .unwrap();
        let migration = client
            .batch_execute(include_str!(
                "../packaging/postgres/001_hosted_hub_state.sql"
            ))
            .await;
        client
            .batch_execute("SELECT pg_advisory_unlock(391284);")
            .await
            .unwrap();
        migration.unwrap();
        true
    }

    async fn prepare_type_text_for_dispatch(
        hub: &SingleDeviceHub,
        handle: &HubHandle,
        operation_id: &str,
    ) -> (
        AgentHello,
        HubChallenge,
        OperationOwner,
        HashMap<String, PendingOperation>,
    ) {
        let hello = AgentHello::new(
            handle.device_id().to_owned(),
            CapabilityAdvertisement {
                backend: "fixture".into(),
                backend_version: "1".into(),
                platform: "test".into(),
                capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                revision: 1,
                supported: vec![DeviceCapability::TypeText],
            },
        );
        let challenge = hub.inner.material.hub_identity.challenge(&hello).unwrap();
        let owner = OperationOwner::local_hub();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.to_owned(),
                    },
                    owner.clone(),
                    DeviceCapability::TypeText,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }
        let (reply_tx, _reply_rx) = oneshot::channel();
        let pending = HashMap::from([(
            operation_id.to_owned(),
            PendingOperation {
                owner: owner.clone(),
                command: DeviceCommand::TypeText {
                    text: "bounded".into(),
                },
                expected_semantic_constraint_snapshot: None,
                handoff: None,
                envelope: None,
                reply: reply_tx,
            },
        )]);
        (hello, challenge, owner, pending)
    }

    #[tokio::test]
    async fn postgres_replacement_writer_fences_old_live_dispatch_before_enqueue() {
        if !prepare_postgres_test_schema().await {
            return;
        }

        let state_key = format!("hub-replacement-{}", rand::random::<u64>());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };

        let config_a = hosted_test_config("postgres-writer-a");
        let state_dir_a = config_a.state_dir.clone();
        let store_a = Arc::new(
            crate::v2_postgres_hub_state_store::PostgresHubStateStore::connect(
                postgres_test_config(&state_key).unwrap(),
            )
            .await
            .unwrap(),
        );
        let (hub_a, handle_a) =
            SingleDeviceHub::new_with_async_state_store(config_a, material.clone(), store_a)
                .await
                .unwrap();

        let operation_id = "op-postgres-stale-writer-dispatch";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;

        let config_b = hosted_test_config("postgres-writer-b");
        let state_dir_b = config_b.state_dir.clone();
        let store_b = Arc::new(
            crate::v2_postgres_hub_state_store::PostgresHubStateStore::connect(
                postgres_test_config(&state_key).unwrap(),
            )
            .await
            .unwrap(),
        );
        let (_hub_b, handle_b) =
            SingleDeviceHub::new_with_async_state_store(config_b, material, store_b)
                .await
                .unwrap();

        {
            let persistent = handle_b.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(operation_id),
                Some(HubOperationState::Cancelled)
            );
            assert_eq!(
                persistent.execution.receipt(operation_id).unwrap().evidence,
                ExecutionEvidence::CancelledBeforeDispatch
            );
        }

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        let result = hub_a
            .dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                operation_id,
                &mut pending,
            )
            .await;
        assert!(matches!(
            result,
            Err(HubServiceError::StateStore(HubStateStoreError::StaleWriter))
                | Err(HubServiceError::StateStore(
                    HubStateStoreError::RevisionConflict
                ))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(hub_a.inner.writer_fenced.load(Ordering::Acquire));

        drop(handle_b);
        drop(handle_a);
        let _ = std::fs::remove_dir_all(state_dir_a);
        let _ = std::fs::remove_dir_all(state_dir_b);
    }

    #[tokio::test]
    async fn postgres_replacement_after_durable_dispatch_restores_indeterminate_no_replay() {
        if !prepare_postgres_test_schema().await {
            return;
        }

        let state_key = format!("hub-dispatch-restart-{}", rand::random::<u64>());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };

        let config_a = hosted_test_config("postgres-dispatch-crash-a");
        let state_dir_a = config_a.state_dir.clone();
        let store_a = Arc::new(
            crate::v2_postgres_hub_state_store::PostgresHubStateStore::connect(
                postgres_test_config(&state_key).unwrap(),
            )
            .await
            .unwrap(),
        );
        let (hub_a, handle_a) =
            SingleDeviceHub::new_with_async_state_store(config_a, material.clone(), store_a)
                .await
                .unwrap();

        let operation_id = "op-postgres-dispatch-crash-replacement";
        let (hello, challenge, owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;
        let (outbound, mut outbound_rx) = mpsc::channel(1);
        assert!(matches!(
            hub_a
                .dispatch_operation(
                    &outbound,
                    &hello,
                    &challenge,
                    1,
                    1,
                    &TrustedSessionClock::new(10),
                    operation_id,
                    &mut pending,
                )
                .await
                .unwrap(),
            DispatchOutcome::Sent
        ));
        assert!(
            outbound_rx.recv().await.is_some(),
            "dispatch must reach the outbound queue after the PostgreSQL commit"
        );

        drop(pending);
        drop(outbound);
        drop(outbound_rx);
        drop(handle_a);
        drop(hub_a);

        let config_b = hosted_test_config("postgres-dispatch-crash-b");
        let state_dir_b = config_b.state_dir.clone();
        let store_b = Arc::new(
            crate::v2_postgres_hub_state_store::PostgresHubStateStore::connect(
                postgres_test_config(&state_key).unwrap(),
            )
            .await
            .unwrap(),
        );
        let (_hub_b, handle_b) =
            SingleDeviceHub::new_with_async_state_store(config_b, material, store_b)
                .await
                .unwrap();

        let quarantine = handle_b
            .desktop_quarantine()
            .await
            .expect("replacement Hub must restore post-dispatch ambiguity");
        assert_eq!(quarantine.operation_id, operation_id);
        assert_eq!(
            quarantine.reason,
            IndeterminateReason::HubRestartAfterDispatch
        );

        let mut persistent = handle_b.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(operation_id),
            Some(HubOperationState::Indeterminate)
        );
        assert!(matches!(
            persistent.execution.prepare(
                OperationRef {
                    device_id: handle_b.device_id().to_owned(),
                    device_generation: 1,
                    operation_id: operation_id.to_owned(),
                },
                owner,
                DeviceCapability::TypeText,
                20,
            ),
            Err(crate::v2_m0_execution::ExecutionError::OperationReplay)
        ));

        drop(persistent);
        drop(handle_b);
        let _ = std::fs::remove_dir_all(state_dir_a);
        let _ = std::fs::remove_dir_all(state_dir_b);
    }

    #[tokio::test]
    async fn postgres_provider_outage_before_dispatch_never_enqueues_and_recovers_not_dispatched() {
        if !prepare_postgres_test_schema().await {
            return;
        }

        let admin = postgres_admin_client().await.unwrap();
        let role = format!("cumg_outage_{}", rand::random::<u64>());
        admin
            .batch_execute(&format!(
                "CREATE ROLE {role} LOGIN;                  GRANT USAGE ON SCHEMA public TO {role};                  GRANT SELECT, INSERT, UPDATE ON TABLE cumg_hub_state TO {role};"
            ))
            .await
            .unwrap();

        let state_key = format!("hub-provider-outage-{}", rand::random::<u64>());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };

        let config_a = hosted_test_config("postgres-provider-outage-a");
        let state_dir_a = config_a.state_dir.clone();
        let store_a = Arc::new(
            crate::v2_postgres_hub_state_store::PostgresHubStateStore::connect(
                postgres_test_config_for_credentials(&state_key, &role, None).unwrap(),
            )
            .await
            .unwrap(),
        );
        let (hub_a, handle_a) =
            SingleDeviceHub::new_with_async_state_store(config_a, material.clone(), store_a)
                .await
                .unwrap();

        let operation_id = "op-postgres-provider-outage";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;

        admin
            .batch_execute(&format!("ALTER ROLE {role} NOLOGIN;"))
            .await
            .unwrap();
        let terminated = admin
            .query(
                "SELECT pg_terminate_backend(pid)                  FROM pg_stat_activity                  WHERE usename = $1 AND application_name = 'cumg-v2-hub' AND pid <> pg_backend_pid()",
                &[&role],
            )
            .await
            .unwrap();
        assert!(
            !terminated.is_empty(),
            "the dedicated Hub provider connection must be terminated"
        );

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        assert!(matches!(
            hub_a
                .dispatch_operation(
                    &outbound,
                    &hello,
                    &challenge,
                    1,
                    1,
                    &TrustedSessionClock::new(10),
                    operation_id,
                    &mut pending,
                )
                .await,
            Err(HubServiceError::StateStore(HubStateStoreError::Unavailable))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(!hub_a.inner.writer_fenced.load(Ordering::Acquire));
        {
            let persistent = handle_a.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(operation_id),
                Some(HubOperationState::ActiveNotDispatched)
            );
        }

        admin
            .batch_execute(&format!("ALTER ROLE {role} LOGIN;"))
            .await
            .unwrap();

        let config_b = hosted_test_config("postgres-provider-outage-b");
        let state_dir_b = config_b.state_dir.clone();
        let store_b = Arc::new(
            crate::v2_postgres_hub_state_store::PostgresHubStateStore::connect(
                postgres_test_config_for_credentials(&state_key, &role, None).unwrap(),
            )
            .await
            .unwrap(),
        );
        let (_hub_b, handle_b) =
            SingleDeviceHub::new_with_async_state_store(config_b, material, store_b)
                .await
                .unwrap();

        {
            let persistent = handle_b.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(operation_id),
                Some(HubOperationState::Cancelled)
            );
            assert_eq!(
                persistent.execution.receipt(operation_id).unwrap().evidence,
                ExecutionEvidence::CancelledBeforeDispatch
            );
            assert!(
                persistent
                    .execution
                    .quarantine(handle_b.device_id())
                    .is_none()
            );
        }

        drop(handle_b);
        drop(handle_a);
        drop(hub_a);
        let _ = admin
            .query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
                &[&role],
            )
            .await;
        admin
            .batch_execute(&format!("DROP OWNED BY {role}; DROP ROLE {role};"))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(state_dir_a);
        let _ = std::fs::remove_dir_all(state_dir_b);
    }

    #[tokio::test]
    async fn async_replacement_writer_fences_old_live_dispatch_before_enqueue() {
        let store = Arc::new(AsyncMemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub_a, handle_a) = SingleDeviceHub::new_with_async_state_store(
            hosted_test_config("async-writer-a"),
            material.clone(),
            store.clone(),
        )
        .await
        .unwrap();
        let operation_id = "op-async-stale-writer-dispatch";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;

        let (_hub_b, handle_b) = SingleDeviceHub::new_with_async_state_store(
            hosted_test_config("async-writer-b"),
            material,
            store.clone(),
        )
        .await
        .unwrap();
        {
            let persistent = handle_b.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(operation_id),
                Some(HubOperationState::Cancelled)
            );
            assert_eq!(
                persistent.execution.receipt(operation_id).unwrap().evidence,
                ExecutionEvidence::CancelledBeforeDispatch
            );
        }

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        let result = hub_a
            .dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                operation_id,
                &mut pending,
            )
            .await;
        assert!(matches!(
            result,
            Err(HubServiceError::StateStore(HubStateStoreError::StaleWriter))
                | Err(HubServiceError::StateStore(
                    HubStateStoreError::RevisionConflict
                ))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(hub_a.inner.writer_fenced.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn signed_shell_reconciliation_storage_full_never_clears_live_or_durable_quarantine() {
        use crate::v2_execution_safety::AgentTerminalEvidence;
        use crate::v2_m0_transport::build_remote_reconciliation_report;
        let store = Arc::new(AsyncMemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let hub_identity = HubIdentity::generate();
        let (hub, handle) = SingleDeviceHub::new_with_async_state_store(
            hosted_test_config("reconcile-storage-full"),
            HubProvisionedMaterial {
                hub_identity: hub_identity.clone(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
            store.clone(),
        )
        .await
        .unwrap();
        let device_id = handle.device_id().to_owned();
        let capabilities = CapabilityAdvertisement {
            backend: "fixture".into(),
            backend_version: "1".into(),
            platform: "test".into(),
            capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
            revision: 1,
            supported: vec![DeviceCapability::Shell],
        };
        let hello = AgentHello::new(device_id.clone(), capabilities.clone());
        let challenge = hub_identity.challenge(&hello).unwrap();
        let operation = OperationRef {
            device_id: device_id.clone(),
            device_generation: 1,
            operation_id: "op-reconcile-storage-full".into(),
        };
        let owner = OperationOwner::local_hub();
        let binding = OperationDispatchBinding::new(1, "grant-reconcile-storage-full").unwrap();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .registry
                .connect(&device_id, capabilities.clone())
                .unwrap();
            persistent
                .execution
                .prepare(operation.clone(), owner.clone(), DeviceCapability::Shell, 1)
                .unwrap();
            persistent
                .execution
                .mark_dispatched_with_binding(
                    &operation.operation_id,
                    &owner,
                    1,
                    Some(binding.clone()),
                    2,
                )
                .unwrap();
            persistent
                .execution
                .mark_connection_lost(&operation.operation_id, 3)
                .unwrap();
            persistent
                .registry
                .connect(&device_id, capabilities)
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }
        let report = build_remote_reconciliation_report(
            &device,
            &hello,
            &challenge,
            2,
            vec![AgentTerminalEvidence {
                operation: operation.clone(),
                capability_revision: binding.capability_revision,
                capability: DeviceCapability::Shell,
                dispatch_grant_id: binding.grant_id,
                terminal_state: HubOperationState::Completed,
                evidence: ExecutionEvidence::VerifiedAgentResult,
            }],
        )
        .unwrap();
        let original = store.inner.load_current().unwrap().unwrap();
        store
            .fail_next_storage_full_commit
            .store(true, Ordering::Release);
        assert!(
            matches!(hub.handle_reconciliation_report(report.clone(), &hello, &challenge, 2).await,
            Err(HubServiceError::StateStore(HubStateStoreError::Persistence(PersistenceError::Io(error))))
                if error.kind() == std::io::ErrorKind::StorageFull)
        );
        assert_eq!(
            store.inner.load_current().unwrap().unwrap().lease(),
            original.lease()
        );
        {
            let persistent = handle.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(&operation.operation_id),
                Some(HubOperationState::Indeterminate)
            );
            assert_eq!(
                persistent
                    .execution
                    .quarantine(&device_id)
                    .unwrap()
                    .operation_id,
                operation.operation_id
            );
            assert!(persistent.execution.auto_resolutions().is_empty());
        }
        let restored = original
            .state
            .restore(AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 1,
            })
            .unwrap()
            .1;
        assert_eq!(
            restored.state(&operation.operation_id),
            Some(HubOperationState::Indeterminate)
        );
        assert!(restored.quarantine(&device_id).is_some());
        // The same signed proof, not the Shell operation, can be re-evaluated
        // after storage returns. Only successful durable commit clears fencing.
        hub.handle_reconciliation_report(report, &hello, &challenge, 2)
            .await
            .unwrap();
        let persistent = handle.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(&operation.operation_id),
            Some(HubOperationState::Completed)
        );
        assert!(persistent.execution.quarantine(&device_id).is_none());
        assert_eq!(persistent.execution.auto_resolutions().len(), 1);
    }

    #[tokio::test]
    async fn async_unavailable_provider_prevents_dispatch_without_fencing_writer() {
        let store = Arc::new(AsyncMemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub, handle) = SingleDeviceHub::new_with_async_state_store(
            hosted_test_config("async-unavailable"),
            material,
            store.clone(),
        )
        .await
        .unwrap();
        let operation_id = "op-async-provider-unavailable";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub, &handle, operation_id).await;
        store.fail_next_unavailable_commit();

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        assert!(matches!(
            hub.dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                operation_id,
                &mut pending,
            )
            .await,
            Err(HubServiceError::StateStore(HubStateStoreError::Unavailable))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(!hub.inner.writer_fenced.load(Ordering::Acquire));
        let persistent = handle.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(operation_id),
            Some(HubOperationState::ActiveNotDispatched)
        );
    }

    #[tokio::test]
    async fn async_ambiguous_commit_fences_writer_and_replacement_restores_indeterminate() {
        let store = Arc::new(AsyncMemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub_a, handle_a) = SingleDeviceHub::new_with_async_state_store(
            hosted_test_config("async-ambiguous-a"),
            material.clone(),
            store.clone(),
        )
        .await
        .unwrap();
        let operation_id = "op-async-ambiguous-dispatch";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;
        store.fail_next_ambiguous_commit();

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        assert!(matches!(
            hub_a
                .dispatch_operation(
                    &outbound,
                    &hello,
                    &challenge,
                    1,
                    1,
                    &TrustedSessionClock::new(10),
                    operation_id,
                    &mut pending,
                )
                .await,
            Err(HubServiceError::StateStore(
                HubStateStoreError::ReadAfterCommitMismatch
            ))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(hub_a.inner.writer_fenced.load(Ordering::Acquire));

        let (_hub_b, handle_b) = SingleDeviceHub::new_with_async_state_store(
            hosted_test_config("async-ambiguous-b"),
            material,
            store,
        )
        .await
        .unwrap();
        let persistent = handle_b.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(operation_id),
            Some(HubOperationState::Indeterminate)
        );
        let quarantine = persistent
            .execution
            .quarantine(handle_b.device_id())
            .expect("ambiguous durable dispatch must restore quarantine");
        assert_eq!(quarantine.operation_id, operation_id);
        assert_eq!(
            quarantine.reason,
            IndeterminateReason::HubRestartAfterDispatch
        );
    }

    #[tokio::test]
    async fn replacement_writer_fences_old_live_dispatch_before_enqueue() {
        use crate::v2_hub_state_store::MemoryHubStateStore;

        let store = Arc::new(MemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub_a, handle_a) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("writer-a"),
            material.clone(),
            store.clone(),
        )
        .unwrap();
        let operation_id = "op-stale-writer-dispatch";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;

        // Replacement acquires a strictly newer epoch while A still retains its
        // in-memory Agent-facing dispatch path.
        let (_hub_b, handle_b) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("writer-b"),
            material,
            store.clone(),
        )
        .unwrap();
        {
            let persistent = handle_b.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(operation_id),
                Some(HubOperationState::Cancelled)
            );
            let receipt = persistent.execution.receipt(operation_id).unwrap();
            assert_eq!(receipt.evidence, ExecutionEvidence::CancelledBeforeDispatch);
        }

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        let result = hub_a
            .dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                operation_id,
                &mut pending,
            )
            .await;
        assert!(matches!(
            result,
            Err(HubServiceError::StateStore(HubStateStoreError::StaleWriter))
                | Err(HubServiceError::StateStore(
                    HubStateStoreError::RevisionConflict
                ))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(hub_a.inner.writer_fenced.load(Ordering::Acquire));
        let persistent = handle_a.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(operation_id),
            Some(HubOperationState::ActiveNotDispatched)
        );
    }

    #[tokio::test]
    async fn unavailable_durable_provider_prevents_dispatch_and_rolls_back_live_state() {
        use crate::v2_hub_state_store::MemoryHubStateStore;

        let store = Arc::new(MemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub, handle) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("provider-unavailable"),
            material,
            store.clone(),
        )
        .unwrap();
        let operation_id = "op-provider-unavailable";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub, &handle, operation_id).await;
        store.fail_next_commit();

        let (outbound, mut outbound_rx) = mpsc::channel(1);
        assert!(matches!(
            hub.dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                operation_id,
                &mut pending,
            )
            .await,
            Err(HubServiceError::StateStore(HubStateStoreError::Unavailable))
        ));
        assert!(matches!(
            outbound_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        let persistent = handle.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(operation_id),
            Some(HubOperationState::ActiveNotDispatched)
        );
    }

    #[tokio::test]
    async fn replacement_after_durable_dispatch_restores_indeterminate_quarantine() {
        use crate::v2_hub_state_store::MemoryHubStateStore;

        let store = Arc::new(MemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub_a, handle_a) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("dispatch-crash-a"),
            material.clone(),
            store.clone(),
        )
        .unwrap();
        let operation_id = "op-dispatch-crash-replacement";
        let (hello, challenge, _owner, mut pending) =
            prepare_type_text_for_dispatch(&hub_a, &handle_a, operation_id).await;
        let (outbound, mut outbound_rx) = mpsc::channel(1);
        assert!(matches!(
            hub_a
                .dispatch_operation(
                    &outbound,
                    &hello,
                    &challenge,
                    1,
                    1,
                    &TrustedSessionClock::new(10),
                    operation_id,
                    &mut pending,
                )
                .await
                .unwrap(),
            DispatchOutcome::Sent
        ));
        assert!(outbound_rx.recv().await.is_some());

        // Simulate process loss after the durable dispatch commit and outbound
        // acceptance but before any terminal proof is recorded.
        drop(pending);
        drop(outbound);
        drop(outbound_rx);
        drop(handle_a);
        drop(hub_a);

        let (_hub_b, handle_b) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("dispatch-crash-b"),
            material,
            store,
        )
        .unwrap();
        let quarantine = handle_b.desktop_quarantine().await.unwrap();
        assert_eq!(quarantine.operation_id, operation_id);
        assert_eq!(
            quarantine.reason,
            IndeterminateReason::HubRestartAfterDispatch
        );
        let persistent = handle_b.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(operation_id),
            Some(HubOperationState::Indeterminate)
        );
    }

    #[tokio::test]
    async fn stale_writer_cannot_clear_quarantine_after_replacement() {
        use crate::v2_hub_state_store::MemoryHubStateStore;

        let store = Arc::new(MemoryHubStateStore::default());
        let device = DeviceIdentity::generate();
        let material = HubProvisionedMaterial {
            hub_identity: HubIdentity::generate(),
            grant_signer: GrantAuthority::generate().into(),
            device_verifier: device.verifying_key(),
            device_rotation: None,
        };
        let (hub_a, handle_a) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("stale-recovery-a"),
            material.clone(),
            store.clone(),
        )
        .unwrap();
        let operation_id = "op-stale-recovery";
        let owner = OperationOwner::local_hub();
        {
            let mut persistent = handle_a.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle_a.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.to_owned(),
                    },
                    owner.clone(),
                    DeviceCapability::TypeText,
                    1,
                )
                .unwrap();
            persistent
                .execution
                .mark_dispatched(operation_id, &owner, 1, 2)
                .unwrap();
            persistent
                .execution
                .mark_indeterminate(
                    operation_id,
                    &owner,
                    1,
                    IndeterminateReason::BackendOutcomeUnproven,
                    3,
                )
                .unwrap();
            persist_locked(&handle_a.inner, &mut persistent)
                .await
                .unwrap();
        }

        let (_hub_b, handle_b) = SingleDeviceHub::new_with_state_store(
            hosted_test_config("stale-recovery-b"),
            material,
            store,
        )
        .unwrap();

        assert!(matches!(
            handle_a
                .resolve_indeterminate(
                    operation_id,
                    OperationOwner::local_hub(),
                    IndeterminateResolution::ConfirmedNotExecuted,
                    "reviewed local recovery evidence",
                )
                .await,
            Err(HubCommandError::Rejected)
        ));
        assert!(hub_a.inner.writer_fenced.load(Ordering::Acquire));
        assert_eq!(
            handle_a.desktop_quarantine().await.unwrap().operation_id,
            operation_id
        );
        assert_eq!(
            handle_b.desktop_quarantine().await.unwrap().operation_id,
            operation_id
        );
    }

    #[tokio::test]
    async fn closed_outbound_before_enqueue_durably_self_resolves_without_replay() {
        let state_dir = test_state_dir("pre-enqueue-closed-outbound");
        let device = DeviceIdentity::generate();
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let hello = AgentHello::new(
            handle.device_id().to_owned(),
            CapabilityAdvertisement {
                backend: "fixture".into(),
                backend_version: "1".into(),
                platform: "test".into(),
                capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                revision: 1,
                supported: vec![DeviceCapability::TypeText],
            },
        );
        let challenge = hub.inner.material.hub_identity.challenge(&hello).unwrap();
        let owner = OperationOwner::local_hub();
        let operation_id = "op-pre-enqueue-closed-outbound".to_owned();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    DeviceCapability::TypeText,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut pending = HashMap::from([(
            operation_id.clone(),
            PendingOperation {
                owner: owner.clone(),
                command: DeviceCommand::TypeText {
                    text: "bounded".into(),
                },
                expected_semantic_constraint_snapshot: None,
                handoff: None,
                envelope: None,
                reply: reply_tx,
            },
        )]);
        let (outbound, outbound_rx) = mpsc::channel(1);
        drop(outbound_rx);

        assert!(matches!(
            hub.dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                &operation_id,
                &mut pending,
            )
            .await,
            Err(HubServiceError::OutboundClosed)
        ));
        assert!(pending.is_empty());
        assert_eq!(
            reply_rx.await.unwrap(),
            Err(HubCommandError::ConfirmedNotExecuted)
        );
        {
            let persistent = handle.inner.persistent.lock().await;
            assert_eq!(
                persistent.execution.state(&operation_id),
                Some(HubOperationState::Cancelled)
            );
            assert!(
                persistent
                    .execution
                    .quarantine(handle.device_id())
                    .is_none()
            );
            let resolution = persistent
                .execution
                .auto_resolutions()
                .iter()
                .find(|resolution| resolution.operation.operation_id == operation_id)
                .unwrap();
            assert_eq!(
                resolution.evidence,
                ExecutionEvidence::HubOutboundClosedBeforeEnqueue
            );
            assert_eq!(resolution.terminal_state, HubOperationState::Cancelled);
        }

        let store = CheckpointStore::new(state_dir.clone(), "hub").unwrap();
        let checkpoint = store.load_latest::<HubPersistentState>().unwrap();
        let (_, restored) = checkpoint
            .restore(AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 1,
            })
            .unwrap();
        assert_eq!(
            restored.state(&operation_id),
            Some(HubOperationState::Cancelled)
        );
        assert!(restored.quarantine(handle.device_id()).is_none());
        assert_eq!(restored.auto_resolutions().len(), 1);

        drop(hub);
        drop(handle);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn accepted_outbound_then_session_loss_remains_indeterminate_and_quarantined() {
        let state_dir = test_state_dir("post-enqueue-session-loss");
        let device = DeviceIdentity::generate();
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(60 * 60),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let hello = AgentHello::new(
            handle.device_id().to_owned(),
            CapabilityAdvertisement {
                backend: "fixture".into(),
                backend_version: "1".into(),
                platform: "test".into(),
                capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
                revision: 1,
                supported: vec![DeviceCapability::TypeText],
            },
        );
        let challenge = hub.inner.material.hub_identity.challenge(&hello).unwrap();
        let owner = OperationOwner::local_hub();
        let operation_id = "op-post-enqueue-session-loss".to_owned();
        {
            let mut persistent = handle.inner.persistent.lock().await;
            persistent
                .execution
                .prepare(
                    OperationRef {
                        device_id: handle.device_id().to_owned(),
                        device_generation: 1,
                        operation_id: operation_id.clone(),
                    },
                    owner.clone(),
                    DeviceCapability::TypeText,
                    1,
                )
                .unwrap();
            persist_locked(&handle.inner, &mut persistent)
                .await
                .unwrap();
        }
        let (reply_tx, _reply_rx) = oneshot::channel();
        let mut pending = HashMap::from([(
            operation_id.clone(),
            PendingOperation {
                owner,
                command: DeviceCommand::TypeText {
                    text: "bounded".into(),
                },
                expected_semantic_constraint_snapshot: None,
                handoff: None,
                envelope: None,
                reply: reply_tx,
            },
        )]);
        let (outbound, mut outbound_rx) = mpsc::channel(1);

        assert!(matches!(
            hub.dispatch_operation(
                &outbound,
                &hello,
                &challenge,
                1,
                1,
                &TrustedSessionClock::new(10),
                &operation_id,
                &mut pending,
            )
            .await
            .unwrap(),
            DispatchOutcome::Sent
        ));
        assert!(
            outbound_rx.recv().await.is_some(),
            "frame must have been accepted"
        );
        drop(outbound_rx);

        hub.cleanup_session(1).await.unwrap();
        let persistent = handle.inner.persistent.lock().await;
        assert_eq!(
            persistent.execution.state(&operation_id),
            Some(HubOperationState::Indeterminate)
        );
        let quarantine = persistent.execution.quarantine(handle.device_id()).unwrap();
        assert_eq!(quarantine.operation_id, operation_id);
        assert_eq!(quarantine.reason, IndeterminateReason::ConnectionLost);
        assert!(persistent.execution.auto_resolutions().is_empty());
        drop(persistent);

        drop(hub);
        drop(handle);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn command_send_classifies_only_pre_enqueue_failures_as_authoritative_non_delivery() {
        let oversized = HubToAgent::HeartbeatAck(crate::v2_m0_transport::HubHeartbeatAck {
            schema_version: crate::v2_m0_transport::HUB_AGENT_SCHEMA_VERSION,
            device_id: "x".repeat(crate::v2_m1_grpc::MAX_GRPC_APPLICATION_MESSAGE_BYTES + 1024),
            device_generation: 1,
            sequence: 1,
            hub_time_ms: 1,
            signature: Vec::new(),
        });
        let (tx, mut rx) = mpsc::channel(1);
        let error = send_command_hub(&tx, oversized).await.unwrap_err();
        assert!(matches!(
            error,
            HubCommandSendError::EncodeBeforeEnqueue(GrpcCarrierError::MessageTooLarge { .. })
        ));
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));

        let ordinary = HubToAgent::HeartbeatAck(crate::v2_m0_transport::HubHeartbeatAck {
            schema_version: crate::v2_m0_transport::HUB_AGENT_SCHEMA_VERSION,
            device_id: "dev-fixture".into(),
            device_generation: 1,
            sequence: 1,
            hub_time_ms: 1,
            signature: Vec::new(),
        });
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        assert!(matches!(
            send_command_hub(&tx, ordinary).await,
            Err(HubCommandSendError::OutboundClosedBeforeEnqueue)
        ));
    }

    #[test]
    fn pre_enqueue_resolution_is_durable_before_live_swap_and_never_sends_or_replays() {
        let source = include_str!("v2_m1_hub.rs");
        let start = source
            .find("async fn commit_hub_pre_enqueue_non_delivery(")
            .unwrap();
        let end = source[start..]
            .find("async fn reject_for_semantic_constraint_snapshot(")
            .map(|offset| start + offset)
            .unwrap();
        let block = &source[start..end];
        assert!(block.contains("persist_execution_candidate_locked("));
        assert!(block.contains("resolve_hub_pre_enqueue_non_delivery"));
        let helper_start = source
            .find("fn persist_execution_candidate_locked(")
            .unwrap();
        let helper_end = source[helper_start..]
            .find("fn unexpected_agent_message(")
            .map(|offset| helper_start + offset)
            .unwrap();
        let helper = &source[helper_start..helper_end];
        let durable = helper.find("commit_hub_state(").unwrap();
        let live_swap = helper.find("persistent.execution = candidate").unwrap();
        assert!(durable < live_swap);
        for forbidden in [
            "send_command_hub(",
            "send_hub(",
            "HubToAgent::Command",
            "dispatch_operation(",
        ] {
            assert!(
                !block.contains(forbidden),
                "pre-enqueue resolution must not contain {forbidden}"
            );
        }

        let dispatch_start = source.find("async fn dispatch_operation(").unwrap();
        let dispatch_end = source[dispatch_start..]
            .find("async fn commit_hub_pre_enqueue_non_delivery(")
            .map(|offset| dispatch_start + offset)
            .unwrap();
        let dispatch = &source[dispatch_start..dispatch_end];
        let marked = dispatch.find("mark_dispatched_with_binding(").unwrap();
        let persisted = dispatch.find("persist_locked(&self.inner").unwrap();
        let send = dispatch.find("send_command_hub(").unwrap();
        assert!(marked < persisted);
        assert!(persisted < send);
        assert_eq!(dispatch.matches("send_command_hub(").count(), 1);
    }

    #[test]
    fn handoff_authority_change_is_writer_fenced_immediately_before_agent_enqueue() {
        let source = include_str!("v2_m1_hub.rs");
        let start = source
            .find("HubRequest::Handoff { request_id, request, reply }")
            .unwrap();
        let end = source[start..]
            .find("HubRequest::Cancel {")
            .map(|offset| start + offset)
            .unwrap();
        let block = &source[start..end];
        let fence = block
            .find("fence_handoff_authority_change().await?")
            .unwrap();
        let waiter = block.find("handoff_waiters.insert").unwrap();
        let send = block
            .find("send_hub(&outbound, HubToAgent::HandoffRequest(remote)).await?")
            .unwrap();
        assert!(fence < waiter);
        assert!(waiter < send);

        let helper_start = source
            .find("async fn fence_handoff_authority_change(&self)")
            .unwrap();
        let helper_end = source[helper_start..]
            .find("#[allow(clippy::too_many_arguments)]")
            .map(|offset| helper_start + offset)
            .unwrap();
        let helper = &source[helper_start..helper_end];
        assert!(helper.contains("writer_fenced.load(Ordering::Acquire)"));
        assert!(helper.contains("persist_locked(&self.inner, &mut persistent)"));
    }

    #[test]
    fn reconciliation_commits_candidate_before_live_clear_and_has_no_dispatch_path() {
        let source = include_str!("v2_m1_hub.rs");
        let start = source
            .find("async fn handle_reconciliation_report(")
            .unwrap();
        let end = source[start..]
            .find("async fn handle_result(")
            .map(|offset| start + offset)
            .unwrap();
        let block = &source[start..end];
        assert!(block.contains("persist_execution_candidate_locked("));
        let helper_start = source
            .find("fn persist_execution_candidate_locked(")
            .unwrap();
        let helper_end = source[helper_start..]
            .find("fn unexpected_agent_message(")
            .map(|offset| helper_start + offset)
            .unwrap();
        let helper = &source[helper_start..helper_end];
        let durable = helper.find("commit_hub_state(").unwrap();
        let live_swap = helper.find("persistent.execution = candidate").unwrap();
        assert!(durable < live_swap);
        for forbidden in [
            "dispatch_operation(",
            "HubToAgent::Command",
            "start_command(",
            "request_fingerprint",
            "compare_request_fingerprint",
        ] {
            assert!(
                !block.contains(forbidden),
                "reconciliation must not contain {forbidden}"
            );
        }
        assert!(block.contains("ReconciliationStatus::AutoReconciling"));
        assert!(block.contains("mark_reconciliation_evidence_gap"));
        assert!(block.contains("mark_reconciliation_operator_required"));
    }
}
