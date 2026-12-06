//! Authoritative V2 desktop execution-safety ledger.
//!
//! This module is the reviewed state-machine boundary for state-changing desktop
//! work. The older M0 admission controller still owns bounded queueing, while
//! this ledger adds the semantics that must survive transport/session churn:
//! exact principal ownership, generation fencing, durable pending-effect intent,
//! guarded finalization, desktop quarantine, explicit resolution, compact execution
//! receipts, and bounded recoverable process/shell results. Recovery state never
//! stores raw command, argv, cwd, or environment payloads.

use crate::v2_m0::{
    CapabilityClass, DeviceCapability, DeviceCommand, DeviceErrorCode, DeviceResult,
    InputDeliveryMode, InputTarget, ProcessOutput, ProcessRequest, ShellRequest,
};
use crate::v2_m0_execution::{
    AdmissionDecision, AdmissionLimits, CancellationDecision, CompletionDecision, ExecutionError,
    HubAdmissionController, HubAdmissionSnapshot, HubOperationState, IndeterminateResolution,
    MAX_RETIRED_OPERATION_TOMBSTONES, OperationRef,
};
use crate::v2_m0_trust::AuthenticatedClientPrincipal;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;

pub const EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 16;
const PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 15;
const RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 14;
const MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 13;
const SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 12;
const REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 11;
const CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 10;
const EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 9;
const RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 8;
const EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 7;
const PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 6;
const RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 5;
const RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 4;
const AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 3;
const RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 2;
const LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION: u16 = 1;
pub const MAX_RESOLUTION_EVIDENCE_BYTES: usize = 1024;
pub const MAX_RECOVERY_ARCHIVE_ENTRIES: usize = 8;
pub const MAX_RECOVERY_ARCHIVE_BYTES: usize = 256 * 1024;
pub const MAX_AUDIT_CORRELATION_ID_BYTES: usize = 128;
pub const MAX_DISPATCH_FENCE_BYTES: usize = 128;
pub const MAX_RECONCILIATION_DEVICE_ID_BYTES: usize = 128;
pub const MAX_RECONCILIATION_OPERATION_ID_BYTES: usize = 128;
pub const MAX_AGENT_TERMINAL_EVIDENCE_ENTRIES: usize = 64;
pub const MAX_AGENT_BACKEND_EXECUTION_RECEIPTS: usize = 64;
pub const BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION: u16 = 1;
pub const MAX_BACKEND_RECEIPT_PROVIDER_BYTES: usize = 128;
pub const MAX_AUTO_RESOLUTION_RECORDS: usize = 64;
pub const MAX_RETIREMENT_REASON_BYTES: usize = 1024;
pub const MAX_RETIREMENT_RECORDS: usize = 64;
pub const REQUEST_FINGERPRINT_ALGORITHM: &str = "hmac-sha256:cumg-v2-shell-process-v1";
pub const TEXT_INPUT_FINGERPRINT_ALGORITHM: &str = "hmac-sha256:cumg-v2-text-input-v1";
pub const POINTER_CLICK_FINGERPRINT_ALGORITHM: &str = "hmac-sha256:cumg-v2-pointer-click-v1";
pub const OPERATION_EVIDENCE_ENVELOPE_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementCapacityStatus {
    Normal,
    Warning,
    Critical,
    Exhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetirementCapacity {
    pub used: usize,
    pub limit: usize,
    pub detailed_history_used: usize,
    pub detailed_history_limit: usize,
    pub status: RetirementCapacityStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OperationOwner {
    pub issuer: String,
    pub subject: String,
}

impl OperationOwner {
    pub fn new(
        issuer: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<Self, ExecutionError> {
        let owner = Self {
            issuer: issuer.into(),
            subject: subject.into(),
        };
        if owner.issuer.trim().is_empty() || owner.subject.trim().is_empty() {
            return Err(ExecutionError::InvalidOperation);
        }
        Ok(owner)
    }

    pub fn from_principal(principal: &AuthenticatedClientPrincipal) -> Self {
        Self {
            issuer: principal.issuer.clone(),
            subject: principal.subject.clone(),
        }
    }

    /// Compatibility owner for internal callers that are not crossing the
    /// authenticated northbound principal boundary.
    pub fn local_hub() -> Self {
        Self {
            issuer: "cumg://local-hub".into(),
            subject: "local".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndeterminateReason {
    CancellationUnproven,
    BackendTimedOut,
    BackendOutcomeUnproven,
    ConnectionLost,
    HubRestartAfterDispatch,
    AgentRestartAfterDispatch,
    ResultDeliveryLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEvidence {
    VerifiedAgentResult,
    VerifiedRemoteError,
    ProvenProcessTermination,
    CancelledBeforeDispatch,
    OperatorResolution,
    RecoveryReadInterrupted,
    HubEncodeFailedBeforeEnqueue,
    HubOutboundClosedBeforeEnqueue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub schema_version: u16,
    pub operation: OperationRef,
    pub owner: OperationOwner,
    pub capability: DeviceCapability,
    pub terminal_state: HubOperationState,
    pub evidence: ExecutionEvidence,
    pub finalized_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationStatus {
    AutoReconciling,
    AutoResolved,
    OperatorRequired,
    UnrecoverableEvidenceGap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementOutcome {
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementPolicy {
    TransientUiInteractionV1,
    AcknowledgedUnknownPointerClickV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementDisposition {
    #[default]
    Retired,
    CurrentStateAccepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementAuthority {
    LocalMaintenanceOperator,
    LocalUserPresence,
}

struct RetirementTransition {
    disposition: RetirementDisposition,
    authority: RetirementAuthority,
    requested_policy: RetirementPolicy,
    reason: String,
    authorized_device_generation: u64,
    now_ms: u64,
}

pub const fn offline_retirement_policy_for_capability(
    capability: DeviceCapability,
) -> Option<RetirementPolicy> {
    match capability {
        DeviceCapability::Scroll | DeviceCapability::MovePointer => {
            Some(RetirementPolicy::TransientUiInteractionV1)
        }
        _ => None,
    }
}

pub const fn current_state_acceptance_policy_for_capability(
    capability: DeviceCapability,
) -> Option<RetirementPolicy> {
    match capability {
        DeviceCapability::Scroll | DeviceCapability::MovePointer => {
            Some(RetirementPolicy::TransientUiInteractionV1)
        }
        DeviceCapability::PointerClick => Some(RetirementPolicy::AcknowledgedUnknownPointerClickV1),
        _ => None,
    }
}

/// Backward-compatible helper used by offline-maintenance inspection. New
/// current-state acceptance code must use the disposition-specific helper above.
pub const fn retirement_policy_for_capability(
    capability: DeviceCapability,
) -> Option<RetirementPolicy> {
    offline_retirement_policy_for_capability(capability)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDispatchBinding {
    pub capability_revision: u64,
    pub grant_id: String,
}

impl OperationDispatchBinding {
    pub fn new(
        capability_revision: u64,
        grant_id: impl Into<String>,
    ) -> Result<Self, ExecutionError> {
        let binding = Self {
            capability_revision,
            grant_id: grant_id.into(),
        };
        binding.validate()?;
        Ok(binding)
    }

    fn validate(&self) -> Result<(), ExecutionError> {
        if self.capability_revision == 0
            || self.grant_id.is_empty()
            || self.grant_id.len() > MAX_DISPATCH_FENCE_BYTES
            || !self.grant_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
            })
        {
            return Err(ExecutionError::InvalidOperation);
        }
        Ok(())
    }
}

/// Payload-free proof that the normal Agent execution path already reached a
/// terminal result for one exact previously-dispatched operation. The proof is
/// useful only after the transport layer authenticates it to the enrolled device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTerminalEvidence {
    pub operation: OperationRef,
    pub capability_revision: u64,
    pub capability: DeviceCapability,
    pub dispatch_grant_id: String,
    pub terminal_state: HubOperationState,
    pub evidence: ExecutionEvidence,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackendReceiptTargetBinding {
    ApplicationLaunch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    ApplicationProcess {
        process_id: u32,
    },
}

impl std::fmt::Debug for BackendReceiptTargetBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApplicationLaunch { identifier, name } => f
                .debug_struct("ApplicationLaunch")
                .field("identifier_present", &identifier.is_some())
                .field("name_present", &name.is_some())
                .finish(),
            Self::ApplicationProcess { .. } => f
                .debug_struct("ApplicationProcess")
                .field("process_id", &"[redacted]")
                .finish(),
        }
    }
}

impl BackendReceiptTargetBinding {
    pub fn for_command(command: &DeviceCommand) -> Option<Self> {
        match command {
            DeviceCommand::LaunchApplication {
                identifier, name, ..
            } => Some(Self::ApplicationLaunch {
                identifier: identifier.clone(),
                name: name.clone(),
            }),
            DeviceCommand::TerminateApplication { process_id } => Some(Self::ApplicationProcess {
                process_id: *process_id,
            }),
            _ => None,
        }
    }

    fn validate_for_capability(&self, capability: DeviceCapability) -> Result<(), ExecutionError> {
        match self {
            Self::ApplicationLaunch { identifier, name } => {
                let valid = |value: &str| {
                    !value.trim().is_empty() && value.len() <= MAX_RECOVERY_TARGET_TEXT_BYTES
                };
                if capability != DeviceCapability::LaunchApplication
                    || (identifier.is_none() && name.is_none())
                    || identifier.as_deref().is_some_and(|value| !valid(value))
                    || name.as_deref().is_some_and(|value| !valid(value))
                {
                    return Err(ExecutionError::InvalidOperation);
                }
            }
            Self::ApplicationProcess { process_id } => {
                if capability != DeviceCapability::TerminateApplication || *process_id == 0 {
                    return Err(ExecutionError::InvalidOperation);
                }
            }
        }
        Ok(())
    }

    pub fn matches_recovery_target(&self, target: &OperationRecoveryTarget) -> bool {
        match (self, target) {
            (
                Self::ApplicationLaunch { identifier, name },
                OperationRecoveryTarget::ApplicationLaunch {
                    identifier: expected_identifier,
                    name: expected_name,
                },
            ) => identifier == expected_identifier && name == expected_name,
            (
                Self::ApplicationProcess { process_id },
                OperationRecoveryTarget::ApplicationProcess {
                    process_id: expected_process_id,
                    ..
                },
            ) => process_id == expected_process_id,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendReceiptTerminalOutcome {
    EffectCommitted,
    ProvenNotExecuted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendExecutionReceipt {
    pub schema_version: u16,
    pub operation: OperationRef,
    pub capability_revision: u64,
    pub capability: DeviceCapability,
    pub dispatch_grant_id: String,
    pub backend: String,
    pub backend_version: String,
    pub provider_contract_schema_version: u16,
    pub sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_binding: Option<BackendReceiptTargetBinding>,
    pub terminal_outcome: BackendReceiptTerminalOutcome,
}

impl BackendExecutionReceipt {
    pub fn validate(&self) -> Result<(), ExecutionError> {
        OperationDispatchBinding::new(self.capability_revision, self.dispatch_grant_id.clone())?;
        if self.schema_version != BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION
            || self.provider_contract_schema_version != BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION
            || self.operation.device_id.trim().is_empty()
            || self.operation.device_id.len() > MAX_RECONCILIATION_DEVICE_ID_BYTES
            || self.operation.device_generation == 0
            || self.operation.operation_id.trim().is_empty()
            || self.operation.operation_id.len() > MAX_RECONCILIATION_OPERATION_ID_BYTES
            || self.capability.class() == CapabilityClass::Observe
            || self.sequence == 0
            || !valid_backend_receipt_provider_component(&self.backend)
            || !valid_backend_receipt_provider_component(&self.backend_version)
        {
            return Err(ExecutionError::InvalidOperation);
        }
        let target_required = matches!(
            self.capability,
            DeviceCapability::LaunchApplication | DeviceCapability::TerminateApplication
        );
        if target_required != self.target_binding.is_some() {
            return Err(ExecutionError::InvalidOperation);
        }
        if let Some(target) = self.target_binding.as_ref() {
            target.validate_for_capability(self.capability)?;
        }
        self.as_terminal_evidence().validate()
    }

    pub fn dispatch_binding(&self) -> OperationDispatchBinding {
        OperationDispatchBinding {
            capability_revision: self.capability_revision,
            grant_id: self.dispatch_grant_id.clone(),
        }
    }

    pub fn as_terminal_evidence(&self) -> AgentTerminalEvidence {
        let (terminal_state, evidence) = match self.terminal_outcome {
            BackendReceiptTerminalOutcome::EffectCommitted => (
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
            ),
            BackendReceiptTerminalOutcome::ProvenNotExecuted => (
                HubOperationState::Failed,
                ExecutionEvidence::VerifiedRemoteError,
            ),
        };
        AgentTerminalEvidence {
            operation: self.operation.clone(),
            capability_revision: self.capability_revision,
            capability: self.capability,
            dispatch_grant_id: self.dispatch_grant_id.clone(),
            terminal_state,
            evidence,
        }
    }
}

fn valid_backend_receipt_provider_component(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_BACKEND_RECEIPT_PROVIDER_BYTES
        && !value.chars().any(char::is_control)
}

pub fn validate_backend_execution_receipt_journal(
    receipts: &[BackendExecutionReceipt],
) -> Result<(), ExecutionError> {
    if receipts.len() > MAX_AGENT_BACKEND_EXECUTION_RECEIPTS {
        return Err(ExecutionError::InvalidOperation);
    }
    let mut operation_ids = std::collections::HashSet::new();
    let mut provider_sequences = std::collections::HashSet::new();
    let mut latest_by_provider: HashMap<(&str, &str), u64> = HashMap::new();
    for receipt in receipts {
        receipt.validate()?;
        if !operation_ids.insert(receipt.operation.operation_id.as_str())
            || !provider_sequences.insert((
                receipt.backend.as_str(),
                receipt.backend_version.as_str(),
                receipt.sequence,
            ))
        {
            return Err(ExecutionError::InvalidOperation);
        }
        let key = (receipt.backend.as_str(), receipt.backend_version.as_str());
        if latest_by_provider
            .insert(key, receipt.sequence)
            .is_some_and(|latest| receipt.sequence <= latest)
        {
            return Err(ExecutionError::InvalidOperation);
        }
    }
    Ok(())
}

impl AgentTerminalEvidence {
    pub fn validate(&self) -> Result<(), ExecutionError> {
        OperationDispatchBinding::new(self.capability_revision, self.dispatch_grant_id.clone())?;
        if self.operation.device_id.trim().is_empty()
            || self.operation.device_id.len() > MAX_RECONCILIATION_DEVICE_ID_BYTES
            || self.operation.device_generation == 0
            || self.operation.operation_id.trim().is_empty()
            || self.operation.operation_id.len() > MAX_RECONCILIATION_OPERATION_ID_BYTES
            || !authoritative_agent_terminal_pair(self.terminal_state, self.evidence)
        {
            return Err(ExecutionError::InvalidOperation);
        }
        Ok(())
    }

    pub fn dispatch_binding(&self) -> OperationDispatchBinding {
        OperationDispatchBinding {
            capability_revision: self.capability_revision,
            grant_id: self.dispatch_grant_id.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoResolutionRecord {
    pub operation: OperationRef,
    pub capability: DeviceCapability,
    pub terminal_state: HubOperationState,
    pub evidence: ExecutionEvidence,
    pub dispatch_binding: OperationDispatchBinding,
    pub resolved_at_ms: u64,
}

impl AutoResolutionRecord {
    fn is_valid(&self) -> bool {
        !self.operation.device_id.trim().is_empty()
            && self.operation.device_id.len() <= MAX_RECONCILIATION_DEVICE_ID_BYTES
            && self.operation.device_generation > 0
            && !self.operation.operation_id.trim().is_empty()
            && self.operation.operation_id.len() <= MAX_RECONCILIATION_OPERATION_ID_BYTES
            && self.dispatch_binding.validate().is_ok()
            && (authoritative_agent_terminal_pair(self.terminal_state, self.evidence)
                || authoritative_hub_pre_enqueue_non_delivery_pair(
                    self.terminal_state,
                    self.evidence,
                ))
    }
}

fn authoritative_agent_terminal_pair(
    terminal_state: HubOperationState,
    evidence: ExecutionEvidence,
) -> bool {
    matches!(
        (terminal_state, evidence),
        (
            HubOperationState::Completed,
            ExecutionEvidence::VerifiedAgentResult
        ) | (
            HubOperationState::Failed,
            ExecutionEvidence::VerifiedRemoteError
        ) | (
            HubOperationState::Failed | HubOperationState::Cancelled,
            ExecutionEvidence::ProvenProcessTermination
        )
    )
}

fn authoritative_hub_pre_enqueue_non_delivery_pair(
    terminal_state: HubOperationState,
    evidence: ExecutionEvidence,
) -> bool {
    terminal_state == HubOperationState::Cancelled
        && matches!(
            evidence,
            ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
        )
}

pub fn terminal_evidence_for_device_result(
    result: &DeviceResult,
) -> Option<(HubOperationState, ExecutionEvidence)> {
    match result {
        DeviceResult::Error {
            code: DeviceErrorCode::BackendOutcomeIndeterminate,
        } => None,
        DeviceResult::Error { .. } => Some((
            HubOperationState::Failed,
            ExecutionEvidence::VerifiedRemoteError,
        )),
        DeviceResult::Process { output, .. } | DeviceResult::Shell { output, .. }
            if output.cancelled =>
        {
            Some((
                HubOperationState::Cancelled,
                ExecutionEvidence::ProvenProcessTermination,
            ))
        }
        DeviceResult::Process { output, .. } | DeviceResult::Shell { output, .. }
            if output.timed_out =>
        {
            Some((
                HubOperationState::Failed,
                ExecutionEvidence::ProvenProcessTermination,
            ))
        }
        _ => Some((
            HubOperationState::Completed,
            ExecutionEvidence::VerifiedAgentResult,
        )),
    }
}

fn default_reconciliation_status(
    reason: Option<IndeterminateReason>,
    dispatch_binding: Option<&OperationDispatchBinding>,
) -> ReconciliationStatus {
    if dispatch_binding.is_some()
        && matches!(
            reason,
            Some(
                IndeterminateReason::ConnectionLost
                    | IndeterminateReason::HubRestartAfterDispatch
                    | IndeterminateReason::ResultDeliveryLost
            )
        )
    {
        ReconciliationStatus::AutoReconciling
    } else {
        ReconciliationStatus::OperatorRequired
    }
}

fn valid_reconciliation_state(
    state: HubOperationState,
    status: Option<ReconciliationStatus>,
    dispatch_binding: Option<&OperationDispatchBinding>,
) -> bool {
    match (state, status) {
        (HubOperationState::Indeterminate, None) => true,
        (HubOperationState::Indeterminate, Some(ReconciliationStatus::AutoReconciling)) => {
            dispatch_binding.is_some()
        }
        (
            HubOperationState::Indeterminate,
            Some(
                ReconciliationStatus::OperatorRequired
                | ReconciliationStatus::UnrecoverableEvidenceGap,
            ),
        ) => true,
        (
            HubOperationState::Completed | HubOperationState::Failed | HubOperationState::Cancelled,
            Some(ReconciliationStatus::AutoResolved),
        ) => dispatch_binding.is_some(),
        (
            HubOperationState::Completed | HubOperationState::Failed | HubOperationState::Cancelled,
            None,
        ) => true,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopQuarantine {
    pub device_id: String,
    pub operation_id: String,
    pub device_generation: u64,
    pub owner: OperationOwner,
    pub reason: IndeterminateReason,
    pub since_ms: u64,
}

/// Closed, versioned caller intent. Never execution or settlement authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPurposeV1 {
    #[default]
    Unspecified,
    DiskCapacityCheck,
    RepositoryInspection,
    BuildValidation,
    TestExecution,
    DeploymentChange,
    Other,
}

impl OperationPurposeV1 {
    pub const VALUES: &'static [&'static str] = &[
        "unspecified",
        "disk_capacity_check",
        "repository_inspection",
        "build_validation",
        "test_execution",
        "deployment_change",
        "other",
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::DiskCapacityCheck => "disk_capacity_check",
            Self::RepositoryInspection => "repository_inspection",
            Self::BuildValidation => "build_validation",
            Self::TestExecution => "test_execution",
            Self::DeploymentChange => "deployment_change",
            Self::Other => "other",
        }
    }
}

/// Untrusted caller-supplied workflow correlation metadata. These fields are
/// bounded opaque audit labels only: they never authorize admission, replay,
/// quarantine resolution, or proof of completion.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OperationAuditMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_purpose: Option<OperationPurposeV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_correlation_id: Option<String>,
}

impl OperationAuditMetadata {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.operation_purpose.is_none()
            && self.workflow_id.is_none()
            && self.workflow_step_id.is_none()
            && self.client_correlation_id.is_none()
    }

    pub fn validate(&self) -> Result<(), ExecutionError> {
        for value in [
            self.workflow_id.as_deref(),
            self.workflow_step_id.as_deref(),
            self.client_correlation_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_audit_correlation_id(value)?;
        }
        Ok(())
    }
}

/// Keyed, non-authoritative request comparison material. The value is never
/// exposed to operators or clients; inspection can only report same/different
/// against a candidate request when the same optional key is supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequestFingerprint {
    pub algorithm: String,
    /// Non-secret key generation identifier derived with HMAC from the configured key.
    /// A key change therefore makes comparison unavailable instead of falsely reporting
    /// that the request itself changed.
    pub key_id: String,
    pub value: String,
}

impl OperationRequestFingerprint {
    pub fn validate(&self) -> Result<(), ExecutionError> {
        if !matches!(
            self.algorithm.as_str(),
            REQUEST_FINGERPRINT_ALGORITHM
                | TEXT_INPUT_FINGERPRINT_ALGORITHM
                | POINTER_CLICK_FINGERPRINT_ALGORITHM
        ) || self.key_id.len() != 16
            || !self
                .key_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || self.value.len() != 64
            || !self
                .value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ExecutionError::InvalidOperation);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TextInputTargetEvidence {
    Unspecified,
    Desktop,
    Window {
        process_id: u32,
        window_id: Option<u64>,
    },
    WindowPoint {
        process_id: u32,
        window_id: u64,
    },
    Element {
        process_id: u32,
        window_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperationEvidenceEnvelope {
    TextInput {
        schema_version: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<OperationRequestFingerprint>,
        payload_bytes: u32,
        payload_chars: u32,
        line_count: u32,
        ends_with_newline: bool,
        separate_submit_requested: bool,
        target: TextInputTargetEvidence,
        delivery: Option<InputDeliveryMode>,
        delay_ms: Option<u16>,
    },
}

impl OperationEvidenceEnvelope {
    pub fn validate(&self, capability: DeviceCapability) -> Result<(), ExecutionError> {
        match self {
            Self::TextInput {
                schema_version,
                fingerprint,
                payload_bytes,
                payload_chars,
                line_count,
                separate_submit_requested,
                ..
            } => {
                if *schema_version != OPERATION_EVIDENCE_ENVELOPE_SCHEMA_VERSION
                    || capability != DeviceCapability::TypeText
                    || fingerprint.as_ref().is_some_and(|fingerprint| {
                        fingerprint.algorithm != TEXT_INPUT_FINGERPRINT_ALGORITHM
                            || fingerprint.validate().is_err()
                    })
                    || *payload_bytes == 0
                    || *payload_chars == 0
                    || *line_count == 0
                    || *separate_submit_requested
                {
                    return Err(ExecutionError::InvalidOperation);
                }
                Ok(())
            }
        }
    }

    pub fn fingerprint(&self) -> Option<&OperationRequestFingerprint> {
        match self {
            Self::TextInput { fingerprint, .. } => fingerprint.as_ref(),
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub const MAX_RECOVERY_TARGET_TEXT_BYTES: usize = 512;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperationRecoveryTarget {
    ApplicationLaunch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    ApplicationProcess {
        process_id: u32,
        application: String,
    },
}

impl std::fmt::Debug for OperationRecoveryTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApplicationLaunch { identifier, name } => f
                .debug_struct("ApplicationLaunch")
                .field("identifier_present", &identifier.is_some())
                .field("name_present", &name.is_some())
                .finish(),
            Self::ApplicationProcess { .. } => f
                .debug_struct("ApplicationProcess")
                .field("process_id", &"[redacted]")
                .field("application", &"[redacted]")
                .finish(),
        }
    }
}

impl OperationRecoveryTarget {
    pub fn validate(&self, capability: DeviceCapability) -> Result<(), ExecutionError> {
        match self {
            Self::ApplicationLaunch { identifier, name } => {
                let valid = |value: &str| {
                    !value.trim().is_empty() && value.len() <= MAX_RECOVERY_TARGET_TEXT_BYTES
                };
                if capability != DeviceCapability::LaunchApplication
                    || (identifier.is_none() && name.is_none())
                    || identifier.as_deref().is_some_and(|value| !valid(value))
                    || name.as_deref().is_some_and(|value| !valid(value))
                {
                    return Err(ExecutionError::InvalidOperation);
                }
            }
            Self::ApplicationProcess {
                process_id,
                application,
            } => {
                if capability != DeviceCapability::TerminateApplication
                    || *process_id == 0
                    || application.trim().is_empty()
                    || application.len() > MAX_RECOVERY_TARGET_TEXT_BYTES
                {
                    return Err(ExecutionError::InvalidOperation);
                }
            }
        }
        Ok(())
    }
}

pub fn recovery_target_for_command(command: &DeviceCommand) -> Option<OperationRecoveryTarget> {
    match command {
        DeviceCommand::LaunchApplication {
            identifier, name, ..
        } => Some(OperationRecoveryTarget::ApplicationLaunch {
            identifier: identifier.clone(),
            name: name.clone(),
        }),
        _ => None,
    }
}

fn recovery_target_required(capability: DeviceCapability) -> bool {
    matches!(
        capability,
        DeviceCapability::LaunchApplication | DeviceCapability::TerminateApplication
    )
}

pub const MAX_SEMANTIC_CONSTRAINT_RULE_ID_BYTES: usize = 64;
pub const SEMANTIC_CONSTRAINT_SNAPSHOT_DIGEST_BYTES: usize = 64;
pub const MAX_SEMANTIC_CONSTRAINT_KIND_BYTES: usize = 64;

/// Privacy-bounded evidence of the exact semantic constraint snapshot that admitted
/// a finalized command. Raw constrained values and policy contents are never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticConstraintAdmissionEvidence {
    pub revision: u64,
    pub snapshot_digest: String,
    pub kind: String,
    pub rule_id: String,
}

impl SemanticConstraintAdmissionEvidence {
    pub fn validate(&self) -> Result<(), ExecutionError> {
        if self.revision == 0
            || self.snapshot_digest.len() != SEMANTIC_CONSTRAINT_SNAPSHOT_DIGEST_BYTES
            || !self
                .snapshot_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.kind.is_empty()
            || self.kind.len() > MAX_SEMANTIC_CONSTRAINT_KIND_BYTES
            || self.rule_id.is_empty()
            || self.rule_id.len() > MAX_SEMANTIC_CONSTRAINT_RULE_ID_BYTES
            || !self.kind.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
            || !self
                .rule_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(ExecutionError::InvalidOperation);
        }
        Ok(())
    }

    fn validate_for_capability(&self, capability: DeviceCapability) -> Result<(), ExecutionError> {
        self.validate()?;
        match (self.kind.as_str(), capability) {
            ("type_text_max_utf8_bytes", DeviceCapability::TypeText)
            | ("browser_navigate_requested_origins", DeviceCapability::BrowserNavigate) => Ok(()),
            _ => Err(ExecutionError::InvalidOperation),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OperationAdmissionMetadata {
    pub audit: OperationAuditMetadata,
    pub request_fingerprint: Option<OperationRequestFingerprint>,
    pub evidence_envelope: Option<OperationEvidenceEnvelope>,
    pub recovery_target: Option<OperationRecoveryTarget>,
    pub semantic_constraint: Option<SemanticConstraintAdmissionEvidence>,
}

impl OperationAdmissionMetadata {
    pub fn empty() -> Self {
        Self::default()
    }

    fn validate(&self, capability: DeviceCapability) -> Result<(), ExecutionError> {
        self.audit.validate()?;
        if let Some(fingerprint) = self.request_fingerprint.as_ref() {
            fingerprint.validate()?;
        }
        if let Some(envelope) = self.evidence_envelope.as_ref() {
            envelope.validate(capability)?;
        }
        if recovery_target_required(capability) && self.recovery_target.is_none() {
            return Err(ExecutionError::InvalidOperation);
        }
        if let Some(target) = self.recovery_target.as_ref() {
            target.validate(capability)?;
        }
        if let Some(constraint) = self.semantic_constraint.as_ref() {
            constraint.validate_for_capability(capability)?;
        }
        Ok(())
    }
}

pub fn text_input_evidence_envelope(
    secret: Option<&[u8]>,
    command: &DeviceCommand,
) -> Result<Option<OperationEvidenceEnvelope>, ExecutionError> {
    let (text, target, delivery, delay_ms) = match command {
        DeviceCommand::TypeText { text } => (
            text.as_str(),
            TextInputTargetEvidence::Unspecified,
            None,
            None,
        ),
        DeviceCommand::TypeTextAdvanced {
            text,
            target,
            delivery,
            delay_ms,
            ..
        } => (
            text.as_str(),
            text_input_target_evidence(target),
            Some(*delivery),
            Some(*delay_ms),
        ),
        _ => return Ok(None),
    };
    let payload_bytes = u32::try_from(text.len()).map_err(|_| ExecutionError::InvalidOperation)?;
    let payload_chars =
        u32::try_from(text.chars().count()).map_err(|_| ExecutionError::InvalidOperation)?;
    let line_count =
        u32::try_from(text.split('\n').count()).map_err(|_| ExecutionError::InvalidOperation)?;
    if payload_bytes == 0 || payload_chars == 0 || line_count == 0 {
        return Err(ExecutionError::InvalidOperation);
    }
    let contract = json!({
        "contract": "type_text_payload",
        "text": text,
    });
    let fingerprint = secret
        .map(|secret| {
            fingerprint_canonical_contract(secret, TEXT_INPUT_FINGERPRINT_ALGORITHM, &contract)
        })
        .transpose()?;
    let envelope = OperationEvidenceEnvelope::TextInput {
        schema_version: OPERATION_EVIDENCE_ENVELOPE_SCHEMA_VERSION,
        fingerprint,
        payload_bytes,
        payload_chars,
        line_count,
        ends_with_newline: text.ends_with('\n'),
        // CUMG type_text has no implicit second Enter/submit operation. If a
        // future command adds one, it must get a new envelope contract instead
        // of inferring intent from the text bytes.
        separate_submit_requested: false,
        target,
        delivery,
        delay_ms,
    };
    envelope.validate(DeviceCapability::TypeText)?;
    Ok(Some(envelope))
}

fn text_input_target_evidence(target: &InputTarget) -> TextInputTargetEvidence {
    match target {
        InputTarget::Desktop => TextInputTargetEvidence::Desktop,
        InputTarget::Window {
            process_id,
            window_id,
        } => TextInputTargetEvidence::Window {
            process_id: *process_id,
            window_id: *window_id,
        },
        InputTarget::WindowPoint {
            process_id,
            window_id,
            ..
        } => TextInputTargetEvidence::WindowPoint {
            process_id: *process_id,
            window_id: *window_id,
        },
        InputTarget::Element {
            process_id,
            window_id,
            ..
        } => TextInputTargetEvidence::Element {
            process_id: *process_id,
            window_id: *window_id,
        },
    }
}

pub fn fingerprint_text_input_candidate(
    secret: &[u8],
    text: &str,
) -> Result<OperationRequestFingerprint, ExecutionError> {
    if text.is_empty() {
        return Err(ExecutionError::InvalidOperation);
    }
    let contract = json!({
        "contract": "type_text_payload",
        "text": text,
    });
    fingerprint_canonical_contract(secret, TEXT_INPUT_FINGERPRINT_ALGORITHM, &contract)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestFingerprintComparison {
    SameRequest,
    DifferentRequest,
    Unavailable,
}

pub fn fingerprint_process_request(
    secret: &[u8],
    request: &ProcessRequest,
) -> Result<OperationRequestFingerprint, ExecutionError> {
    let contract = json!({
        "contract": "execute_process",
        "program": request.program,
        "args": request.args,
        "cwd": request.cwd,
        "env": request.env,
        "timeout_ms": request.timeout_ms,
    });
    fingerprint_canonical_contract(secret, REQUEST_FINGERPRINT_ALGORITHM, &contract)
}

pub fn fingerprint_shell_request(
    secret: &[u8],
    request: &ShellRequest,
) -> Result<OperationRequestFingerprint, ExecutionError> {
    let contract = json!({
        "contract": "shell",
        "command": request.command,
        "cwd": request.cwd,
        "env": request.env,
        "timeout_ms": request.timeout_ms,
    });
    fingerprint_canonical_contract(secret, REQUEST_FINGERPRINT_ALGORITHM, &contract)
}

pub fn fingerprint_pointer_click_request(
    secret: &[u8],
    command: &DeviceCommand,
) -> Result<OperationRequestFingerprint, ExecutionError> {
    let contract = match command {
        DeviceCommand::PointerClick { x, y, button } => json!({
            "contract": "pointer_click",
            "kind": "legacy_desktop_coordinate",
            "x": x,
            "y": y,
            "button": button,
        }),
        DeviceCommand::PointerClickAdvanced {
            context_id,
            target,
            button,
            click_count,
            action,
            modifiers,
            delivery,
        } => json!({
            "contract": "pointer_click",
            "kind": "advanced",
            "context_id": context_id,
            "target": target,
            "button": button,
            "click_count": click_count,
            "action": action,
            "modifiers": modifiers,
            "delivery": delivery,
        }),
        _ => return Err(ExecutionError::InvalidOperation),
    };
    fingerprint_canonical_contract(secret, POINTER_CLICK_FINGERPRINT_ALGORITHM, &contract)
}

pub fn compare_request_fingerprint(
    stored: Option<&OperationRequestFingerprint>,
    candidate: Option<&OperationRequestFingerprint>,
) -> RequestFingerprintComparison {
    match (stored, candidate) {
        (Some(stored), Some(candidate))
            if stored.algorithm != candidate.algorithm || stored.key_id != candidate.key_id =>
        {
            RequestFingerprintComparison::Unavailable
        }
        (Some(stored), Some(candidate)) if stored.value == candidate.value => {
            RequestFingerprintComparison::SameRequest
        }
        (Some(_), Some(_)) => RequestFingerprintComparison::DifferentRequest,
        _ => RequestFingerprintComparison::Unavailable,
    }
}

fn fingerprint_canonical_contract(
    secret: &[u8],
    algorithm: &str,
    contract: &serde_json::Value,
) -> Result<OperationRequestFingerprint, ExecutionError> {
    if secret.is_empty() {
        return Err(ExecutionError::InvalidOperation);
    }
    let canonical = serde_json::to_vec(contract).map_err(|_| ExecutionError::InvalidOperation)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, &canonical);
    let key_id_tag = hmac::sign(&key, b"cumg-v2-audit-fingerprint-key-id");
    let key_id_full = hex_lower(key_id_tag.as_ref());
    Ok(OperationRequestFingerprint {
        algorithm: algorithm.to_owned(),
        key_id: key_id_full[..16].to_owned(),
        value: hex_lower(tag.as_ref()),
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetirementRecord {
    pub operation: OperationRef,
    pub capability: DeviceCapability,
    pub outcome: RetirementOutcome,
    pub indeterminate_reason: IndeterminateReason,
    pub prior_reconciliation_status: ReconciliationStatus,
    pub policy: RetirementPolicy,
    #[serde(default)]
    pub disposition: RetirementDisposition,
    pub authority: RetirementAuthority,
    /// Bounded operator-supplied retirement rationale. Never include raw command,
    /// result, desktop content, credentials, URLs, or other sensitive payloads.
    pub reason: String,
    /// Current durable device generation observed by local maintenance when the
    /// older operation generation was permanently fenced from resumption.
    pub authorized_device_generation: u64,
    pub retired_at_ms: u64,
    pub replayed: bool,
}

impl RetirementRecord {
    fn is_valid(&self) -> bool {
        !self.operation.device_id.trim().is_empty()
            && self.operation.device_id.len() <= MAX_RECONCILIATION_DEVICE_ID_BYTES
            && self.operation.device_generation > 0
            && !self.operation.operation_id.trim().is_empty()
            && self.operation.operation_id.len() <= MAX_RECONCILIATION_OPERATION_ID_BYTES
            && self.outcome == RetirementOutcome::Unknown
            && matches!(
                self.prior_reconciliation_status,
                ReconciliationStatus::OperatorRequired
                    | ReconciliationStatus::UnrecoverableEvidenceGap
            )
            && match self.disposition {
                RetirementDisposition::Retired => {
                    offline_retirement_policy_for_capability(self.capability) == Some(self.policy)
                }
                RetirementDisposition::CurrentStateAccepted => {
                    current_state_acceptance_policy_for_capability(self.capability)
                        == Some(self.policy)
                }
            }
            && matches!(
                (self.disposition, self.authority),
                (
                    RetirementDisposition::Retired,
                    RetirementAuthority::LocalMaintenanceOperator
                ) | (
                    RetirementDisposition::CurrentStateAccepted,
                    RetirementAuthority::LocalUserPresence
                )
            )
            && !self.reason.trim().is_empty()
            && self.reason.len() <= MAX_RETIREMENT_REASON_BYTES
            && self.authorized_device_generation > self.operation.device_generation
            && !self.replayed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationResumeBarrier {
    pub device_id: String,
    pub source_operation_id: String,
    pub source_device_generation: u64,
    pub accepted_generation: u64,
    pub policy: RetirementPolicy,
    pub created_at_ms: u64,
}

impl MutationResumeBarrier {
    fn is_valid(&self) -> bool {
        !self.device_id.trim().is_empty()
            && self.device_id.len() <= MAX_RECONCILIATION_DEVICE_ID_BYTES
            && !self.source_operation_id.trim().is_empty()
            && self.source_operation_id.len() <= MAX_RECONCILIATION_OPERATION_ID_BYTES
            && self.source_device_generation > 0
            && self.accepted_generation > self.source_device_generation
            && self.policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1
            && self.created_at_ms > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationResumeRecord {
    pub device_id: String,
    pub source_operation_id: String,
    pub accepted_generation: u64,
    pub resumed_generation: u64,
    pub policy: RetirementPolicy,
    pub authority: RetirementAuthority,
    pub reason: String,
    pub resumed_at_ms: u64,
}

impl MutationResumeRecord {
    fn is_valid(&self) -> bool {
        !self.device_id.trim().is_empty()
            && self.device_id.len() <= MAX_RECONCILIATION_DEVICE_ID_BYTES
            && !self.source_operation_id.trim().is_empty()
            && self.source_operation_id.len() <= MAX_RECONCILIATION_OPERATION_ID_BYTES
            && self.accepted_generation > 0
            && self.resumed_generation > self.accepted_generation
            && self.policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1
            && self.authority == RetirementAuthority::LocalUserPresence
            && !self.reason.trim().is_empty()
            && self.reason.len() <= MAX_RETIREMENT_REASON_BYTES
            && self.resumed_at_ms > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionRecord {
    pub operation_id: String,
    pub device_id: String,
    pub device_generation: u64,
    pub resolver: OperationOwner,
    pub decision: IndeterminateResolution,
    /// Bounded operator-supplied evidence metadata. This is intentionally not a
    /// screenshot, command payload, result payload, or raw provider exception.
    pub evidence: String,
    pub resolved_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RecoverableOperationResult {
    Process {
        output: ProcessOutput,
    },
    Shell {
        output: ProcessOutput,
    },
    Error {
        code: DeviceErrorCode,
    },
    /// Payload-free durable marker for a terminal effectful desktop/browser operation.
    /// The authoritative state/receipt carries the outcome; raw GUI/browser results are not stored.
    EffectfulStatus,
}

impl RecoverableOperationResult {
    fn is_valid_for(&self, capability: DeviceCapability, state: HubOperationState) -> bool {
        match self {
            Self::Process { output } if capability == DeviceCapability::ExecuteProcess => {
                process_output_matches_state(output, state)
            }
            Self::Shell { output } if capability == DeviceCapability::Shell => {
                process_output_matches_state(output, state)
            }
            Self::Error { .. }
                if matches!(
                    capability,
                    DeviceCapability::ExecuteProcess | DeviceCapability::Shell
                ) =>
            {
                state == HubOperationState::Failed
            }
            Self::EffectfulStatus
                if !matches!(
                    capability,
                    DeviceCapability::ExecuteProcess | DeviceCapability::Shell
                ) && !matches!(capability.class(), crate::v2_m0::CapabilityClass::Observe) =>
            {
                matches!(
                    state,
                    HubOperationState::Completed
                        | HubOperationState::Failed
                        | HubOperationState::Cancelled
                )
            }
            _ => false,
        }
    }
}

fn process_output_matches_state(output: &ProcessOutput, state: HubOperationState) -> bool {
    if output.cancelled && output.timed_out {
        false
    } else if output.cancelled {
        state == HubOperationState::Cancelled
    } else if output.timed_out {
        state == HubOperationState::Failed
    } else {
        state == HubOperationState::Completed
    }
}

fn validate_audit_correlation_id(value: &str) -> Result<(), ExecutionError> {
    if value.is_empty()
        || value.len() > MAX_AUDIT_CORRELATION_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        return Err(ExecutionError::InvalidOperation);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRecoverySnapshot {
    pub operation: OperationRef,
    pub capability: DeviceCapability,
    pub state: HubOperationState,
    pub indeterminate_reason: Option<IndeterminateReason>,
    pub receipt: Option<ExecutionReceipt>,
    pub result: Option<RecoverableOperationResult>,
}

/// Privacy-preserving durable metadata for one unresolved desktop quarantine.
/// Raw command/browser/GUI payloads and authenticated owner identity are
/// intentionally absent from this inspection shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineInspectionSnapshot {
    pub operation: OperationRef,
    pub capability: DeviceCapability,
    pub audit: OperationAuditMetadata,
    pub request_fingerprint: Option<OperationRequestFingerprint>,
    pub evidence_envelope: Option<OperationEvidenceEnvelope>,
    pub recovery_target: Option<OperationRecoveryTarget>,
    pub semantic_constraint: Option<SemanticConstraintAdmissionEvidence>,
    pub prepared_at_ms: u64,
    pub dispatched_at_ms: Option<u64>,
    pub indeterminate_at_ms: u64,
    pub indeterminate_reason: IndeterminateReason,
    pub evidence: Option<ExecutionEvidence>,
    pub reconciliation_status: ReconciliationStatus,
    pub dispatch_binding_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedOperationRecovery {
    pub operation: OperationRef,
    pub owner: OperationOwner,
    pub capability: DeviceCapability,
    pub state: HubOperationState,
    pub receipt: ExecutionReceipt,
    pub result: RecoverableOperationResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_constraint: Option<SemanticConstraintAdmissionEvidence>,
}

impl ArchivedOperationRecovery {
    fn encoded_len(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len())
    }

    fn is_valid(&self) -> bool {
        matches!(
            self.state,
            HubOperationState::Completed | HubOperationState::Failed | HubOperationState::Cancelled
        ) && self.result.is_valid_for(self.capability, self.state)
            && self.receipt.operation == self.operation
            && self.receipt.owner == self.owner
            && self.receipt.capability == self.capability
            && self.receipt.terminal_state == self.state
            && self.semantic_constraint.as_ref().is_none_or(|constraint| {
                constraint.validate_for_capability(self.capability).is_ok()
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationExecutionLane {
    #[default]
    Normal,
    RecoveryEvidenceRead,
}

impl OperationExecutionLane {
    fn is_normal(value: &Self) -> bool {
        *value == Self::Normal
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyOperationSnapshot {
    pub operation: OperationRef,
    pub owner: OperationOwner,
    pub capability: DeviceCapability,
    #[serde(default, skip_serializing_if = "OperationExecutionLane::is_normal")]
    pub execution_lane: OperationExecutionLane,
    pub state: HubOperationState,
    pub prepared_at_ms: u64,
    pub dispatched_at_ms: Option<u64>,
    pub indeterminate_reason: Option<IndeterminateReason>,
    pub receipt: Option<ExecutionReceipt>,
    #[serde(default)]
    pub recoverable_result: Option<RecoverableOperationResult>,
    #[serde(default, skip_serializing_if = "OperationAuditMetadata::is_empty")]
    pub audit: OperationAuditMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_fingerprint: Option<OperationRequestFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_envelope: Option<OperationEvidenceEnvelope>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recovery_target_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_target: Option<OperationRecoveryTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_constraint: Option<SemanticConstraintAdmissionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_binding: Option<OperationDispatchBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_status: Option<ReconciliationStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritativeSafetySnapshot {
    pub schema_version: u16,
    pub admission: HubAdmissionSnapshot,
    pub operations: Vec<SafetyOperationSnapshot>,
    #[serde(default)]
    pub recoveries: Vec<ArchivedOperationRecovery>,
    pub quarantines: Vec<DesktopQuarantine>,
    pub resolutions: Vec<ResolutionRecord>,
    #[serde(default)]
    pub auto_resolutions: Vec<AutoResolutionRecord>,
    #[serde(default)]
    pub retirements: Vec<RetirementRecord>,
    #[serde(default)]
    pub mutation_resume_barriers: Vec<MutationResumeBarrier>,
    #[serde(default)]
    pub mutation_resumes: Vec<MutationResumeRecord>,
}

#[derive(Debug, Clone)]
struct SafetyOperation {
    operation: OperationRef,
    owner: OperationOwner,
    capability: DeviceCapability,
    execution_lane: OperationExecutionLane,
    state: HubOperationState,
    prepared_at_ms: u64,
    dispatched_at_ms: Option<u64>,
    indeterminate_reason: Option<IndeterminateReason>,
    receipt: Option<ExecutionReceipt>,
    recoverable_result: Option<RecoverableOperationResult>,
    audit: OperationAuditMetadata,
    request_fingerprint: Option<OperationRequestFingerprint>,
    evidence_envelope: Option<OperationEvidenceEnvelope>,
    recovery_target_required: bool,
    recovery_target: Option<OperationRecoveryTarget>,
    semantic_constraint: Option<SemanticConstraintAdmissionEvidence>,
    dispatch_binding: Option<OperationDispatchBinding>,
    reconciliation_status: Option<ReconciliationStatus>,
}

/// Single authoritative state machine for Hub-side desktop execution safety.
///
/// The invariant is intentionally stricter than transport liveness: once work
/// may have crossed the side-effect boundary, a missing proof converges to
/// durable `Indeterminate` + desktop quarantine. Reconnect/liveness alone never
/// resolves it; only exact authoritative terminal evidence for the same prior
/// dispatch may settle it, without replay.
#[derive(Debug, Clone)]
pub struct AuthoritativeOperationController {
    admission: HubAdmissionController,
    operations: HashMap<String, SafetyOperation>,
    recovery_archive: HashMap<String, ArchivedOperationRecovery>,
    quarantines: HashMap<String, DesktopQuarantine>,
    resolutions: Vec<ResolutionRecord>,
    auto_resolutions: Vec<AutoResolutionRecord>,
    retirements: Vec<RetirementRecord>,
    mutation_resume_barriers: HashMap<String, MutationResumeBarrier>,
    mutation_resumes: Vec<MutationResumeRecord>,
}

impl AuthoritativeOperationController {
    pub fn new(limits: AdmissionLimits) -> Result<Self, ExecutionError> {
        Ok(Self {
            admission: HubAdmissionController::new(limits)?,
            operations: HashMap::new(),
            recovery_archive: HashMap::new(),
            quarantines: HashMap::new(),
            resolutions: Vec::new(),
            auto_resolutions: Vec::new(),
            retirements: Vec::new(),
            mutation_resume_barriers: HashMap::new(),
            mutation_resumes: Vec::new(),
        })
    }

    pub fn prepare(
        &mut self,
        operation: OperationRef,
        owner: OperationOwner,
        capability: DeviceCapability,
        now_ms: u64,
    ) -> Result<AdmissionDecision, ExecutionError> {
        self.prepare_with_metadata(
            operation,
            owner,
            capability,
            OperationAdmissionMetadata::empty(),
            now_ms,
        )
    }

    pub fn prepare_with_metadata(
        &mut self,
        operation: OperationRef,
        owner: OperationOwner,
        capability: DeviceCapability,
        metadata: OperationAdmissionMetadata,
        now_ms: u64,
    ) -> Result<AdmissionDecision, ExecutionError> {
        if self.operations.contains_key(&operation.operation_id)
            || self.recovery_archive.contains_key(&operation.operation_id)
            || self
                .retirements
                .iter()
                .any(|retirement| retirement.operation.operation_id == operation.operation_id)
        {
            return Err(ExecutionError::OperationReplay);
        }
        metadata.validate(capability)?;
        let OperationAdmissionMetadata {
            audit,
            request_fingerprint,
            evidence_envelope,
            recovery_target,
            semantic_constraint,
        } = metadata;
        if !matches!(capability.class(), crate::v2_m0::CapabilityClass::Observe)
            && let Some(barrier) = self.mutation_resume_barriers.get(&operation.device_id)
        {
            return Err(ExecutionError::MutationResumeRequired {
                operation_id: barrier.source_operation_id.clone(),
            });
        }
        let execution_lane = if self.quarantines.contains_key(&operation.device_id) {
            if !capability.is_recovery_evidence_read_only() {
                let blocking_operation_id = self
                    .quarantines
                    .get(&operation.device_id)
                    .expect("quarantine existence checked above")
                    .operation_id
                    .clone();
                return Err(ExecutionError::DeviceIndeterminate {
                    operation_id: blocking_operation_id,
                });
            }
            OperationExecutionLane::RecoveryEvidenceRead
        } else {
            OperationExecutionLane::Normal
        };
        let decision = match execution_lane {
            OperationExecutionLane::Normal => self.admission.admit(operation.clone())?,
            OperationExecutionLane::RecoveryEvidenceRead => {
                self.admission.admit_recovery_read_only(operation.clone())?
            }
        };
        let state = match decision {
            AdmissionDecision::StartNow(_) => HubOperationState::ActiveNotDispatched,
            AdmissionDecision::Queued { .. } => HubOperationState::Queued,
        };
        self.operations.insert(
            operation.operation_id.clone(),
            SafetyOperation {
                operation,
                owner,
                capability,
                execution_lane,
                state,
                prepared_at_ms: now_ms,
                dispatched_at_ms: None,
                indeterminate_reason: None,
                receipt: None,
                recoverable_result: None,
                audit,
                request_fingerprint,
                evidence_envelope,
                recovery_target_required: recovery_target_required(capability),
                recovery_target,
                semantic_constraint,
                dispatch_binding: None,
                reconciliation_status: None,
            },
        );
        Ok(decision)
    }

    /// Transition the durable pending intent across the provider/transport
    /// effect boundary. Callers must persist this state before emitting bytes to
    /// the Agent.
    pub fn mark_dispatched(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        now_ms: u64,
    ) -> Result<(), ExecutionError> {
        self.mark_dispatched_with_binding(operation_id, owner, device_generation, None, now_ms)
    }

    pub fn mark_dispatched_with_binding(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        dispatch_binding: Option<OperationDispatchBinding>,
        now_ms: u64,
    ) -> Result<(), ExecutionError> {
        if let Some(binding) = dispatch_binding.as_ref() {
            binding.validate()?;
        }
        {
            let operation = self.checked(operation_id, owner, device_generation)?;
            if operation.state != HubOperationState::ActiveNotDispatched {
                return Err(ExecutionError::InvalidTransition);
            }
        }
        self.admission.mark_dispatched(operation_id)?;
        let operation = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        operation.state = HubOperationState::Dispatched;
        operation.dispatched_at_ms = Some(now_ms);
        operation.dispatch_binding = dispatch_binding;
        operation.reconciliation_status = None;
        Ok(())
    }

    pub fn request_cancel(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        now_ms: u64,
    ) -> Result<CancellationDecision, ExecutionError> {
        self.checked(operation_id, owner, device_generation)?;
        let decision = self.admission.cancel(operation_id)?;
        match &decision {
            CancellationDecision::CancelledBeforeDispatch { next } => {
                let record = self
                    .operations
                    .get_mut(operation_id)
                    .ok_or(ExecutionError::UnknownOperation)?;
                record.state = HubOperationState::Cancelled;
                record.receipt = Some(Self::receipt_for(
                    record,
                    HubOperationState::Cancelled,
                    ExecutionEvidence::CancelledBeforeDispatch,
                    now_ms,
                ));
                self.activate_next(next);
            }
            CancellationDecision::SendCancellation(_) => {
                self.operations
                    .get_mut(operation_id)
                    .ok_or(ExecutionError::UnknownOperation)?
                    .state = HubOperationState::CancelRequested;
            }
            CancellationDecision::AlreadyTerminal(_) => {}
        }
        Ok(decision)
    }

    pub fn finalize(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        terminal_state: HubOperationState,
        evidence: ExecutionEvidence,
        now_ms: u64,
    ) -> Result<(CompletionDecision, ExecutionReceipt), ExecutionError> {
        let record = self.checked(operation_id, owner, device_generation)?;
        if !matches!(
            record.state,
            HubOperationState::Dispatched | HubOperationState::CancelRequested
        ) || !matches!(
            (terminal_state, evidence),
            (
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult
            ) | (
                HubOperationState::Failed,
                ExecutionEvidence::VerifiedRemoteError
            ) | (
                HubOperationState::Failed | HubOperationState::Cancelled,
                ExecutionEvidence::ProvenProcessTermination
            )
        ) {
            return Err(ExecutionError::InvalidTransition);
        }
        let next = self
            .admission
            .finalize_terminal(operation_id, terminal_state)?;
        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        record.state = terminal_state;
        record.indeterminate_reason = None;
        let receipt = Self::receipt_for(record, terminal_state, evidence, now_ms);
        record.receipt = Some(receipt.clone());
        self.activate_next(&next);
        Ok((next, receipt))
    }

    /// Resolve a command that was durably committed as Dispatched but whose
    /// exact first Hub outbound attempt was authoritatively proven to fail
    /// before the per-session channel accepted the encoded frame.
    ///
    /// This is not replay authority. The old operation becomes a terminal
    /// non-executed tombstone and any follow-up effectful attempt requires a new
    /// operation id.
    pub(crate) fn resolve_hub_pre_enqueue_non_delivery(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        dispatch_binding: &OperationDispatchBinding,
        evidence: ExecutionEvidence,
        now_ms: u64,
    ) -> Result<(CompletionDecision, ExecutionReceipt), ExecutionError> {
        if !authoritative_hub_pre_enqueue_non_delivery_pair(HubOperationState::Cancelled, evidence)
        {
            return Err(ExecutionError::InvalidOperation);
        }

        let record = self.checked(operation_id, owner, device_generation)?;
        if record.execution_lane != OperationExecutionLane::Normal
            || record.dispatch_binding.as_ref() != Some(dispatch_binding)
        {
            return Err(ExecutionError::OwnershipFenceMismatch);
        }

        if record.state == HubOperationState::Cancelled
            && record.reconciliation_status == Some(ReconciliationStatus::AutoResolved)
            && record
                .receipt
                .as_ref()
                .is_some_and(|receipt| receipt.evidence == evidence)
        {
            let receipt = record
                .receipt
                .clone()
                .ok_or(ExecutionError::InvalidTransition)?;
            return Ok((CompletionDecision::Idle, receipt));
        }

        if record.state != HubOperationState::Dispatched
            || record.reconciliation_status.is_some()
            || self.quarantines.contains_key(&record.operation.device_id)
        {
            return Err(ExecutionError::InvalidTransition);
        }

        let next = self
            .admission
            .finalize_terminal(operation_id, HubOperationState::Cancelled)?;
        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        record.state = HubOperationState::Cancelled;
        record.indeterminate_reason = None;
        record.reconciliation_status = Some(ReconciliationStatus::AutoResolved);
        record.recoverable_result = None;
        let receipt = Self::receipt_for(record, HubOperationState::Cancelled, evidence, now_ms);
        record.receipt = Some(receipt.clone());
        self.auto_resolutions.push(AutoResolutionRecord {
            operation: record.operation.clone(),
            capability: record.capability,
            terminal_state: HubOperationState::Cancelled,
            evidence,
            dispatch_binding: dispatch_binding.clone(),
            resolved_at_ms: now_ms,
        });
        if self.auto_resolutions.len() > MAX_AUTO_RESOLUTION_RECORDS {
            let excess = self.auto_resolutions.len() - MAX_AUTO_RESOLUTION_RECORDS;
            self.auto_resolutions.drain(..excess);
        }
        self.activate_next(&next);
        Ok((next, receipt))
    }

    pub fn mark_indeterminate(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        reason: IndeterminateReason,
        now_ms: u64,
    ) -> Result<CompletionDecision, ExecutionError> {
        self.checked(operation_id, owner, device_generation)?;
        self.mark_indeterminate_internal(operation_id, reason, now_ms)
    }

    pub fn is_recovery_evidence_read(&self, operation_id: &str) -> bool {
        self.operations.get(operation_id).is_some_and(|record| {
            record.execution_lane == OperationExecutionLane::RecoveryEvidenceRead
        })
    }

    pub fn mark_recovery_read_interrupted(
        &mut self,
        operation_id: &str,
        now_ms: u64,
    ) -> Result<(CompletionDecision, ExecutionReceipt), ExecutionError> {
        let record = self
            .operations
            .get(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if record.execution_lane != OperationExecutionLane::RecoveryEvidenceRead
            || !matches!(
                record.state,
                HubOperationState::Dispatched | HubOperationState::CancelRequested
            )
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let next = self.admission.fail_recovery_read_only(operation_id)?;
        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        record.state = HubOperationState::Failed;
        record.indeterminate_reason = None;
        record.recoverable_result = None;
        record.reconciliation_status = None;
        let receipt = Self::receipt_for(
            record,
            HubOperationState::Failed,
            ExecutionEvidence::RecoveryReadInterrupted,
            now_ms,
        );
        record.receipt = Some(receipt.clone());
        self.activate_next(&next);
        Ok((next, receipt))
    }

    /// Internal connection/restart path. Ownership is read from the durable
    /// record rather than inferred from a new connection/session.
    pub fn mark_connection_lost(
        &mut self,
        operation_id: &str,
        now_ms: u64,
    ) -> Result<CompletionDecision, ExecutionError> {
        if self.is_recovery_evidence_read(operation_id) {
            return self
                .mark_recovery_read_interrupted(operation_id, now_ms)
                .map(|(next, _)| next);
        }
        self.mark_indeterminate_internal(operation_id, IndeterminateReason::ConnectionLost, now_ms)
    }

    fn mark_indeterminate_internal(
        &mut self,
        operation_id: &str,
        reason: IndeterminateReason,
        now_ms: u64,
    ) -> Result<CompletionDecision, ExecutionError> {
        let target = self
            .operations
            .get(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if target.execution_lane != OperationExecutionLane::Normal
            || !matches!(
                target.state,
                HubOperationState::Dispatched | HubOperationState::CancelRequested
            )
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let device_id = target.operation.device_id.clone();
        if self
            .quarantines
            .get(&device_id)
            .is_some_and(|existing| existing.operation_id != operation_id)
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let queued_ids: Vec<_> = self
            .operations
            .iter()
            .filter(|(id, record)| {
                id.as_str() != operation_id
                    && record.operation.device_id == device_id
                    && record.state == HubOperationState::Queued
            })
            .map(|(id, _)| id.clone())
            .collect();

        let next = self.admission.mark_indeterminate(operation_id)?;
        // Stronger recovery boundary: queued work for the quarantined desktop
        // is authority that was admitted before the ambiguity was known. Cancel
        // it before reuse instead of letting resolution implicitly resume it.
        for queued_id in queued_ids {
            let decision = self.admission.cancel(&queued_id)?;
            if !matches!(
                decision,
                CancellationDecision::CancelledBeforeDispatch { .. }
            ) {
                return Err(ExecutionError::InvalidTransition);
            }
            let queued = self
                .operations
                .get_mut(&queued_id)
                .ok_or(ExecutionError::UnknownOperation)?;
            queued.state = HubOperationState::Cancelled;
            queued.receipt = Some(Self::receipt_for(
                queued,
                HubOperationState::Cancelled,
                ExecutionEvidence::CancelledBeforeDispatch,
                now_ms,
            ));
        }

        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        record.state = HubOperationState::Indeterminate;
        record.indeterminate_reason = Some(reason);
        record.receipt = None;
        record.recoverable_result = None;
        record.reconciliation_status = Some(default_reconciliation_status(
            Some(reason),
            record.dispatch_binding.as_ref(),
        ));
        let quarantine = DesktopQuarantine {
            device_id: record.operation.device_id.clone(),
            operation_id: record.operation.operation_id.clone(),
            device_generation: record.operation.device_generation,
            owner: record.owner.clone(),
            reason,
            since_ms: now_ms,
        };
        self.quarantines.insert(device_id, quarantine);
        Ok(next)
    }

    pub fn mark_reconciliation_evidence_gap(
        &mut self,
        operation_id: &str,
    ) -> Result<(), ExecutionError> {
        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if record.state != HubOperationState::Indeterminate
            || record.reconciliation_status != Some(ReconciliationStatus::AutoReconciling)
        {
            return Err(ExecutionError::InvalidTransition);
        }
        record.reconciliation_status = Some(ReconciliationStatus::UnrecoverableEvidenceGap);
        Ok(())
    }

    pub fn mark_reconciliation_operator_required(
        &mut self,
        operation_id: &str,
    ) -> Result<(), ExecutionError> {
        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if record.state != HubOperationState::Indeterminate {
            return Err(ExecutionError::InvalidTransition);
        }
        record.reconciliation_status = Some(ReconciliationStatus::OperatorRequired);
        Ok(())
    }

    pub fn reconcile_authoritative_terminal(
        &mut self,
        terminal: &AgentTerminalEvidence,
        now_ms: u64,
    ) -> Result<(CompletionDecision, ExecutionReceipt), ExecutionError> {
        terminal.validate()?;
        let record = self
            .operations
            .get(&terminal.operation.operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if record.state != HubOperationState::Indeterminate
            || record.reconciliation_status != Some(ReconciliationStatus::AutoReconciling)
            || record.operation != terminal.operation
            || record.capability != terminal.capability
            || record.dispatch_binding.as_ref() != Some(&terminal.dispatch_binding())
        {
            return Err(ExecutionError::OwnershipFenceMismatch);
        }
        let quarantine = self
            .quarantines
            .get(&record.operation.device_id)
            .ok_or(ExecutionError::InvalidTransition)?;
        if quarantine.operation_id != terminal.operation.operation_id
            || quarantine.device_generation != terminal.operation.device_generation
        {
            return Err(ExecutionError::OwnershipFenceMismatch);
        }

        let next = self.admission.reconcile_indeterminate_terminal(
            &terminal.operation.operation_id,
            terminal.terminal_state,
        )?;
        let record = self
            .operations
            .get_mut(&terminal.operation.operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        record.state = terminal.terminal_state;
        record.indeterminate_reason = None;
        record.reconciliation_status = Some(ReconciliationStatus::AutoResolved);
        let receipt = Self::receipt_for(record, terminal.terminal_state, terminal.evidence, now_ms);
        record.receipt = Some(receipt.clone());
        record.recoverable_result = None;
        let dispatch_binding = record
            .dispatch_binding
            .clone()
            .ok_or(ExecutionError::InvalidTransition)?;
        self.quarantines.remove(&record.operation.device_id);
        self.auto_resolutions.push(AutoResolutionRecord {
            operation: record.operation.clone(),
            capability: record.capability,
            terminal_state: terminal.terminal_state,
            evidence: terminal.evidence,
            dispatch_binding,
            resolved_at_ms: now_ms,
        });
        if self.auto_resolutions.len() > MAX_AUTO_RESOLUTION_RECORDS {
            let excess = self.auto_resolutions.len() - MAX_AUTO_RESOLUTION_RECORDS;
            self.auto_resolutions.drain(..excess);
        }
        self.activate_next(&next);
        Ok((next, receipt))
    }

    pub fn resolve_indeterminate(
        &mut self,
        operation_id: &str,
        resolver: OperationOwner,
        decision: IndeterminateResolution,
        evidence: impl Into<String>,
        now_ms: u64,
    ) -> Result<(CompletionDecision, ExecutionReceipt), ExecutionError> {
        let evidence = evidence.into();
        if evidence.trim().is_empty() || evidence.len() > MAX_RESOLUTION_EVIDENCE_BYTES {
            return Err(ExecutionError::InvalidOperation);
        }
        let record = self
            .operations
            .get(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if record.state != HubOperationState::Indeterminate {
            return Err(ExecutionError::InvalidTransition);
        }
        let quarantine = self
            .quarantines
            .get(&record.operation.device_id)
            .ok_or(ExecutionError::InvalidTransition)?;
        if quarantine.operation_id != operation_id
            || quarantine.device_generation != record.operation.device_generation
        {
            return Err(ExecutionError::InvalidTransition);
        }

        if decision == IndeterminateResolution::ConfirmedEffectAppliedUncommitted
            && !matches!(
                record.capability,
                DeviceCapability::TypeText | DeviceCapability::BrowserType
            )
        {
            return Err(ExecutionError::InvalidTransition);
        }

        let next = self
            .admission
            .resolve_indeterminate(operation_id, decision.clone())?;
        let terminal = match decision {
            IndeterminateResolution::ConfirmedCompleted
            | IndeterminateResolution::ConfirmedEffectAppliedUncommitted => {
                HubOperationState::Completed
            }
            IndeterminateResolution::ConfirmedNotExecuted => HubOperationState::Cancelled,
        };
        let record = self
            .operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        record.state = terminal;
        record.indeterminate_reason = None;
        record.reconciliation_status = None;
        let receipt = Self::receipt_for(
            record,
            terminal,
            ExecutionEvidence::OperatorResolution,
            now_ms,
        );
        record.receipt = Some(receipt.clone());
        self.quarantines.remove(&record.operation.device_id);
        self.resolutions.push(ResolutionRecord {
            operation_id: operation_id.to_owned(),
            device_id: record.operation.device_id.clone(),
            device_generation: record.operation.device_generation,
            resolver,
            decision,
            evidence,
            resolved_at_ms: now_ms,
        });
        self.activate_next(&next);
        Ok((next, receipt))
    }

    /// Retire a permanently unknowable, policy-eligible indeterminate operation
    /// without asserting a synthetic execution outcome. Offline maintenance keeps
    /// its historical `retired` disposition and local-maintenance authority.
    pub fn retire_indeterminate(
        &mut self,
        operation_id: &str,
        authority: RetirementAuthority,
        requested_policy: RetirementPolicy,
        reason: impl Into<String>,
        authorized_device_generation: u64,
        now_ms: u64,
    ) -> Result<(CompletionDecision, RetirementRecord), ExecutionError> {
        if authority != RetirementAuthority::LocalMaintenanceOperator {
            return Err(ExecutionError::InvalidTransition);
        }
        self.retire_indeterminate_with_disposition(
            operation_id,
            RetirementTransition {
                disposition: RetirementDisposition::Retired,
                authority,
                requested_policy,
                reason: reason.into(),
                authorized_device_generation,
                now_ms,
            },
        )
    }

    /// Accept the currently observed desktop as a continuation point without
    /// changing the historical `Indeterminate` outcome. This path is deliberately
    /// distinct from terminal resolution and requires local-user-presence authority.
    pub fn accept_current_state(
        &mut self,
        operation_id: &str,
        requested_policy: RetirementPolicy,
        reason: impl Into<String>,
        authorized_device_generation: u64,
        now_ms: u64,
    ) -> Result<(CompletionDecision, RetirementRecord), ExecutionError> {
        self.retire_indeterminate_with_disposition(
            operation_id,
            RetirementTransition {
                disposition: RetirementDisposition::CurrentStateAccepted,
                authority: RetirementAuthority::LocalUserPresence,
                requested_policy,
                reason: reason.into(),
                authorized_device_generation,
                now_ms,
            },
        )
    }

    fn retire_indeterminate_with_disposition(
        &mut self,
        operation_id: &str,
        transition: RetirementTransition,
    ) -> Result<(CompletionDecision, RetirementRecord), ExecutionError> {
        let RetirementTransition {
            disposition,
            authority,
            requested_policy,
            reason,
            authorized_device_generation,
            now_ms,
        } = transition;
        if reason.trim().is_empty() || reason.len() > MAX_RETIREMENT_REASON_BYTES {
            return Err(ExecutionError::InvalidOperation);
        }
        if self
            .retirements
            .iter()
            .any(|retirement| retirement.operation.operation_id == operation_id)
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let record = self
            .operations
            .get(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if record.state != HubOperationState::Indeterminate
            || record.dispatched_at_ms.is_none()
            || record.receipt.is_some()
            || record.recoverable_result.is_some()
            || authorized_device_generation <= record.operation.device_generation
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let prior_reconciliation_status = record
            .reconciliation_status
            .unwrap_or(ReconciliationStatus::OperatorRequired);
        if !matches!(
            prior_reconciliation_status,
            ReconciliationStatus::OperatorRequired | ReconciliationStatus::UnrecoverableEvidenceGap
        ) {
            return Err(ExecutionError::InvalidTransition);
        }
        let policy = match disposition {
            RetirementDisposition::Retired => {
                offline_retirement_policy_for_capability(record.capability)
            }
            RetirementDisposition::CurrentStateAccepted => {
                current_state_acceptance_policy_for_capability(record.capability)
            }
        }
        .ok_or(ExecutionError::InvalidTransition)?;
        if policy != requested_policy {
            return Err(ExecutionError::InvalidTransition);
        }
        let indeterminate_reason = record
            .indeterminate_reason
            .ok_or(ExecutionError::InvalidTransition)?;
        let quarantine = self
            .quarantines
            .get(&record.operation.device_id)
            .ok_or(ExecutionError::InvalidTransition)?;
        if quarantine.operation_id != operation_id
            || quarantine.device_generation != record.operation.device_generation
            || quarantine.reason != indeterminate_reason
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let retirement = RetirementRecord {
            operation: record.operation.clone(),
            capability: record.capability,
            outcome: RetirementOutcome::Unknown,
            indeterminate_reason,
            prior_reconciliation_status,
            policy,
            disposition,
            authority,
            reason,
            authorized_device_generation,
            retired_at_ms: now_ms,
            replayed: false,
        };
        if !retirement.is_valid() {
            return Err(ExecutionError::InvalidTransition);
        }

        let requires_mutation_barrier = disposition == RetirementDisposition::CurrentStateAccepted
            && policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1;
        let next = if requires_mutation_barrier {
            if self
                .mutation_resume_barriers
                .contains_key(&retirement.operation.device_id)
            {
                return Err(ExecutionError::InvalidTransition);
            }
            let cancelled = self
                .admission
                .retire_indeterminate_and_cancel_queued(operation_id)?;
            for queued in cancelled {
                let record = self
                    .operations
                    .get_mut(&queued.operation_id)
                    .ok_or(ExecutionError::InvalidTransition)?;
                if record.state != HubOperationState::Queued {
                    return Err(ExecutionError::InvalidTransition);
                }
                record.state = HubOperationState::Cancelled;
                record.receipt = Some(Self::receipt_for(
                    record,
                    HubOperationState::Cancelled,
                    ExecutionEvidence::CancelledBeforeDispatch,
                    now_ms,
                ));
            }
            self.mutation_resume_barriers.insert(
                retirement.operation.device_id.clone(),
                MutationResumeBarrier {
                    device_id: retirement.operation.device_id.clone(),
                    source_operation_id: retirement.operation.operation_id.clone(),
                    source_device_generation: retirement.operation.device_generation,
                    accepted_generation: authorized_device_generation,
                    policy,
                    created_at_ms: now_ms,
                },
            );
            CompletionDecision::Idle
        } else {
            self.admission.retire_indeterminate(operation_id)?
        };
        self.quarantines.remove(&retirement.operation.device_id);
        self.retirements.push(retirement.clone());
        self.rotate_retirement_history()?;
        self.activate_next(&next);
        Ok((next, retirement))
    }

    pub fn mutation_resume_barrier(&self, device_id: &str) -> Option<&MutationResumeBarrier> {
        self.mutation_resume_barriers.get(device_id)
    }

    pub fn mutation_resume_records(&self) -> &[MutationResumeRecord] {
        &self.mutation_resumes
    }

    pub fn resume_mutations(
        &mut self,
        device_id: &str,
        source_operation_id: &str,
        authority: RetirementAuthority,
        authorized_device_generation: u64,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<MutationResumeRecord, ExecutionError> {
        let reason = reason.into();
        if authority != RetirementAuthority::LocalUserPresence
            || reason.trim().is_empty()
            || reason.len() > MAX_RETIREMENT_REASON_BYTES
        {
            return Err(ExecutionError::InvalidOperation);
        }
        let barrier = self
            .mutation_resume_barriers
            .get(device_id)
            .cloned()
            .ok_or(ExecutionError::InvalidTransition)?;
        if barrier.source_operation_id != source_operation_id
            || authorized_device_generation <= barrier.accepted_generation
        {
            return Err(ExecutionError::InvalidTransition);
        }
        let record = MutationResumeRecord {
            device_id: barrier.device_id.clone(),
            source_operation_id: barrier.source_operation_id.clone(),
            accepted_generation: barrier.accepted_generation,
            resumed_generation: authorized_device_generation,
            policy: barrier.policy,
            authority,
            reason,
            resumed_at_ms: now_ms,
        };
        if !record.is_valid() || self.mutation_resumes.len() >= MAX_RETIREMENT_RECORDS {
            return Err(ExecutionError::InvalidTransition);
        }
        self.mutation_resume_barriers.remove(device_id);
        self.mutation_resumes.push(record.clone());
        // Resume audit is retained/rotated in lockstep with the detailed
        // retirement record that proves how the barrier originated. Rotating it
        // independently can leave a still-retained PointerClick retirement with
        // neither an active barrier nor durable resume proof.
        Ok(record)
    }

    fn rotate_retirement_history(&mut self) -> Result<(), ExecutionError> {
        while self.retirements.len() > MAX_RETIREMENT_RECORDS {
            // An active post-recovery barrier is authority-bearing state. Its
            // source retirement must stay detailed until the Human has explicitly
            // resumed mutations. Other retirement details may rotate normally.
            let oldest_index = self
                .retirements
                .iter()
                .enumerate()
                .filter(|(_, retirement)| {
                    !self.mutation_resume_barriers.values().any(|barrier| {
                        barrier.source_operation_id == retirement.operation.operation_id
                    })
                })
                .min_by(|(_, left), (_, right)| {
                    left.retired_at_ms.cmp(&right.retired_at_ms).then_with(|| {
                        left.operation
                            .operation_id
                            .cmp(&right.operation.operation_id)
                    })
                })
                .map(|(index, _)| index)
                .ok_or(ExecutionError::InvalidTransition)?;
            let retired = self.retirements.remove(oldest_index);

            if retired.policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1 {
                // Once the active barrier is gone, a PointerClick retirement is
                // safe to compact only if the separate Human resume is durably
                // recorded. Rotate that audit record atomically with its source
                // retirement so every persisted checkpoint remains self-consistent.
                let resume_index = self
                    .mutation_resumes
                    .iter()
                    .position(|resume| {
                        resume.source_operation_id == retired.operation.operation_id
                            && resume.device_id == retired.operation.device_id
                            && resume.accepted_generation == retired.authorized_device_generation
                            && resume.policy == retired.policy
                    })
                    .ok_or(ExecutionError::InvalidTransition)?;
                self.mutation_resumes.remove(resume_index);
            }

            self.admission
                .compact_retired_indeterminate_detail(&retired.operation.operation_id)?;
            if self
                .operations
                .remove(&retired.operation.operation_id)
                .is_none()
            {
                return Err(ExecutionError::InvalidTransition);
            }
        }
        Ok(())
    }

    pub fn retirement_capacity_used(&self) -> usize {
        self.admission.retired_indeterminate_count()
    }

    pub const fn retirement_capacity_limit(&self) -> usize {
        MAX_RETIRED_OPERATION_TOMBSTONES
    }

    pub fn retirement_capacity(&self) -> RetirementCapacity {
        let used = self.retirement_capacity_used();
        let limit = self.retirement_capacity_limit();
        let status = if used >= limit {
            RetirementCapacityStatus::Exhausted
        } else if used.saturating_mul(100) >= limit.saturating_mul(90) {
            RetirementCapacityStatus::Critical
        } else if used.saturating_mul(100) >= limit.saturating_mul(75) {
            RetirementCapacityStatus::Warning
        } else {
            RetirementCapacityStatus::Normal
        };
        RetirementCapacity {
            used,
            limit,
            detailed_history_used: self.retirements.len(),
            detailed_history_limit: MAX_RETIREMENT_RECORDS,
            status,
        }
    }

    pub fn state(&self, operation_id: &str) -> Option<HubOperationState> {
        self.operations.get(operation_id).map(|record| record.state)
    }

    /// Returns true while this device still has work that has not reached a
    /// durable terminal or indeterminate state. Shutdown draining uses this to
    /// keep the Agent transport alive until already-admitted work either settles
    /// or the caller's bounded drain timeout expires.
    pub fn has_unsettled_work(&self, device_id: &str) -> bool {
        self.operations.values().any(|record| {
            record.operation.device_id == device_id
                && matches!(
                    record.state,
                    HubOperationState::Queued
                        | HubOperationState::ActiveNotDispatched
                        | HubOperationState::Dispatched
                        | HubOperationState::CancelRequested
                )
        })
    }

    pub fn owner(&self, operation_id: &str) -> Option<&OperationOwner> {
        self.operations
            .get(operation_id)
            .map(|record| &record.owner)
    }

    pub fn receipt(&self, operation_id: &str) -> Option<&ExecutionReceipt> {
        self.operations
            .get(operation_id)
            .and_then(|record| record.receipt.as_ref())
    }

    /// Attach bounded caller-recovery material to an already finalized operation.
    /// Process/shell may retain bounded output; other effectful capabilities retain only
    /// a payload-free terminal marker. Raw request/GUI/browser material is never accepted here.
    pub fn attach_recoverable_result(
        &mut self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
        result: RecoverableOperationResult,
    ) -> Result<(), ExecutionError> {
        let record = self.checked(operation_id, owner, device_generation)?;
        if record.receipt.is_none()
            || !result.is_valid_for(record.capability, record.state)
            || serde_json::to_vec(&result)
                .map_or(true, |bytes| bytes.len() > MAX_RECOVERY_ARCHIVE_BYTES)
            || record.recoverable_result.is_some()
        {
            return Err(ExecutionError::InvalidTransition);
        }
        self.operations
            .get_mut(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?
            .recoverable_result = Some(result);
        Ok(())
    }

    /// Exact-owner read-only recovery lookup. Wrong-owner and unknown IDs are
    /// intentionally indistinguishable.
    pub fn recovery_for_owner(
        &self,
        operation_id: &str,
        owner: &OperationOwner,
    ) -> Result<OperationRecoverySnapshot, ExecutionError> {
        if let Some(record) = self
            .operations
            .get(operation_id)
            .filter(|record| &record.owner == owner)
        {
            return Ok(OperationRecoverySnapshot {
                operation: record.operation.clone(),
                capability: record.capability,
                state: record.state,
                indeterminate_reason: record.indeterminate_reason,
                receipt: record.receipt.clone(),
                result: record.recoverable_result.clone(),
            });
        }
        let archived = self
            .recovery_archive
            .get(operation_id)
            .filter(|record| &record.owner == owner)
            .ok_or(ExecutionError::UnknownOperation)?;
        Ok(OperationRecoverySnapshot {
            operation: archived.operation.clone(),
            capability: archived.capability,
            state: archived.state,
            indeterminate_reason: None,
            receipt: Some(archived.receipt.clone()),
            result: Some(archived.result.clone()),
        })
    }

    pub fn quarantine(&self, device_id: &str) -> Option<&DesktopQuarantine> {
        self.quarantines.get(device_id)
    }

    /// Return bounded durable audit metadata for unresolved quarantines without
    /// exposing owner identity or any raw operation payload. The controller was
    /// already restored through invariant validation; this accessor still
    /// rechecks the quarantine/operation correlation and fails closed if it ever
    /// diverges.
    pub fn quarantine_inspections(
        &self,
    ) -> Result<Vec<QuarantineInspectionSnapshot>, ExecutionError> {
        let mut quarantines: Vec<_> = self.quarantines.values().collect();
        quarantines.sort_by(|left, right| left.device_id.cmp(&right.device_id));
        quarantines
            .into_iter()
            .map(|quarantine| {
                let record = self
                    .operations
                    .get(&quarantine.operation_id)
                    .ok_or(ExecutionError::InvalidSnapshot)?;
                if record.state != HubOperationState::Indeterminate
                    || record.operation.device_id != quarantine.device_id
                    || record.operation.device_generation != quarantine.device_generation
                    || record.owner != quarantine.owner
                    || record.indeterminate_reason != Some(quarantine.reason)
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                Ok(QuarantineInspectionSnapshot {
                    operation: record.operation.clone(),
                    capability: record.capability,
                    audit: record.audit.clone(),
                    request_fingerprint: record.request_fingerprint.clone(),
                    evidence_envelope: record.evidence_envelope.clone(),
                    recovery_target: record.recovery_target.clone(),
                    semantic_constraint: record.semantic_constraint.clone(),
                    prepared_at_ms: record.prepared_at_ms,
                    dispatched_at_ms: record.dispatched_at_ms,
                    indeterminate_at_ms: quarantine.since_ms,
                    indeterminate_reason: quarantine.reason,
                    evidence: record.receipt.as_ref().map(|receipt| receipt.evidence),
                    reconciliation_status: record
                        .reconciliation_status
                        .unwrap_or(ReconciliationStatus::OperatorRequired),
                    dispatch_binding_present: record.dispatch_binding.is_some(),
                })
            })
            .collect()
    }

    pub fn resolutions(&self) -> &[ResolutionRecord] {
        &self.resolutions
    }

    pub fn auto_resolutions(&self) -> &[AutoResolutionRecord] {
        &self.auto_resolutions
    }

    pub fn retirements(&self) -> &[RetirementRecord] {
        &self.retirements
    }

    pub fn prune_terminal_before_generation(
        &mut self,
        device_id: &str,
        current_generation: u64,
    ) -> Result<usize, ExecutionError> {
        // Mirror the admission-controller precondition before mutating the
        // recovery archive, so the later admission prune cannot leave a
        // half-applied archive transition.
        if device_id.trim().is_empty() || current_generation == 0 {
            return Err(ExecutionError::InvalidOperation);
        }
        let to_archive: Vec<_> = self
            .operations
            .values()
            .filter(|record| {
                record.operation.device_id == device_id
                    && record.operation.device_generation < current_generation
                    && matches!(
                        record.state,
                        HubOperationState::Completed
                            | HubOperationState::Failed
                            | HubOperationState::Cancelled
                    )
                    && record.recoverable_result.is_some()
            })
            .map(|record| {
                let receipt = record
                    .receipt
                    .clone()
                    .ok_or(ExecutionError::InvalidTransition)?;
                let result = record
                    .recoverable_result
                    .clone()
                    .ok_or(ExecutionError::InvalidTransition)?;
                Ok(ArchivedOperationRecovery {
                    operation: record.operation.clone(),
                    owner: record.owner.clone(),
                    capability: record.capability,
                    state: record.state,
                    receipt,
                    result,
                    semantic_constraint: record.semantic_constraint.clone(),
                })
            })
            .collect::<Result<_, ExecutionError>>()?;
        for archived in to_archive {
            if !archived.is_valid() {
                return Err(ExecutionError::InvalidTransition);
            }
            self.recovery_archive
                .insert(archived.operation.operation_id.clone(), archived);
        }
        self.bound_recovery_archive();

        let removed = self
            .admission
            .prune_terminal_before_generation(device_id, current_generation)?;
        self.operations.retain(|_, record| {
            !(record.operation.device_id == device_id
                && record.operation.device_generation < current_generation
                && matches!(
                    record.state,
                    HubOperationState::Completed
                        | HubOperationState::Failed
                        | HubOperationState::Cancelled
                ))
        });
        // Resolution audit is intentionally retained even after replay
        // tombstones are compacted; unresolved ambiguity is never pruned.
        Ok(removed)
    }

    fn recovery_archive_encoded_bytes(&self) -> usize {
        self.recovery_archive
            .values()
            .map(ArchivedOperationRecovery::encoded_len)
            .fold(0usize, usize::saturating_add)
    }

    fn bound_recovery_archive(&mut self) {
        while self.recovery_archive.len() > MAX_RECOVERY_ARCHIVE_ENTRIES
            || self.recovery_archive_encoded_bytes() > MAX_RECOVERY_ARCHIVE_BYTES
        {
            let oldest = self
                .recovery_archive
                .values()
                .min_by(|left, right| {
                    left.receipt
                        .finalized_at_ms
                        .cmp(&right.receipt.finalized_at_ms)
                        .then_with(|| {
                            left.operation
                                .operation_id
                                .cmp(&right.operation.operation_id)
                        })
                })
                .map(|record| record.operation.operation_id.clone());
            let Some(operation_id) = oldest else {
                break;
            };
            self.recovery_archive.remove(&operation_id);
        }
    }

    pub fn snapshot_for_restart(&self) -> AuthoritativeSafetySnapshot {
        let admission = self.admission.snapshot_for_restart();
        let mut operations = Vec::with_capacity(self.operations.len());
        let mut quarantines = self.quarantines.clone();
        for record in self.operations.values() {
            let mut state = record.state;
            let mut reason = record.indeterminate_reason;
            let mut receipt = record.receipt.clone();
            let mut recoverable_result = record.recoverable_result.clone();
            match record.state {
                HubOperationState::Queued | HubOperationState::ActiveNotDispatched => {
                    state = HubOperationState::Cancelled;
                    receipt = Some(Self::receipt_for(
                        record,
                        HubOperationState::Cancelled,
                        ExecutionEvidence::CancelledBeforeDispatch,
                        record.prepared_at_ms,
                    ));
                    recoverable_result = None;
                }
                HubOperationState::Dispatched | HubOperationState::CancelRequested
                    if record.execution_lane == OperationExecutionLane::RecoveryEvidenceRead =>
                {
                    state = HubOperationState::Failed;
                    reason = None;
                    receipt = Some(Self::receipt_for(
                        record,
                        HubOperationState::Failed,
                        ExecutionEvidence::RecoveryReadInterrupted,
                        record.dispatched_at_ms.unwrap_or(record.prepared_at_ms),
                    ));
                    recoverable_result = None;
                }
                HubOperationState::Dispatched | HubOperationState::CancelRequested => {
                    state = HubOperationState::Indeterminate;
                    reason = Some(IndeterminateReason::HubRestartAfterDispatch);
                    receipt = None;
                    recoverable_result = None;
                    quarantines.insert(
                        record.operation.device_id.clone(),
                        DesktopQuarantine {
                            device_id: record.operation.device_id.clone(),
                            operation_id: record.operation.operation_id.clone(),
                            device_generation: record.operation.device_generation,
                            owner: record.owner.clone(),
                            reason: IndeterminateReason::HubRestartAfterDispatch,
                            since_ms: record.dispatched_at_ms.unwrap_or(record.prepared_at_ms),
                        },
                    );
                }
                _ => {}
            }
            operations.push(SafetyOperationSnapshot {
                operation: record.operation.clone(),
                owner: record.owner.clone(),
                capability: record.capability,
                execution_lane: record.execution_lane,
                state,
                prepared_at_ms: record.prepared_at_ms,
                dispatched_at_ms: record.dispatched_at_ms,
                indeterminate_reason: reason,
                receipt,
                recoverable_result,
                audit: record.audit.clone(),
                request_fingerprint: record.request_fingerprint.clone(),
                evidence_envelope: record.evidence_envelope.clone(),
                recovery_target_required: record.recovery_target_required,
                recovery_target: record.recovery_target.clone(),
                semantic_constraint: record.semantic_constraint.clone(),
                dispatch_binding: record.dispatch_binding.clone(),
                reconciliation_status: if state == HubOperationState::Indeterminate {
                    Some(record.reconciliation_status.unwrap_or_else(|| {
                        default_reconciliation_status(reason, record.dispatch_binding.as_ref())
                    }))
                } else {
                    record.reconciliation_status
                },
            });
        }
        operations.sort_by(|a, b| a.operation.operation_id.cmp(&b.operation.operation_id));
        let mut recoveries: Vec<_> = self.recovery_archive.values().cloned().collect();
        recoveries.sort_by(|a, b| a.operation.operation_id.cmp(&b.operation.operation_id));
        let mut quarantines: Vec<_> = quarantines.into_values().collect();
        quarantines.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let mut mutation_resume_barriers: Vec<_> =
            self.mutation_resume_barriers.values().cloned().collect();
        mutation_resume_barriers.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let mut mutation_resumes = self.mutation_resumes.clone();
        mutation_resumes.sort_by(|a, b| {
            a.resumed_at_ms
                .cmp(&b.resumed_at_ms)
                .then_with(|| a.source_operation_id.cmp(&b.source_operation_id))
        });
        AuthoritativeSafetySnapshot {
            schema_version: EXECUTION_SAFETY_SCHEMA_VERSION,
            admission,
            operations,
            recoveries,
            quarantines,
            resolutions: self.resolutions.clone(),
            auto_resolutions: self.auto_resolutions.clone(),
            retirements: self.retirements.clone(),
            mutation_resume_barriers,
            mutation_resumes,
        }
    }

    /// Capture restart state without silently upgrading the durable execution
    /// schema that the intended reader already proved it can consume.
    ///
    /// Offline maintenance uses this to preserve the writer contract of the
    /// authoritative input checkpoint. Schema v1 can represent the resolution
    /// ledger and terminal receipts, but it cannot represent v2 recoverable
    /// process/shell results or the recovery archive.
    pub(crate) fn snapshot_for_restart_compatible_with(
        &self,
        target_schema_version: u16,
    ) -> Result<AuthoritativeSafetySnapshot, ExecutionError> {
        let has_v4_state = !self.auto_resolutions.is_empty()
            || self.operations.values().any(|record| {
                record.dispatch_binding.is_some() || record.reconciliation_status.is_some()
            });
        let mut snapshot = self.snapshot_for_restart();
        let has_v5_state = !snapshot.retirements.is_empty()
            || !snapshot
                .admission
                .retired_indeterminate_operation_ids
                .is_empty()
            || !snapshot
                .admission
                .retired_indeterminate_tombstones
                .is_empty();
        let has_v14_recovery_target_state = snapshot
            .operations
            .iter()
            .any(|record| record.recovery_target_required || record.recovery_target.is_some());
        let has_v11_compacted_state =
            self.admission.retired_indeterminate_count() != self.retirements.len();
        let has_v12_semantic_constraint_state = snapshot
            .operations
            .iter()
            .any(|record| record.semantic_constraint.is_some())
            || snapshot
                .recoveries
                .iter()
                .any(|record| record.semantic_constraint.is_some());
        let has_v13_mutation_resume_state = !snapshot.mutation_resume_barriers.is_empty()
            || !snapshot.mutation_resumes.is_empty()
            || snapshot
                .retirements
                .iter()
                .any(|record| record.policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1)
            || snapshot.operations.iter().any(|record| {
                record
                    .request_fingerprint
                    .as_ref()
                    .is_some_and(|fingerprint| {
                        fingerprint.algorithm == POINTER_CLICK_FINGERPRINT_ALGORITHM
                    })
            });
        let has_v6_state = snapshot.resolutions.iter().any(|resolution| {
            resolution.decision == IndeterminateResolution::ConfirmedEffectAppliedUncommitted
        });
        let has_v7_state = snapshot
            .operations
            .iter()
            .any(|record| record.evidence_envelope.is_some());
        let has_v8_state = snapshot.operations.iter().any(|record| {
            record.execution_lane == OperationExecutionLane::RecoveryEvidenceRead
                || record.receipt.as_ref().is_some_and(|receipt| {
                    receipt.evidence == ExecutionEvidence::RecoveryReadInterrupted
                })
        });
        let has_v9_state = snapshot.operations.iter().any(|record| {
            matches!(
                record.recoverable_result,
                Some(RecoverableOperationResult::EffectfulStatus)
            )
        }) || snapshot
            .recoveries
            .iter()
            .any(|record| matches!(record.result, RecoverableOperationResult::EffectfulStatus));
        let has_v10_state = snapshot.retirements.iter().any(|record| {
            record.disposition == RetirementDisposition::CurrentStateAccepted
                || record.authority == RetirementAuthority::LocalUserPresence
        });
        let has_v15_hub_pre_enqueue_non_delivery_state =
            snapshot.operations.iter().any(|record| {
                record.receipt.as_ref().is_some_and(|receipt| {
                    matches!(
                        receipt.evidence,
                        ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                            | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
                    )
                })
            }) || snapshot.auto_resolutions.iter().any(|record| {
                matches!(
                    record.evidence,
                    ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                        | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
                )
            });
        if target_schema_version < PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION
            && has_v15_hub_pre_enqueue_non_delivery_state
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if target_schema_version < EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot
                .operations
                .iter()
                .any(|record| record.audit.operation_purpose.is_some())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        match target_schema_version {
            EXECUTION_SAFETY_SCHEMA_VERSION => Ok(snapshot),
            PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION => {
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version = PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION => {
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v14_recovery_target_state {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v14_recovery_target_state || has_v13_mutation_resume_state {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version =
                            SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state || has_v12_semantic_constraint_state {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.admission = self.admission.snapshot_for_restart_legacy_retired_ids();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version =
                            CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.admission = self.admission.snapshot_for_restart_legacy_retired_ids();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v9_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.admission = self.admission.snapshot_for_restart_legacy_retired_ids();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version =
                            RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.admission = self.admission.snapshot_for_restart_legacy_retired_ids();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v7_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.admission = self.admission.snapshot_for_restart_legacy_retired_ids();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version = PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v6_state
                    || has_v7_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.admission = self.admission.snapshot_for_restart_legacy_retired_ids();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version = RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v5_state
                    || has_v6_state
                    || has_v7_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.retirements.clear();
                snapshot
                    .admission
                    .retired_indeterminate_operation_ids
                    .clear();
                for record in &mut snapshot.operations {
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version =
                        RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v4_state
                    || has_v5_state
                    || has_v6_state
                    || has_v7_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || has_v11_compacted_state
                    || has_v12_semantic_constraint_state
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.auto_resolutions.clear();
                snapshot.retirements.clear();
                snapshot
                    .admission
                    .retired_indeterminate_operation_ids
                    .clear();
                for record in &mut snapshot.operations {
                    record.dispatch_binding = None;
                    record.reconciliation_status = None;
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version = AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v4_state
                    || has_v5_state
                    || has_v6_state
                    || has_v7_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || snapshot.operations.iter().any(|record| {
                        !record.audit.is_empty() || record.request_fingerprint.is_some()
                    })
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.auto_resolutions.clear();
                snapshot.retirements.clear();
                snapshot
                    .admission
                    .retired_indeterminate_operation_ids
                    .clear();
                for record in &mut snapshot.operations {
                    record.dispatch_binding = None;
                    record.reconciliation_status = None;
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                for archived in &mut snapshot.recoveries {
                    archived.receipt.schema_version = RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
                }
                snapshot.schema_version = RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION => {
                if has_v13_mutation_resume_state
                    || has_v4_state
                    || has_v5_state
                    || has_v6_state
                    || has_v7_state
                    || has_v8_state
                    || has_v9_state
                    || has_v10_state
                    || !snapshot.recoveries.is_empty()
                    || snapshot.operations.iter().any(|record| {
                        record.recoverable_result.is_some()
                            || !record.audit.is_empty()
                            || record.request_fingerprint.is_some()
                    })
                {
                    return Err(ExecutionError::InvalidSnapshot);
                }
                snapshot.auto_resolutions.clear();
                snapshot.retirements.clear();
                snapshot
                    .admission
                    .retired_indeterminate_operation_ids
                    .clear();
                for record in &mut snapshot.operations {
                    record.dispatch_binding = None;
                    record.reconciliation_status = None;
                    if let Some(receipt) = &mut record.receipt {
                        receipt.schema_version = LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION;
                    }
                }
                snapshot.schema_version = LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION;
                Ok(snapshot)
            }
            _ => Err(ExecutionError::InvalidSnapshot),
        }
    }

    pub fn restore_after_restart(
        limits: AdmissionLimits,
        snapshot: AuthoritativeSafetySnapshot,
    ) -> Result<Self, ExecutionError> {
        if !matches!(
            snapshot.schema_version,
            LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION
                | RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION
                | AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION
                | RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION
                | RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION
                | PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION
                | EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION
                | RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION
                | EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION
                | CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION
                | REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION
                | SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION
                | MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION
                | RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION
                | PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION
                | EXECUTION_SAFETY_SCHEMA_VERSION
        ) {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot
                .operations
                .iter()
                .any(|record| record.audit.operation_purpose.is_some())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot
                .operations
                .iter()
                .any(|record| !record.audit.is_empty() || record.request_fingerprint.is_some())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION
            && (snapshot.operations.iter().any(|record| {
                record.dispatch_binding.is_some() || record.reconciliation_status.is_some()
            }) || !snapshot.auto_resolutions.is_empty())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION
            && (!snapshot.retirements.is_empty()
                || !snapshot
                    .admission
                    .retired_indeterminate_operation_ids
                    .is_empty())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION
            && !snapshot
                .admission
                .retired_indeterminate_tombstones
                .is_empty()
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version >= REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION
            && !snapshot
                .admission
                .retired_indeterminate_operation_ids
                .is_empty()
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION
            && (snapshot
                .operations
                .iter()
                .any(|record| record.semantic_constraint.is_some())
                || snapshot
                    .recoveries
                    .iter()
                    .any(|record| record.semantic_constraint.is_some()))
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot
                .operations
                .iter()
                .any(|record| record.recovery_target_required || record.recovery_target.is_some())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION
            && (snapshot.operations.iter().any(|record| {
                record.receipt.as_ref().is_some_and(|receipt| {
                    matches!(
                        receipt.evidence,
                        ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                            | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
                    )
                })
            }) || snapshot.auto_resolutions.iter().any(|record| {
                matches!(
                    record.evidence,
                    ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                        | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
                )
            }))
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION
            && (!snapshot.mutation_resume_barriers.is_empty()
                || !snapshot.mutation_resumes.is_empty()
                || snapshot.retirements.iter().any(|record| {
                    record.policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1
                })
                || snapshot.operations.iter().any(|record| {
                    record
                        .request_fingerprint
                        .as_ref()
                        .is_some_and(|fingerprint| {
                            fingerprint.algorithm == POINTER_CLICK_FINGERPRINT_ALGORITHM
                        })
                }))
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot.resolutions.iter().any(|resolution| {
                resolution.decision == IndeterminateResolution::ConfirmedEffectAppliedUncommitted
            })
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot
                .operations
                .iter()
                .any(|record| record.evidence_envelope.is_some())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot.operations.iter().any(|record| {
                record.execution_lane == OperationExecutionLane::RecoveryEvidenceRead
                    || record.receipt.as_ref().is_some_and(|receipt| {
                        receipt.evidence == ExecutionEvidence::RecoveryReadInterrupted
                    })
            })
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION
            && snapshot.retirements.iter().any(|record| {
                record.disposition == RetirementDisposition::CurrentStateAccepted
                    || record.authority == RetirementAuthority::LocalUserPresence
            })
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version < EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION
            && (snapshot.operations.iter().any(|record| {
                matches!(
                    record.recoverable_result,
                    Some(RecoverableOperationResult::EffectfulStatus)
                )
            }) || snapshot
                .recoveries
                .iter()
                .any(|record| matches!(record.result, RecoverableOperationResult::EffectfulStatus)))
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.schema_version == LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION
            && (!snapshot.recoveries.is_empty()
                || snapshot
                    .operations
                    .iter()
                    .any(|record| record.recoverable_result.is_some()))
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        let snapshot_schema_version = snapshot.schema_version;
        let admission = HubAdmissionController::restore_after_restart(limits, snapshot.admission)?;
        let admission_retired_ids: std::collections::HashSet<_> =
            admission.retired_indeterminate_ids().cloned().collect();
        let mut operations = HashMap::new();
        for record in snapshot.operations {
            if !matches!(
                record.state,
                HubOperationState::Completed
                    | HubOperationState::Failed
                    | HubOperationState::Cancelled
                    | HubOperationState::Indeterminate
            ) || operations.contains_key(&record.operation.operation_id)
                || record.recoverable_result.as_ref().is_some_and(|result| {
                    record.receipt.is_none()
                        || !result.is_valid_for(record.capability, record.state)
                })
                || (record.state == HubOperationState::Indeterminate
                    && record.recoverable_result.is_some())
                || record.audit.validate().is_err()
                || record
                    .request_fingerprint
                    .as_ref()
                    .is_some_and(|fingerprint| fingerprint.validate().is_err())
                || record
                    .evidence_envelope
                    .as_ref()
                    .is_some_and(|envelope| envelope.validate(record.capability).is_err())
                || (record.recovery_target_required && record.recovery_target.is_none())
                || (record.recovery_target.is_some() && !record.recovery_target_required)
                || record
                    .recovery_target
                    .as_ref()
                    .is_some_and(|target| target.validate(record.capability).is_err())
                || record
                    .semantic_constraint
                    .as_ref()
                    .is_some_and(|constraint| {
                        constraint
                            .validate_for_capability(record.capability)
                            .is_err()
                    })
                || record
                    .dispatch_binding
                    .as_ref()
                    .is_some_and(|binding| binding.validate().is_err())
                || !valid_reconciliation_state(
                    record.state,
                    record.reconciliation_status,
                    record.dispatch_binding.as_ref(),
                )
                || (record.execution_lane == OperationExecutionLane::RecoveryEvidenceRead
                    && (!record.capability.is_recovery_evidence_read_only()
                        || record.state == HubOperationState::Indeterminate
                        || record.dispatch_binding.is_some()
                        || record.reconciliation_status.is_some()))
                || record.receipt.as_ref().is_some_and(|receipt| {
                    (receipt.evidence == ExecutionEvidence::RecoveryReadInterrupted
                        && (record.execution_lane != OperationExecutionLane::RecoveryEvidenceRead
                            || record.state != HubOperationState::Failed))
                        || (matches!(
                            receipt.evidence,
                            ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                                | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
                        ) && (record.execution_lane != OperationExecutionLane::Normal
                            || record.state != HubOperationState::Cancelled
                            || record.reconciliation_status
                                != Some(ReconciliationStatus::AutoResolved)
                            || record.dispatch_binding.is_none()))
                })
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
            operations.insert(
                record.operation.operation_id.clone(),
                SafetyOperation {
                    operation: record.operation,
                    owner: record.owner,
                    capability: record.capability,
                    execution_lane: record.execution_lane,
                    state: record.state,
                    prepared_at_ms: record.prepared_at_ms,
                    dispatched_at_ms: record.dispatched_at_ms,
                    indeterminate_reason: record.indeterminate_reason,
                    receipt: record.receipt,
                    recoverable_result: record.recoverable_result,
                    audit: record.audit,
                    request_fingerprint: record.request_fingerprint,
                    evidence_envelope: record.evidence_envelope,
                    recovery_target_required: record.recovery_target_required,
                    recovery_target: record.recovery_target,
                    semantic_constraint: record.semantic_constraint,
                    dispatch_binding: record.dispatch_binding,
                    reconciliation_status: record.reconciliation_status,
                },
            );
        }
        let admission_snapshot = admission.snapshot_for_restart();
        if admission_snapshot.operations.len() != operations.len()
            || admission_snapshot.operations.iter().any(|admitted| {
                operations
                    .get(&admitted.operation.operation_id)
                    .is_none_or(|safe| {
                        safe.operation != admitted.operation || safe.state != admitted.state
                    })
            })
        {
            return Err(ExecutionError::InvalidSnapshot);
        }

        let mut recovery_archive = HashMap::new();
        for archived in snapshot.recoveries {
            if !archived.is_valid()
                || operations.contains_key(&archived.operation.operation_id)
                || recovery_archive
                    .insert(archived.operation.operation_id.clone(), archived)
                    .is_some()
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        let recovery_archive_bytes = recovery_archive
            .values()
            .map(ArchivedOperationRecovery::encoded_len)
            .fold(0usize, usize::saturating_add);
        if recovery_archive.len() > MAX_RECOVERY_ARCHIVE_ENTRIES
            || recovery_archive_bytes > MAX_RECOVERY_ARCHIVE_BYTES
        {
            return Err(ExecutionError::InvalidSnapshot);
        }

        let mut quarantines = HashMap::new();
        for quarantine in snapshot.quarantines {
            let Some(record) = operations.get(&quarantine.operation_id) else {
                return Err(ExecutionError::InvalidSnapshot);
            };
            if record.state != HubOperationState::Indeterminate
                || record.operation.device_id != quarantine.device_id
                || record.operation.device_generation != quarantine.device_generation
                || record.owner != quarantine.owner
                || quarantines
                    .insert(quarantine.device_id.clone(), quarantine)
                    .is_some()
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        let mut retirement_ids = std::collections::HashSet::new();
        for retirement in &snapshot.retirements {
            if !retirement.is_valid()
                || !retirement_ids.insert(retirement.operation.operation_id.clone())
                || snapshot
                    .resolutions
                    .iter()
                    .any(|resolution| resolution.operation_id == retirement.operation.operation_id)
                || snapshot.auto_resolutions.iter().any(|resolution| {
                    resolution.operation.operation_id == retirement.operation.operation_id
                })
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
            let Some(record) = operations.get(&retirement.operation.operation_id) else {
                return Err(ExecutionError::InvalidSnapshot);
            };
            if record.state != HubOperationState::Indeterminate
                || record.operation != retirement.operation
                || record.capability != retirement.capability
                || record.indeterminate_reason != Some(retirement.indeterminate_reason)
                || record
                    .reconciliation_status
                    .unwrap_or(ReconciliationStatus::OperatorRequired)
                    != retirement.prior_reconciliation_status
                || record.receipt.is_some()
                || record.recoverable_result.is_some()
                || quarantines
                    .values()
                    .any(|quarantine| quarantine.operation_id == retirement.operation.operation_id)
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        if !retirement_ids.is_subset(&admission_retired_ids)
            || (snapshot_schema_version < SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION
                && admission_retired_ids != retirement_ids)
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        for record in operations.values() {
            if record.state == HubOperationState::Indeterminate {
                let retired = admission_retired_ids.contains(&record.operation.operation_id);
                let matching_quarantine =
                    quarantines
                        .get(&record.operation.device_id)
                        .is_some_and(|quarantine| {
                            quarantine.operation_id == record.operation.operation_id
                                && quarantine.device_generation
                                    == record.operation.device_generation
                        });
                if retired == matching_quarantine {
                    return Err(ExecutionError::InvalidSnapshot);
                }
            }
        }
        if snapshot.retirements.len() > MAX_RETIREMENT_RECORDS {
            return Err(ExecutionError::InvalidSnapshot);
        }
        if snapshot.mutation_resumes.len() > MAX_RETIREMENT_RECORDS {
            return Err(ExecutionError::InvalidSnapshot);
        }
        let mut mutation_resume_barriers = HashMap::new();
        let mut barrier_sources = std::collections::HashSet::new();
        for barrier in snapshot.mutation_resume_barriers {
            let matching_retirement = snapshot.retirements.iter().find(|retirement| {
                retirement.operation.operation_id == barrier.source_operation_id
                    && retirement.operation.device_id == barrier.device_id
                    && retirement.operation.device_generation == barrier.source_device_generation
                    && retirement.authorized_device_generation == barrier.accepted_generation
                    && retirement.policy == barrier.policy
                    && retirement.disposition == RetirementDisposition::CurrentStateAccepted
                    && retirement.authority == RetirementAuthority::LocalUserPresence
            });
            if !barrier.is_valid()
                || matching_retirement.is_none()
                || quarantines.contains_key(&barrier.device_id)
                || !barrier_sources.insert(barrier.source_operation_id.clone())
                || mutation_resume_barriers
                    .insert(barrier.device_id.clone(), barrier)
                    .is_some()
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        let mut mutation_resume_sources = std::collections::HashSet::new();
        for resume in &snapshot.mutation_resumes {
            let matching_retirement = snapshot.retirements.iter().find(|retirement| {
                retirement.operation.operation_id == resume.source_operation_id
                    && retirement.operation.device_id == resume.device_id
                    && retirement.authorized_device_generation == resume.accepted_generation
                    && retirement.policy == resume.policy
                    && retirement.disposition == RetirementDisposition::CurrentStateAccepted
                    && retirement.authority == RetirementAuthority::LocalUserPresence
            });
            if !resume.is_valid()
                || matching_retirement.is_none()
                || !mutation_resume_sources.insert(resume.source_operation_id.clone())
                || barrier_sources.contains(&resume.source_operation_id)
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        for retirement in snapshot.retirements.iter().filter(|retirement| {
            retirement.policy == RetirementPolicy::AcknowledgedUnknownPointerClickV1
        }) {
            if !barrier_sources.contains(&retirement.operation.operation_id)
                && !mutation_resume_sources.contains(&retirement.operation.operation_id)
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        if snapshot.auto_resolutions.len() > MAX_AUTO_RESOLUTION_RECORDS
            || snapshot
                .auto_resolutions
                .iter()
                .any(|record| !record.is_valid())
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        let mut auto_resolution_ids = std::collections::HashSet::new();
        if snapshot
            .auto_resolutions
            .iter()
            .any(|record| !auto_resolution_ids.insert(record.operation.operation_id.as_str()))
        {
            return Err(ExecutionError::InvalidSnapshot);
        }
        for operation in operations.values().filter(|operation| {
            operation.reconciliation_status == Some(ReconciliationStatus::AutoResolved)
        }) {
            let Some(history) = snapshot
                .auto_resolutions
                .iter()
                .find(|history| history.operation.operation_id == operation.operation.operation_id)
            else {
                return Err(ExecutionError::InvalidSnapshot);
            };
            let Some(receipt) = operation.receipt.as_ref() else {
                return Err(ExecutionError::InvalidSnapshot);
            };
            if history.operation != operation.operation
                || history.capability != operation.capability
                || history.terminal_state != operation.state
                || history.evidence != receipt.evidence
                || operation.dispatch_binding.as_ref() != Some(&history.dispatch_binding)
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        for history in &snapshot.auto_resolutions {
            if let Some(operation) = operations.get(&history.operation.operation_id)
                && (operation.reconciliation_status != Some(ReconciliationStatus::AutoResolved)
                    || operation.operation != history.operation
                    || operation.capability != history.capability
                    || operation.state != history.terminal_state
                    || operation.receipt.as_ref().map(|receipt| receipt.evidence)
                        != Some(history.evidence)
                    || operation.dispatch_binding.as_ref() != Some(&history.dispatch_binding))
            {
                return Err(ExecutionError::InvalidSnapshot);
            }
        }
        Ok(Self {
            admission,
            operations,
            recovery_archive,
            quarantines,
            resolutions: snapshot.resolutions,
            auto_resolutions: snapshot.auto_resolutions,
            retirements: snapshot.retirements,
            mutation_resume_barriers,
            mutation_resumes: snapshot.mutation_resumes,
        })
    }

    fn checked(
        &self,
        operation_id: &str,
        owner: &OperationOwner,
        device_generation: u64,
    ) -> Result<&SafetyOperation, ExecutionError> {
        let record = self
            .operations
            .get(operation_id)
            .ok_or(ExecutionError::UnknownOperation)?;
        if &record.owner != owner || record.operation.device_generation != device_generation {
            return Err(ExecutionError::OwnershipFenceMismatch);
        }
        Ok(record)
    }

    fn receipt_for(
        record: &SafetyOperation,
        terminal_state: HubOperationState,
        evidence: ExecutionEvidence,
        now_ms: u64,
    ) -> ExecutionReceipt {
        ExecutionReceipt {
            schema_version: EXECUTION_SAFETY_SCHEMA_VERSION,
            operation: record.operation.clone(),
            owner: record.owner.clone(),
            capability: record.capability,
            terminal_state,
            evidence,
            finalized_at_ms: now_ms,
        }
    }

    fn activate_next(&mut self, next: &CompletionDecision) {
        if let CompletionDecision::StartNext(operation) = next {
            if let Some(record) = self.operations.get_mut(&operation.operation_id) {
                record.state = HubOperationState::ActiveNotDispatched;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn op(id: &str, generation: u64) -> OperationRef {
        OperationRef {
            device_id: "desktop-a".into(),
            device_generation: generation,
            operation_id: id.into(),
        }
    }

    fn alice() -> OperationOwner {
        OperationOwner::new("https://issuer", "alice").unwrap()
    }

    fn bob() -> OperationOwner {
        OperationOwner::new("https://issuer", "bob").unwrap()
    }

    fn controller() -> AuthoritativeOperationController {
        AuthoritativeOperationController::new(AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        })
        .unwrap()
    }

    #[test]
    fn owner_and_generation_fence_guard_dispatch_and_finalization() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-1", 7), alice(), DeviceCapability::Shell, 10)
            .unwrap();
        assert_eq!(
            ledger.mark_dispatched("op-1", &bob(), 7, 11),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        ledger.mark_dispatched("op-1", &alice(), 7, 11).unwrap();
        assert_eq!(
            ledger.finalize(
                "op-1",
                &alice(),
                6,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            ),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        let (_, receipt) = ledger
            .finalize(
                "op-1",
                &alice(),
                7,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            )
            .unwrap();
        assert_eq!(receipt.owner, alice());
        assert_eq!(receipt.operation.operation_id, "op-1");
    }

    #[test]
    fn bounded_process_result_is_owner_scoped_and_survives_restart() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-recover", 7),
                alice(),
                DeviceCapability::ExecuteProcess,
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-recover", &alice(), 7, 11)
            .unwrap();
        ledger
            .finalize(
                "op-recover",
                &alice(),
                7,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            )
            .unwrap();
        let output = ProcessOutput {
            exit_code: Some(0),
            stdout: "done\n".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            cancelled: false,
            duration_ms: 2,
        };
        ledger
            .attach_recoverable_result(
                "op-recover",
                &alice(),
                7,
                RecoverableOperationResult::Process {
                    output: output.clone(),
                },
            )
            .unwrap();

        assert_eq!(
            ledger.recovery_for_owner("op-recover", &bob()),
            Err(ExecutionError::UnknownOperation)
        );
        let recovered = ledger.recovery_for_owner("op-recover", &alice()).unwrap();
        assert_eq!(recovered.state, HubOperationState::Completed);
        assert_eq!(
            recovered.result,
            Some(RecoverableOperationResult::Process {
                output: output.clone()
            })
        );

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored
                .recovery_for_owner("op-recover", &alice())
                .unwrap()
                .result,
            Some(RecoverableOperationResult::Process { output })
        );
    }

    #[test]
    fn effectful_status_is_owner_scoped_payload_free_and_survives_pruning() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-effectful", 1),
                alice(),
                DeviceCapability::PointerClick,
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-effectful", &alice(), 1, 11)
            .unwrap();
        ledger
            .finalize(
                "op-effectful",
                &alice(),
                1,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            )
            .unwrap();
        ledger
            .attach_recoverable_result(
                "op-effectful",
                &alice(),
                1,
                RecoverableOperationResult::EffectfulStatus,
            )
            .unwrap();

        assert_eq!(
            ledger.recovery_for_owner("op-effectful", &bob()),
            Err(ExecutionError::UnknownOperation)
        );
        let recovered = ledger.recovery_for_owner("op-effectful", &alice()).unwrap();
        assert_eq!(recovered.state, HubOperationState::Completed);
        assert_eq!(
            recovered.result,
            Some(RecoverableOperationResult::EffectfulStatus)
        );
        assert!(matches!(
            ledger.snapshot_for_restart_compatible_with(
                RECOVERY_EVIDENCE_READ_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));

        assert_eq!(
            ledger
                .prune_terminal_before_generation("desktop-a", 2)
                .unwrap(),
            1
        );
        assert_eq!(ledger.state("op-effectful"), None);
        assert_eq!(
            ledger
                .recovery_for_owner("op-effectful", &alice())
                .unwrap()
                .result,
            Some(RecoverableOperationResult::EffectfulStatus)
        );
        assert_eq!(
            ledger.prepare(
                op("op-effectful", 2),
                alice(),
                DeviceCapability::PointerClick,
                20,
            ),
            Err(ExecutionError::OperationReplay)
        );

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        let serialized = serde_json::to_string(&snapshot).unwrap();
        assert!(serialized.contains("effectful_status"));
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored
                .recovery_for_owner("op-effectful", &alice())
                .unwrap()
                .result,
            Some(RecoverableOperationResult::EffectfulStatus)
        );
    }

    #[test]
    fn recoverable_result_survives_generation_pruning_and_remains_a_replay_tombstone() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-generation-recovery", 1),
                alice(),
                DeviceCapability::Shell,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-generation-recovery", &alice(), 1, 2)
            .unwrap();
        ledger
            .finalize(
                "op-generation-recovery",
                &alice(),
                1,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                3,
            )
            .unwrap();
        let output = ProcessOutput {
            exit_code: Some(0),
            stdout: "survives generation rollover\n".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            cancelled: false,
            duration_ms: 1,
        };
        ledger
            .attach_recoverable_result(
                "op-generation-recovery",
                &alice(),
                1,
                RecoverableOperationResult::Shell {
                    output: output.clone(),
                },
            )
            .unwrap();

        assert_eq!(
            ledger
                .prune_terminal_before_generation("desktop-a", 2)
                .unwrap(),
            1
        );
        assert_eq!(ledger.state("op-generation-recovery"), None);
        assert_eq!(
            ledger
                .recovery_for_owner("op-generation-recovery", &alice())
                .unwrap()
                .result,
            Some(RecoverableOperationResult::Shell {
                output: output.clone()
            })
        );
        assert_eq!(
            ledger.prepare(
                op("op-generation-recovery", 2),
                alice(),
                DeviceCapability::Shell,
                4,
            ),
            Err(ExecutionError::OperationReplay)
        );

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.recoveries.len(), 1);
        assert!(snapshot.operations.is_empty());
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored
                .recovery_for_owner("op-generation-recovery", &alice())
                .unwrap()
                .result,
            Some(RecoverableOperationResult::Shell { output })
        );
        assert_eq!(
            restored.recovery_for_owner("op-generation-recovery", &bob()),
            Err(ExecutionError::UnknownOperation)
        );
    }

    #[test]
    fn recovery_archive_is_bounded_by_count_and_encoded_bytes() {
        let mut ledger = controller();
        let stdout = "x".repeat(16 * 1024);
        let stderr = "y".repeat(16 * 1024);
        for index in 0..10_u64 {
            let operation_id = format!("op-bounded-{index:02}");
            ledger
                .prepare(
                    op(&operation_id, 1),
                    alice(),
                    DeviceCapability::ExecuteProcess,
                    index * 3 + 1,
                )
                .unwrap();
            ledger
                .mark_dispatched(&operation_id, &alice(), 1, index * 3 + 2)
                .unwrap();
            ledger
                .finalize(
                    &operation_id,
                    &alice(),
                    1,
                    HubOperationState::Completed,
                    ExecutionEvidence::VerifiedAgentResult,
                    index * 3 + 3,
                )
                .unwrap();
            ledger
                .attach_recoverable_result(
                    &operation_id,
                    &alice(),
                    1,
                    RecoverableOperationResult::Process {
                        output: ProcessOutput {
                            exit_code: Some(0),
                            stdout: stdout.clone(),
                            stderr: stderr.clone(),
                            stdout_truncated: true,
                            stderr_truncated: true,
                            timed_out: false,
                            cancelled: false,
                            duration_ms: 1,
                        },
                    },
                )
                .unwrap();
        }
        assert_eq!(
            ledger
                .prune_terminal_before_generation("desktop-a", 2)
                .unwrap(),
            10
        );
        assert!(ledger.recovery_archive.len() <= MAX_RECOVERY_ARCHIVE_ENTRIES);
        assert!(ledger.recovery_archive_encoded_bytes() <= MAX_RECOVERY_ARCHIVE_BYTES);
        assert!(ledger.recovery_for_owner("op-bounded-09", &alice()).is_ok());
        assert_eq!(
            ledger.recovery_for_owner("op-bounded-00", &alice()),
            Err(ExecutionError::UnknownOperation)
        );
        let snapshot = ledger.snapshot_for_restart();
        assert!(snapshot.recoveries.len() <= MAX_RECOVERY_ARCHIVE_ENTRIES);
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert!(restored.recovery_archive_encoded_bytes() <= MAX_RECOVERY_ARCHIVE_BYTES);
    }

    #[test]
    fn compatible_restart_snapshot_preserves_previous_schema_when_state_is_representable() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-legacy-compatible", 7),
                alice(),
                DeviceCapability::Shell,
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-legacy-compatible", &alice(), 7, 11)
            .unwrap();
        ledger
            .finalize(
                "op-legacy-compatible",
                &alice(),
                7,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            )
            .unwrap();

        let snapshot = ledger
            .snapshot_for_restart_compatible_with(LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION)
            .unwrap();
        assert_eq!(
            snapshot.schema_version,
            LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION
        );
        assert!(snapshot.recoveries.is_empty());
        assert!(
            snapshot
                .operations
                .iter()
                .all(|record| record.recoverable_result.is_none())
        );
        assert!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                snapshot,
            )
            .is_ok()
        );
    }

    #[test]
    fn compatible_restart_snapshot_refuses_previous_schema_when_v2_recovery_data_exists() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-v2-only", 7), alice(), DeviceCapability::Shell, 10)
            .unwrap();
        ledger
            .mark_dispatched("op-v2-only", &alice(), 7, 11)
            .unwrap();
        ledger
            .finalize(
                "op-v2-only",
                &alice(),
                7,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            )
            .unwrap();
        ledger
            .attach_recoverable_result(
                "op-v2-only",
                &alice(),
                7,
                RecoverableOperationResult::Shell {
                    output: ProcessOutput {
                        exit_code: Some(0),
                        stdout: "bounded result".into(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 1,
                    },
                },
            )
            .unwrap();

        assert!(matches!(
            ledger.snapshot_for_restart_compatible_with(LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn previous_safety_snapshot_without_result_remains_readable_but_cannot_smuggle_result() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-old", 7), alice(), DeviceCapability::Shell, 10)
            .unwrap();
        ledger.mark_dispatched("op-old", &alice(), 7, 11).unwrap();
        ledger
            .finalize(
                "op-old",
                &alice(),
                7,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                12,
            )
            .unwrap();
        let mut legacy = ledger.snapshot_for_restart();
        legacy.schema_version = LEGACY_EXECUTION_SAFETY_SCHEMA_VERSION;
        assert!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                legacy.clone(),
            )
            .is_ok()
        );

        let mut legacy_with_archive = legacy.clone();
        let receipt = legacy_with_archive.operations[0].receipt.clone().unwrap();
        legacy_with_archive
            .recoveries
            .push(ArchivedOperationRecovery {
                operation: receipt.operation.clone(),
                owner: receipt.owner.clone(),
                capability: receipt.capability,
                state: receipt.terminal_state,
                receipt,
                result: RecoverableOperationResult::Shell {
                    output: ProcessOutput {
                        exit_code: Some(0),
                        stdout: "smuggled archive".into(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 1,
                    },
                },
                semantic_constraint: None,
            });
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                legacy_with_archive,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));

        legacy.operations[0].recoverable_result = Some(RecoverableOperationResult::Shell {
            output: ProcessOutput {
                exit_code: Some(0),
                stdout: "smuggled".into(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                cancelled: false,
                duration_ms: 1,
            },
        });
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                legacy,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn indeterminate_quarantine_survives_restart_and_requires_exact_resolution() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-ambiguous", 4),
                alice(),
                DeviceCapability::PointerClick,
                100,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-ambiguous", &alice(), 4, 101)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-ambiguous",
                &alice(),
                4,
                IndeterminateReason::CancellationUnproven,
                102,
            )
            .unwrap();
        assert!(ledger.quarantine("desktop-a").is_some());
        assert!(matches!(
            ledger.prepare(op("op-bob", 5), bob(), DeviceCapability::Shell, 103),
            Err(ExecutionError::DeviceIndeterminate { .. })
        ));

        let snapshot = ledger.snapshot_for_restart();
        let mut restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert!(restored.quarantine("desktop-a").is_some());
        let (_, receipt) = restored
            .resolve_indeterminate(
                "op-ambiguous",
                bob(),
                IndeterminateResolution::ConfirmedCompleted,
                "operator visually verified the resulting desktop state",
                200,
            )
            .unwrap();
        assert_eq!(receipt.evidence, ExecutionEvidence::OperatorResolution);
        assert!(restored.quarantine("desktop-a").is_none());
        assert!(
            restored
                .prepare(op("op-bob", 5), bob(), DeviceCapability::Shell, 201)
                .is_ok()
        );
    }

    #[test]
    fn quarantine_inspection_is_privacy_bounded_and_stable_across_restart() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-audit", 4), alice(), DeviceCapability::Shell, 100)
            .unwrap();
        ledger
            .mark_dispatched("op-audit", &alice(), 4, 110)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-audit",
                &alice(),
                4,
                IndeterminateReason::ConnectionLost,
                120,
            )
            .unwrap();
        assert_eq!(
            ledger
                .prepare(
                    op("op-later-rejected", 5),
                    bob(),
                    DeviceCapability::Shell,
                    130,
                )
                .unwrap_err(),
            ExecutionError::DeviceIndeterminate {
                operation_id: "op-audit".into(),
            }
        );

        let before = ledger.quarantine_inspections().unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].operation.operation_id, "op-audit");
        assert_eq!(before[0].operation.device_id, "desktop-a");
        assert_eq!(before[0].operation.device_generation, 4);
        assert_eq!(before[0].capability, DeviceCapability::Shell);
        assert_eq!(before[0].prepared_at_ms, 100);
        assert_eq!(before[0].dispatched_at_ms, Some(110));
        assert_eq!(before[0].indeterminate_at_ms, 120);
        assert_eq!(
            before[0].indeterminate_reason,
            IndeterminateReason::ConnectionLost
        );
        assert_eq!(before[0].evidence, None);

        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            ledger.snapshot_for_restart(),
        )
        .unwrap();
        assert_eq!(restored.quarantine_inspections().unwrap(), before);
    }

    #[test]
    fn crash_after_dispatch_persists_unknown_effect_and_never_runnable_work() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-crash", 3),
                alice(),
                DeviceCapability::PointerDrag,
                10,
            )
            .unwrap();
        ledger.mark_dispatched("op-crash", &alice(), 3, 11).unwrap();
        let snapshot = ledger.snapshot_for_restart();
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored.state("op-crash"),
            Some(HubOperationState::Indeterminate)
        );
        let quarantine = restored.quarantine("desktop-a").unwrap();
        assert_eq!(quarantine.operation_id, "op-crash");
        assert_eq!(
            quarantine.reason,
            IndeterminateReason::HubRestartAfterDispatch
        );
    }
    #[test]
    fn quarantine_cancels_preexisting_queue_and_resolution_never_resumes_it() {
        let mut ledger = controller();
        assert!(matches!(
            ledger
                .prepare(op("op-live", 1), alice(), DeviceCapability::PointerDrag, 1)
                .unwrap(),
            AdmissionDecision::StartNow(_)
        ));
        assert!(matches!(
            ledger
                .prepare(op("op-queued", 1), alice(), DeviceCapability::Shell, 2)
                .unwrap(),
            AdmissionDecision::Queued { .. }
        ));
        ledger.mark_dispatched("op-live", &alice(), 1, 3).unwrap();
        ledger
            .mark_indeterminate(
                "op-live",
                &alice(),
                1,
                IndeterminateReason::ConnectionLost,
                4,
            )
            .unwrap();
        assert_eq!(
            ledger.state("op-queued"),
            Some(HubOperationState::Cancelled)
        );
        assert_eq!(
            ledger.receipt("op-queued").unwrap().evidence,
            ExecutionEvidence::CancelledBeforeDispatch
        );

        let (next, _) = ledger
            .resolve_indeterminate(
                "op-live",
                alice(),
                IndeterminateResolution::ConfirmedCompleted,
                "desktop state manually reconciled",
                5,
            )
            .unwrap();
        assert_eq!(next, CompletionDecision::Idle);
        assert_eq!(
            ledger.state("op-queued"),
            Some(HubOperationState::Cancelled)
        );
    }

    #[test]
    fn duplicate_finalization_and_nonterminal_finalization_are_rejected() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-finalize", 2), alice(), DeviceCapability::Shell, 1)
            .unwrap();
        assert_eq!(
            ledger.finalize(
                "op-finalize",
                &alice(),
                2,
                HubOperationState::Indeterminate,
                ExecutionEvidence::VerifiedAgentResult,
                2,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        ledger
            .mark_dispatched("op-finalize", &alice(), 2, 3)
            .unwrap();
        assert_eq!(
            ledger.finalize(
                "op-finalize",
                &alice(),
                2,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedRemoteError,
                4,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert_eq!(
            ledger.state("op-finalize"),
            Some(HubOperationState::Dispatched)
        );
        let (_, first) = ledger
            .finalize(
                "op-finalize",
                &alice(),
                2,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                4,
            )
            .unwrap();
        assert_eq!(
            ledger.finalize(
                "op-finalize",
                &alice(),
                2,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                5,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert_eq!(ledger.receipt("op-finalize"), Some(&first));
    }

    #[test]
    fn duplicate_or_late_ambiguity_signal_cannot_clear_or_replace_quarantine() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-ambiguous", 9),
                alice(),
                DeviceCapability::PointerClick,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-ambiguous", &alice(), 9, 2)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-ambiguous",
                &alice(),
                9,
                IndeterminateReason::CancellationUnproven,
                3,
            )
            .unwrap();
        let before = ledger.quarantine("desktop-a").cloned().unwrap();
        assert_eq!(
            ledger.mark_indeterminate(
                "op-ambiguous",
                &alice(),
                9,
                IndeterminateReason::ConnectionLost,
                4,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert_eq!(ledger.quarantine("desktop-a"), Some(&before));
    }

    #[test]
    fn crash_on_either_side_of_resolution_is_fail_closed_and_never_replays() {
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut ledger = AuthoritativeOperationController::new(limits).unwrap();
        ledger
            .prepare(
                op("op-resolve", 4),
                alice(),
                DeviceCapability::PointerClick,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-resolve", &alice(), 4, 2)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-resolve",
                &alice(),
                4,
                IndeterminateReason::ConnectionLost,
                3,
            )
            .unwrap();

        let before_resolution = ledger.snapshot_for_restart();
        let mut before =
            AuthoritativeOperationController::restore_after_restart(limits, before_resolution)
                .unwrap();
        assert_eq!(
            before.state("op-resolve"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(matches!(
            before.prepare(op("op-new", 5), alice(), DeviceCapability::Shell, 4),
            Err(ExecutionError::DeviceIndeterminate { .. })
        ));

        ledger
            .resolve_indeterminate(
                "op-resolve",
                alice(),
                IndeterminateResolution::ConfirmedNotExecuted,
                "operator proved the action did not occur",
                5,
            )
            .unwrap();
        let after_resolution = ledger.snapshot_for_restart();
        let mut after =
            AuthoritativeOperationController::restore_after_restart(limits, after_resolution)
                .unwrap();
        assert_eq!(
            after.state("op-resolve"),
            Some(HubOperationState::Cancelled)
        );
        assert!(after.quarantine("desktop-a").is_none());
        assert_eq!(
            after.prepare(op("op-resolve", 5), alice(), DeviceCapability::Shell, 6),
            Err(ExecutionError::OperationReplay)
        );
        assert!(
            after
                .prepare(op("op-new", 5), alice(), DeviceCapability::Shell, 6)
                .is_ok()
        );
    }

    #[test]
    fn pruning_for_new_generation_never_forgets_unresolved_ambiguity_or_resolution_audit() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-done", 1), alice(), DeviceCapability::Shell, 1)
            .unwrap();
        ledger.mark_dispatched("op-done", &alice(), 1, 2).unwrap();
        ledger
            .finalize(
                "op-done",
                &alice(),
                1,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                3,
            )
            .unwrap();
        ledger
            .prepare(
                op("op-ambiguous", 2),
                alice(),
                DeviceCapability::PointerClick,
                4,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-ambiguous", &alice(), 2, 5)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-ambiguous",
                &alice(),
                2,
                IndeterminateReason::ConnectionLost,
                6,
            )
            .unwrap();
        assert_eq!(
            ledger
                .prune_terminal_before_generation("desktop-a", 3)
                .unwrap(),
            1
        );
        assert_eq!(ledger.state("op-done"), None);
        assert_eq!(
            ledger.state("op-ambiguous"),
            Some(HubOperationState::Indeterminate)
        );

        ledger
            .resolve_indeterminate(
                "op-ambiguous",
                bob(),
                IndeterminateResolution::ConfirmedCompleted,
                "operator reconciled external state",
                7,
            )
            .unwrap();
        assert_eq!(ledger.resolutions().len(), 1);
        assert_eq!(
            ledger
                .prune_terminal_before_generation("desktop-a", 4)
                .unwrap(),
            1
        );
        assert_eq!(ledger.state("op-ambiguous"), None);
        assert_eq!(ledger.resolutions().len(), 1);
    }

    #[test]
    fn restore_rejects_divergent_admission_and_safety_ledgers() {
        let mut ledger = controller();
        ledger
            .prepare(op("op-snapshot", 1), alice(), DeviceCapability::Shell, 1)
            .unwrap();
        ledger
            .mark_dispatched("op-snapshot", &alice(), 1, 2)
            .unwrap();
        let mut snapshot = ledger.snapshot_for_restart();
        snapshot.admission.operations.clear();
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                snapshot,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn correlated_quarantine_survives_restart_without_persisting_raw_request() {
        use crate::v2_m0::ProcessEnvVar;

        let secret = b"0123456789abcdef0123456789abcdef";
        let rotated_secret = b"fedcba9876543210fedcba9876543210";
        let request = ShellRequest {
            command: "printf super-sensitive-command-marker".into(),
            cwd: "/private/sensitive-cwd".into(),
            env: vec![ProcessEnvVar {
                key: "SECRET_NAME".into(),
                value: "super-sensitive-env-marker".into(),
            }],
            timeout_ms: 1_000,
        };
        let fingerprint = fingerprint_shell_request(secret, &request).unwrap();
        let audit = OperationAuditMetadata {
            operation_purpose: Some(OperationPurposeV1::BuildValidation),
            workflow_id: Some("wf_release_42".into()),
            workflow_step_id: Some("step_verify".into()),
            client_correlation_id: Some("client_abc123".into()),
        };
        let mut ledger = controller();
        ledger
            .prepare_with_metadata(
                op("op-correlated", 7),
                alice(),
                DeviceCapability::Shell,
                OperationAdmissionMetadata {
                    audit: audit.clone(),
                    request_fingerprint: Some(fingerprint.clone()),
                    evidence_envelope: None,
                    recovery_target: None,
                    semantic_constraint: None,
                },
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-correlated", &alice(), 7, 11)
            .unwrap();
        ledger.mark_connection_lost("op-correlated", 12).unwrap();

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        assert!(
            ledger
                .snapshot_for_restart_compatible_with(PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION)
                .is_err()
        );
        let mut forged_old = snapshot.clone();
        forged_old.schema_version = PRE_ENQUEUE_EXECUTION_SAFETY_SCHEMA_VERSION;
        assert!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8
                },
                forged_old
            )
            .is_err()
        );
        let encoded = serde_json::to_string(&snapshot).unwrap();
        assert!(encoded.contains("build_validation"));
        assert!(encoded.contains("wf_release_42"));
        assert!(!encoded.contains("super-sensitive-command-marker"));
        assert!(!encoded.contains("/private/sensitive-cwd"));
        assert!(!encoded.contains("super-sensitive-env-marker"));

        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        let inspection = restored.quarantine_inspections().unwrap().remove(0);
        assert_eq!(inspection.audit, audit);
        assert_eq!(inspection.request_fingerprint.as_ref(), Some(&fingerprint));

        let same = fingerprint_shell_request(secret, &request).unwrap();
        assert_eq!(
            compare_request_fingerprint(Some(&fingerprint), Some(&same)),
            RequestFingerprintComparison::SameRequest
        );
        let mut changed_request = request.clone();
        changed_request.timeout_ms += 1;
        let changed = fingerprint_shell_request(secret, &changed_request).unwrap();
        assert_eq!(
            compare_request_fingerprint(Some(&fingerprint), Some(&changed)),
            RequestFingerprintComparison::DifferentRequest
        );
        let rotated = fingerprint_shell_request(rotated_secret, &request).unwrap();
        assert_eq!(
            compare_request_fingerprint(Some(&fingerprint), Some(&rotated)),
            RequestFingerprintComparison::Unavailable
        );
    }

    #[test]
    fn schema_v2_cannot_claim_v3_audit_or_fingerprint_state() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let request = ShellRequest {
            command: "echo bounded".into(),
            cwd: "/tmp".into(),
            env: vec![],
            timeout_ms: 1_000,
        };
        let fingerprint = fingerprint_shell_request(secret, &request).unwrap();
        let mut ledger = controller();
        ledger
            .prepare_with_metadata(
                op("op-v3-audit", 7),
                alice(),
                DeviceCapability::Shell,
                OperationAdmissionMetadata {
                    audit: OperationAuditMetadata {
                        operation_purpose: None,
                        workflow_id: Some("wf_v3".into()),
                        workflow_step_id: None,
                        client_correlation_id: None,
                    },
                    request_fingerprint: Some(fingerprint),
                    evidence_envelope: None,
                    recovery_target: None,
                    semantic_constraint: None,
                },
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-v3-audit", &alice(), 7, 11)
            .unwrap();
        ledger.mark_connection_lost("op-v3-audit", 12).unwrap();

        assert!(matches!(
            ledger.snapshot_for_restart_compatible_with(RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION),
            Err(ExecutionError::InvalidSnapshot)
        ));
        let mut forged_v2 = ledger.snapshot_for_restart();
        forged_v2.schema_version = RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION;
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                forged_v2,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn policy_eligible_unknown_scroll_can_retire_without_replay_or_synthetic_outcome() {
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut ledger = AuthoritativeOperationController::new(limits).unwrap();
        ledger
            .prepare(
                op("op-retire-scroll", 4),
                alice(),
                DeviceCapability::Scroll,
                100,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-retire-scroll", &alice(), 4, 110)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-retire-scroll",
                &alice(),
                4,
                IndeterminateReason::BackendOutcomeUnproven,
                120,
            )
            .unwrap();

        let (_next, retirement) = ledger
            .retire_indeterminate(
                "op-retire-scroll",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "legacy transient UI outcome permanently unknowable",
                5,
                130,
            )
            .unwrap();
        assert_eq!(retirement.outcome, RetirementOutcome::Unknown);
        assert_eq!(
            retirement.policy,
            RetirementPolicy::TransientUiInteractionV1
        );
        assert_eq!(retirement.authorized_device_generation, 5);
        assert!(!retirement.replayed);
        assert_eq!(
            ledger.state("op-retire-scroll"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(ledger.receipt("op-retire-scroll").is_none());
        assert!(ledger.quarantine("desktop-a").is_none());
        assert_eq!(ledger.retirements(), &[retirement.clone()]);

        assert_eq!(
            ledger.resolve_indeterminate(
                "op-retire-scroll",
                bob(),
                IndeterminateResolution::ConfirmedCompleted,
                "must not synthesize completion after retirement",
                140,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert_eq!(
            ledger.retire_indeterminate(
                "op-retire-scroll",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "duplicate",
                6,
                141,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert_eq!(
            ledger.prepare(
                op("op-retire-scroll", 5),
                alice(),
                DeviceCapability::Scroll,
                150,
            ),
            Err(ExecutionError::OperationReplay)
        );
        assert!(
            ledger
                .prepare(
                    op("op-fresh-after-retirement", 5),
                    alice(),
                    DeviceCapability::Scroll,
                    150,
                )
                .is_ok()
        );

        let snapshot = ledger.snapshot_for_restart();
        let mut restored =
            AuthoritativeOperationController::restore_after_restart(limits, snapshot).unwrap();
        assert_eq!(
            restored.state("op-retire-scroll"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(restored.quarantine("desktop-a").is_none());
        assert_eq!(restored.retirements().len(), 1);
        assert_eq!(
            restored
                .prune_terminal_before_generation("desktop-a", 100)
                .unwrap(),
            1
        );
        assert_eq!(
            restored.state("op-retire-scroll"),
            Some(HubOperationState::Indeterminate)
        );
    }

    #[test]
    fn current_state_acceptance_preserves_indeterminate_tombstone_and_requires_v10() {
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut ledger = AuthoritativeOperationController::new(limits).unwrap();
        ledger
            .prepare(
                op("op-current-state-scroll", 4),
                alice(),
                DeviceCapability::Scroll,
                100,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-current-state-scroll", &alice(), 4, 110)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-current-state-scroll",
                &alice(),
                4,
                IndeterminateReason::BackendOutcomeUnproven,
                120,
            )
            .unwrap();

        let (_next, retirement) = ledger
            .accept_current_state(
                "op-current-state-scroll",
                RetirementPolicy::TransientUiInteractionV1,
                "local human explicitly accepted the current screen as the continuation point",
                5,
                130,
            )
            .unwrap();
        assert_eq!(retirement.outcome, RetirementOutcome::Unknown);
        assert_eq!(
            retirement.disposition,
            RetirementDisposition::CurrentStateAccepted
        );
        assert_eq!(retirement.authority, RetirementAuthority::LocalUserPresence);
        assert_eq!(
            retirement.policy,
            RetirementPolicy::TransientUiInteractionV1
        );
        assert_eq!(retirement.authorized_device_generation, 5);
        assert!(!retirement.replayed);
        assert_eq!(
            ledger.state("op-current-state-scroll"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(ledger.receipt("op-current-state-scroll").is_none());
        assert!(ledger.quarantine("desktop-a").is_none());
        assert_eq!(ledger.retirements(), &[retirement.clone()]);

        assert_eq!(
            ledger.prepare(
                op("op-current-state-scroll", 5),
                alice(),
                DeviceCapability::Scroll,
                140,
            ),
            Err(ExecutionError::OperationReplay)
        );
        assert!(
            ledger
                .prepare(
                    op("op-fresh-after-current-state", 5),
                    alice(),
                    DeviceCapability::Scroll,
                    141,
                )
                .is_ok()
        );

        assert_eq!(
            ledger.snapshot_for_restart_compatible_with(
                EFFECTFUL_RECOVERY_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        );
        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        let restored =
            AuthoritativeOperationController::restore_after_restart(limits, snapshot).unwrap();
        assert_eq!(
            restored.state("op-current-state-scroll"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(restored.quarantine("desktop-a").is_none());
        assert_eq!(restored.retirements(), &[retirement]);
    }

    #[test]
    fn pointer_click_current_state_acceptance_requires_fresh_human_resume_barrier() {
        let mut ledger = controller();
        assert!(matches!(
            ledger
                .prepare(
                    op("op-click-unknown", 4),
                    alice(),
                    DeviceCapability::PointerClick,
                    100,
                )
                .unwrap(),
            AdmissionDecision::StartNow(_)
        ));
        assert!(matches!(
            ledger
                .prepare(
                    op("op-pre-quarantine-queued", 4),
                    alice(),
                    DeviceCapability::Shell,
                    101,
                )
                .unwrap(),
            AdmissionDecision::Queued { .. }
        ));
        ledger
            .mark_dispatched("op-click-unknown", &alice(), 4, 110)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-click-unknown",
                &alice(),
                4,
                IndeterminateReason::BackendOutcomeUnproven,
                120,
            )
            .unwrap();

        assert_eq!(
            ledger.state("op-pre-quarantine-queued"),
            Some(HubOperationState::Cancelled)
        );
        assert_eq!(
            ledger.retire_indeterminate(
                "op-click-unknown",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::AcknowledgedUnknownPointerClickV1,
                "offline maintenance must not authorize an unknown click",
                5,
                125,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert!(ledger.quarantine("desktop-a").is_some());

        let (next, retirement) = ledger
            .accept_current_state(
                "op-click-unknown",
                RetirementPolicy::AcknowledgedUnknownPointerClickV1,
                "local human accepts the current state while the prior click remains unknown",
                5,
                130,
            )
            .unwrap();
        assert_eq!(next, CompletionDecision::Idle);
        assert_eq!(retirement.outcome, RetirementOutcome::Unknown);
        assert_eq!(
            retirement.disposition,
            RetirementDisposition::CurrentStateAccepted
        );
        assert_eq!(retirement.authority, RetirementAuthority::LocalUserPresence);
        assert_eq!(
            retirement.policy,
            RetirementPolicy::AcknowledgedUnknownPointerClickV1
        );
        assert_eq!(
            ledger.state("op-click-unknown"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(ledger.receipt("op-click-unknown").is_none());
        assert!(ledger.quarantine("desktop-a").is_none());
        let barrier = ledger.mutation_resume_barrier("desktop-a").unwrap();
        assert_eq!(barrier.source_operation_id, "op-click-unknown");
        assert_eq!(barrier.accepted_generation, 5);

        assert_eq!(
            ledger.prepare(
                op("op-effectful-before-resume", 5),
                alice(),
                DeviceCapability::PointerClick,
                131,
            ),
            Err(ExecutionError::MutationResumeRequired {
                operation_id: "op-click-unknown".into(),
            })
        );
        assert!(matches!(
            ledger
                .prepare(
                    op("op-read-after-accept", 5),
                    alice(),
                    DeviceCapability::ListApplications,
                    132,
                )
                .unwrap(),
            AdmissionDecision::StartNow(_)
        ));
        ledger
            .request_cancel("op-read-after-accept", &alice(), 5, 133)
            .unwrap();

        assert_eq!(
            ledger.resume_mutations(
                "desktop-a",
                "op-click-unknown",
                RetirementAuthority::LocalUserPresence,
                5,
                "same generation must not re-arm mutation",
                134,
            ),
            Err(ExecutionError::InvalidTransition)
        );

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        assert_eq!(
            ledger.snapshot_for_restart_compatible_with(
                SEMANTIC_CONSTRAINT_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        );
        let mut restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert!(restored.mutation_resume_barrier("desktop-a").is_some());
        assert_eq!(
            restored.prepare(
                op("op-effectful-after-restart-before-resume", 6),
                alice(),
                DeviceCapability::Shell,
                140,
            ),
            Err(ExecutionError::MutationResumeRequired {
                operation_id: "op-click-unknown".into(),
            })
        );

        let resumed = restored
            .resume_mutations(
                "desktop-a",
                "op-click-unknown",
                RetirementAuthority::LocalUserPresence,
                6,
                "local human explicitly re-arms fresh mutations after generation rollover",
                141,
            )
            .unwrap();
        assert_eq!(resumed.accepted_generation, 5);
        assert_eq!(resumed.resumed_generation, 6);
        assert!(restored.mutation_resume_barrier("desktop-a").is_none());
        assert_eq!(restored.mutation_resume_records(), &[resumed]);
        assert_eq!(
            restored.prepare(
                op("op-click-unknown", 6),
                alice(),
                DeviceCapability::PointerClick,
                142,
            ),
            Err(ExecutionError::OperationReplay)
        );
        assert!(matches!(
            restored
                .prepare(
                    op("op-fresh-mutation-after-resume", 6),
                    alice(),
                    DeviceCapability::PointerClick,
                    143,
                )
                .unwrap(),
            AdmissionDecision::StartNow(_)
        ));

        let restored_again = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            restored.snapshot_for_restart(),
        )
        .unwrap();
        assert!(
            restored_again
                .mutation_resume_barrier("desktop-a")
                .is_none()
        );
        assert_eq!(restored_again.mutation_resume_records().len(), 1);
        assert_eq!(
            restored_again.state("op-click-unknown"),
            Some(HubOperationState::Indeterminate)
        );
    }

    #[test]
    fn pointer_click_resume_audit_rotates_atomically_with_source_retirement() {
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut ledger = AuthoritativeOperationController::new(limits).unwrap();
        ledger
            .prepare(
                op("op-click-rotated", 1),
                alice(),
                DeviceCapability::PointerClick,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-click-rotated", &alice(), 1, 2)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-click-rotated",
                &alice(),
                1,
                IndeterminateReason::BackendOutcomeUnproven,
                3,
            )
            .unwrap();
        ledger
            .accept_current_state(
                "op-click-rotated",
                RetirementPolicy::AcknowledgedUnknownPointerClickV1,
                "human accepted current state before explicit mutation resume",
                2,
                4,
            )
            .unwrap();
        ledger
            .resume_mutations(
                "desktop-a",
                "op-click-rotated",
                RetirementAuthority::LocalUserPresence,
                3,
                "human re-armed fresh mutations after generation rollover",
                5,
            )
            .unwrap();
        assert_eq!(ledger.retirements().len(), 1);
        assert_eq!(ledger.mutation_resume_records().len(), 1);

        for index in 0..MAX_RETIREMENT_RECORDS {
            let operation_id = format!("op-scroll-rotate-{index:03}");
            let generation = 10 + (index as u64 * 2);
            ledger
                .prepare(
                    op(&operation_id, generation),
                    alice(),
                    DeviceCapability::Scroll,
                    100 + index as u64 * 4,
                )
                .unwrap();
            ledger
                .mark_dispatched(&operation_id, &alice(), generation, 101 + index as u64 * 4)
                .unwrap();
            ledger
                .mark_indeterminate(
                    &operation_id,
                    &alice(),
                    generation,
                    IndeterminateReason::BackendOutcomeUnproven,
                    102 + index as u64 * 4,
                )
                .unwrap();
            ledger
                .retire_indeterminate(
                    &operation_id,
                    RetirementAuthority::LocalMaintenanceOperator,
                    RetirementPolicy::TransientUiInteractionV1,
                    "bounded transient scroll retirement for rotation coverage",
                    generation + 1,
                    103 + index as u64 * 4,
                )
                .unwrap();
        }

        assert_eq!(ledger.retirements().len(), MAX_RETIREMENT_RECORDS);
        assert!(
            ledger
                .retirements()
                .iter()
                .all(|record| record.operation.operation_id != "op-click-rotated")
        );
        assert!(ledger.mutation_resume_records().is_empty());
        assert_eq!(ledger.state("op-click-rotated"), None);
        assert_eq!(
            ledger.prepare(
                op("op-click-rotated", 200),
                alice(),
                DeviceCapability::PointerClick,
                999,
            ),
            Err(ExecutionError::OperationReplay)
        );

        let mut restored = AuthoritativeOperationController::restore_after_restart(
            limits,
            ledger.snapshot_for_restart(),
        )
        .unwrap();
        assert!(restored.mutation_resume_records().is_empty());
        assert_eq!(
            restored.prepare(
                op("op-click-rotated", 201),
                alice(),
                DeviceCapability::PointerClick,
                1_000,
            ),
            Err(ExecutionError::OperationReplay)
        );
    }

    #[test]
    fn pointer_click_fingerprint_is_keyed_exact_and_payload_free() {
        let secret = [7_u8; 32];
        let first = DeviceCommand::PointerClickAdvanced {
            context_id: Some("ctx-one".into()),
            target: crate::v2_m0::PointerTarget::WindowPhysical {
                process_id: 42,
                window_id: 99,
                x: 12,
                y: 34,
            },
            button: crate::v2_m0::PointerButton::Left,
            click_count: 1,
            action: None,
            modifiers: Vec::new(),
            delivery: InputDeliveryMode::Foreground,
        };
        let same = first.clone();
        let changed = DeviceCommand::PointerClickAdvanced {
            context_id: Some("ctx-one".into()),
            target: crate::v2_m0::PointerTarget::WindowPhysical {
                process_id: 42,
                window_id: 99,
                x: 12,
                y: 35,
            },
            button: crate::v2_m0::PointerButton::Left,
            click_count: 1,
            action: None,
            modifiers: Vec::new(),
            delivery: InputDeliveryMode::Foreground,
        };
        let first = fingerprint_pointer_click_request(&secret, &first).unwrap();
        let same = fingerprint_pointer_click_request(&secret, &same).unwrap();
        let changed = fingerprint_pointer_click_request(&secret, &changed).unwrap();
        assert_eq!(
            compare_request_fingerprint(Some(&first), Some(&same)),
            RequestFingerprintComparison::SameRequest
        );
        assert_eq!(
            compare_request_fingerprint(Some(&first), Some(&changed)),
            RequestFingerprintComparison::DifferentRequest
        );
        assert_eq!(first.algorithm, POINTER_CLICK_FINGERPRINT_ALGORITHM);
        let serialized = serde_json::to_string(&first).unwrap();
        assert!(!serialized.contains("ctx-one"));
        assert!(!serialized.contains("window_id"));
        assert!(!serialized.contains("process_id"));
    }

    #[test]
    fn retirement_requires_newer_generation_and_rejects_high_impact_capabilities() {
        let mut stale = controller();
        stale
            .prepare(
                op("op-stale-retire", 7),
                alice(),
                DeviceCapability::Scroll,
                1,
            )
            .unwrap();
        stale
            .mark_dispatched("op-stale-retire", &alice(), 7, 2)
            .unwrap();
        stale
            .mark_indeterminate(
                "op-stale-retire",
                &alice(),
                7,
                IndeterminateReason::BackendOutcomeUnproven,
                3,
            )
            .unwrap();
        assert_eq!(
            stale.retire_indeterminate(
                "op-stale-retire",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "not yet fenced",
                7,
                4,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert!(stale.quarantine("desktop-a").is_some());
        assert_eq!(
            stale.accept_current_state(
                "op-stale-retire",
                RetirementPolicy::TransientUiInteractionV1,
                "equal generation must not authorize current-state acceptance",
                7,
                5,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert!(stale.quarantine("desktop-a").is_some());

        let mut dangerous = controller();
        dangerous
            .prepare(
                op("op-shell-unknown", 3),
                alice(),
                DeviceCapability::Shell,
                10,
            )
            .unwrap();
        dangerous
            .mark_dispatched("op-shell-unknown", &alice(), 3, 11)
            .unwrap();
        dangerous
            .mark_indeterminate(
                "op-shell-unknown",
                &alice(),
                3,
                IndeterminateReason::BackendOutcomeUnproven,
                12,
            )
            .unwrap();
        assert_eq!(
            dangerous.retire_indeterminate(
                "op-shell-unknown",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "high impact must fail closed",
                4,
                13,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert!(dangerous.quarantine("desktop-a").is_some());
        assert_eq!(
            dangerous.accept_current_state(
                "op-shell-unknown",
                RetirementPolicy::TransientUiInteractionV1,
                "signed local presence cannot widen the reviewed capability allowlist",
                4,
                14,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert!(dangerous.quarantine("desktop-a").is_some());
        assert!(dangerous.retirements().is_empty());
    }

    #[test]
    fn retirement_history_rotates_while_permanent_replay_tombstones_survive() {
        let mut ledger = controller();
        let total = MAX_RETIREMENT_RECORDS + 8;
        for index in 0..total {
            let generation = u64::try_from(index).unwrap() + 1;
            let operation_id = format!("op-retirement-bounded-{index}");
            ledger
                .prepare(
                    op(&operation_id, generation),
                    alice(),
                    DeviceCapability::Scroll,
                    generation * 10,
                )
                .unwrap();
            ledger
                .mark_dispatched(&operation_id, &alice(), generation, generation * 10 + 1)
                .unwrap();
            ledger
                .mark_indeterminate(
                    &operation_id,
                    &alice(),
                    generation,
                    IndeterminateReason::BackendOutcomeUnproven,
                    generation * 10 + 2,
                )
                .unwrap();
            ledger
                .retire_indeterminate(
                    &operation_id,
                    RetirementAuthority::LocalMaintenanceOperator,
                    RetirementPolicy::TransientUiInteractionV1,
                    "bounded retirement audit",
                    generation + 1,
                    generation * 10 + 3,
                )
                .unwrap();
        }

        assert_eq!(ledger.retirements().len(), MAX_RETIREMENT_RECORDS);
        assert_eq!(ledger.retirement_capacity_used(), total);
        assert_eq!(
            ledger.retirement_capacity_limit(),
            MAX_RETIRED_OPERATION_TOMBSTONES
        );
        assert_eq!(ledger.state("op-retirement-bounded-0"), None);
        assert_eq!(
            ledger.prepare(
                op("op-retirement-bounded-0", 999),
                alice(),
                DeviceCapability::Scroll,
                20_000,
            ),
            Err(ExecutionError::OperationReplay)
        );
        assert_eq!(
            ledger.state(&format!("op-retirement-bounded-{}", total - 1)),
            Some(HubOperationState::Indeterminate)
        );

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        assert!(
            snapshot
                .admission
                .retired_indeterminate_operation_ids
                .is_empty()
        );
        assert_eq!(
            snapshot.admission.retired_indeterminate_tombstones.len(),
            total
        );
        assert_eq!(snapshot.retirements.len(), MAX_RETIREMENT_RECORDS);
        assert_eq!(snapshot.operations.len(), MAX_RETIREMENT_RECORDS);
        assert_eq!(
            ledger.snapshot_for_restart_compatible_with(
                CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        );

        let mut restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(restored.retirement_capacity_used(), total);
        assert_eq!(restored.retirements().len(), MAX_RETIREMENT_RECORDS);
        assert_eq!(restored.state("op-retirement-bounded-0"), None);
        assert_eq!(
            restored.prepare(
                op("op-retirement-bounded-0", 1_000),
                alice(),
                DeviceCapability::Scroll,
                20_001,
            ),
            Err(ExecutionError::OperationReplay)
        );
    }

    #[test]
    fn retirement_tombstone_capacity_exhaustion_fails_closed() {
        use crate::v2_m0_execution::ReplayDenyTombstone;

        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut source = controller();
        source
            .prepare(
                op("op-capacity-overflow", 10),
                alice(),
                DeviceCapability::Scroll,
                1,
            )
            .unwrap();
        source
            .mark_dispatched("op-capacity-overflow", &alice(), 10, 2)
            .unwrap();
        source
            .mark_indeterminate(
                "op-capacity-overflow",
                &alice(),
                10,
                IndeterminateReason::BackendOutcomeUnproven,
                3,
            )
            .unwrap();
        let mut snapshot = source.snapshot_for_restart();
        snapshot.admission.retired_indeterminate_tombstones = (0..MAX_RETIRED_OPERATION_TOMBSTONES)
            .map(|index| {
                ReplayDenyTombstone::from_operation_id(&format!("op_{index:032x}")).unwrap()
            })
            .collect();
        let mut restored =
            AuthoritativeOperationController::restore_after_restart(limits, snapshot).unwrap();
        assert_eq!(
            restored.retire_indeterminate(
                "op-capacity-overflow",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "capacity exhaustion must keep quarantine authoritative",
                11,
                4,
            ),
            Err(ExecutionError::RetirementCapacityExhausted)
        );
        assert!(restored.quarantine("desktop-a").is_some());
        assert_eq!(
            restored.retirement_capacity_used(),
            MAX_RETIRED_OPERATION_TOMBSTONES
        );
    }

    #[test]
    fn schema_v10_retirements_migrate_to_v11_and_corrupt_tombstones_fail_closed() {
        use crate::v2_m0_execution::ReplayDenyTombstone;

        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut source = controller();
        source
            .prepare(
                op("op-v10-retirement", 4),
                alice(),
                DeviceCapability::Scroll,
                1,
            )
            .unwrap();
        source
            .mark_dispatched("op-v10-retirement", &alice(), 4, 2)
            .unwrap();
        source
            .mark_indeterminate(
                "op-v10-retirement",
                &alice(),
                4,
                IndeterminateReason::BackendOutcomeUnproven,
                3,
            )
            .unwrap();
        source
            .retire_indeterminate(
                "op-v10-retirement",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "legacy v10 detailed retirement",
                5,
                4,
            )
            .unwrap();
        let v10 = source
            .snapshot_for_restart_compatible_with(
                CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION,
            )
            .unwrap();
        assert_eq!(
            v10.schema_version,
            CURRENT_STATE_ACCEPTANCE_EXECUTION_SAFETY_SCHEMA_VERSION
        );
        assert_eq!(v10.admission.retired_indeterminate_operation_ids.len(), 1);
        assert!(v10.admission.retired_indeterminate_tombstones.is_empty());

        let migrated =
            AuthoritativeOperationController::restore_after_restart(limits, v10).unwrap();
        let v11 = migrated.snapshot_for_restart();
        assert_eq!(v11.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        assert!(v11.admission.retired_indeterminate_operation_ids.is_empty());
        assert_eq!(v11.admission.retired_indeterminate_tombstones.len(), 1);

        let mut missing = v11.clone();
        missing.admission.retired_indeterminate_tombstones.clear();
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(limits, missing),
            Err(ExecutionError::InvalidSnapshot)
        ));

        let mut corrupt = v11.clone();
        corrupt.admission.retired_indeterminate_tombstones = vec![ReplayDenyTombstone {
            encoded_id: "c:not-base64".into(),
        }];
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(limits, corrupt),
            Err(ExecutionError::InvalidSnapshot)
        ));

        let mut forged_legacy_shape = v11;
        forged_legacy_shape
            .admission
            .retired_indeterminate_operation_ids = vec!["op-v10-retirement".into()];
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(limits, forged_legacy_shape),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn schema_v4_remains_readable_but_cannot_claim_v5_retirement_state() {
        let mut source = controller();
        source
            .prepare(op("op-v4-scroll", 4), alice(), DeviceCapability::Scroll, 1)
            .unwrap();
        source
            .mark_dispatched("op-v4-scroll", &alice(), 4, 2)
            .unwrap();
        source
            .mark_indeterminate(
                "op-v4-scroll",
                &alice(),
                4,
                IndeterminateReason::BackendOutcomeUnproven,
                3,
            )
            .unwrap();
        let v4 = source
            .snapshot_for_restart_compatible_with(RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION)
            .unwrap();
        assert_eq!(
            v4.schema_version,
            RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION
        );
        let mut restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            v4,
        )
        .unwrap();
        restored
            .retire_indeterminate(
                "op-v4-scroll",
                RetirementAuthority::LocalMaintenanceOperator,
                RetirementPolicy::TransientUiInteractionV1,
                "upgrade to v5 retirement",
                5,
                4,
            )
            .unwrap();
        assert!(matches!(
            restored.snapshot_for_restart_compatible_with(
                RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));

        let mut forged_v4 = restored.snapshot_for_restart();
        forged_v4.schema_version = RECONCILIATION_EXECUTION_SAFETY_SCHEMA_VERSION;
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                forged_v4,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn authoritative_terminal_evidence_self_reconciles_exact_binding_without_replay() {
        let mut ledger = controller();
        let binding = OperationDispatchBinding::new(17, "grant_fence_exact").unwrap();
        ledger
            .prepare(
                op("op-auto-resolve", 4),
                alice(),
                DeviceCapability::PointerClick,
                100,
            )
            .unwrap();
        ledger
            .mark_dispatched_with_binding(
                "op-auto-resolve",
                &alice(),
                4,
                Some(binding.clone()),
                110,
            )
            .unwrap();
        ledger.mark_connection_lost("op-auto-resolve", 120).unwrap();

        let inspection = ledger.quarantine_inspections().unwrap().pop().unwrap();
        assert_eq!(
            inspection.reconciliation_status,
            ReconciliationStatus::AutoReconciling
        );
        assert!(inspection.dispatch_binding_present);

        let proof = AgentTerminalEvidence {
            operation: op("op-auto-resolve", 4),
            capability_revision: binding.capability_revision,
            capability: DeviceCapability::PointerClick,
            dispatch_grant_id: binding.grant_id.clone(),
            terminal_state: HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };
        let (next, receipt) = ledger
            .reconcile_authoritative_terminal(&proof, 130)
            .unwrap();
        assert_eq!(next, CompletionDecision::Idle);
        assert_eq!(receipt.terminal_state, HubOperationState::Completed);
        assert_eq!(receipt.evidence, ExecutionEvidence::VerifiedAgentResult);
        assert_eq!(
            ledger.state("op-auto-resolve"),
            Some(HubOperationState::Completed)
        );
        assert!(ledger.quarantine("desktop-a").is_none());
        assert_eq!(ledger.auto_resolutions().len(), 1);
        assert_eq!(
            ledger.auto_resolutions()[0].operation.operation_id,
            "op-auto-resolve"
        );

        // Duplicate evidence is not a new transition and can never trigger replay.
        assert!(matches!(
            ledger.reconcile_authoritative_terminal(&proof, 131),
            Err(ExecutionError::OwnershipFenceMismatch)
        ));
        assert_eq!(ledger.auto_resolutions().len(), 1);

        let snapshot = ledger.snapshot_for_restart();
        let record = snapshot
            .operations
            .iter()
            .find(|record| record.operation.operation_id == "op-auto-resolve")
            .unwrap();
        assert_eq!(
            record.reconciliation_status,
            Some(ReconciliationStatus::AutoResolved)
        );
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored.state("op-auto-resolve"),
            Some(HubOperationState::Completed)
        );
        assert_eq!(restored.auto_resolutions().len(), 1);
    }

    #[test]
    fn hub_restart_and_result_delivery_loss_are_reconciled_only_from_bound_terminal_proof() {
        for (operation_id, reason) in [
            (
                "op-hub-restart",
                IndeterminateReason::HubRestartAfterDispatch,
            ),
            (
                "op-result-delivery-loss",
                IndeterminateReason::ResultDeliveryLost,
            ),
        ] {
            let binding =
                OperationDispatchBinding::new(31, format!("grant_{operation_id}")).unwrap();
            let mut ledger = controller();
            ledger
                .prepare(op(operation_id, 6), alice(), DeviceCapability::Shell, 1)
                .unwrap();
            ledger
                .mark_dispatched_with_binding(operation_id, &alice(), 6, Some(binding.clone()), 2)
                .unwrap();

            let mut ledger = if reason == IndeterminateReason::HubRestartAfterDispatch {
                AuthoritativeOperationController::restore_after_restart(
                    AdmissionLimits {
                        max_global_active: 1,
                        max_queued_per_device: 8,
                    },
                    ledger.snapshot_for_restart(),
                )
                .unwrap()
            } else {
                ledger
                    .mark_indeterminate(operation_id, &alice(), 6, reason, 3)
                    .unwrap();
                ledger
            };
            let inspection = ledger.quarantine_inspections().unwrap().pop().unwrap();
            assert_eq!(inspection.indeterminate_reason, reason);
            assert_eq!(
                inspection.reconciliation_status,
                ReconciliationStatus::AutoReconciling
            );

            let proof = AgentTerminalEvidence {
                operation: op(operation_id, 6),
                capability_revision: binding.capability_revision,
                capability: DeviceCapability::Shell,
                dispatch_grant_id: binding.grant_id,
                terminal_state: HubOperationState::Completed,
                evidence: ExecutionEvidence::VerifiedAgentResult,
            };
            ledger.reconcile_authoritative_terminal(&proof, 4).unwrap();
            assert_eq!(
                ledger.state(operation_id),
                Some(HubOperationState::Completed)
            );
            assert!(ledger.quarantine("desktop-a").is_none());
        }
    }

    #[test]
    fn reconciliation_requires_exact_operation_generation_capability_and_dispatch_fence() {
        let binding = OperationDispatchBinding::new(23, "grant_fence_original").unwrap();
        let mut base = controller();
        base.prepare(op("op-bound", 8), alice(), DeviceCapability::Shell, 1)
            .unwrap();
        base.mark_dispatched_with_binding("op-bound", &alice(), 8, Some(binding.clone()), 2)
            .unwrap();
        base.mark_connection_lost("op-bound", 3).unwrap();

        let exact = AgentTerminalEvidence {
            operation: op("op-bound", 8),
            capability_revision: 23,
            capability: DeviceCapability::Shell,
            dispatch_grant_id: "grant_fence_original".into(),
            terminal_state: HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };

        let mut wrong_generation = base.clone();
        let mut proof = exact.clone();
        proof.operation.device_generation = 7;
        assert_eq!(
            wrong_generation.reconcile_authoritative_terminal(&proof, 4),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        assert!(wrong_generation.quarantine("desktop-a").is_some());

        let mut wrong_device = base.clone();
        let mut proof = exact.clone();
        proof.operation.device_id = "desktop-b".into();
        assert_eq!(
            wrong_device.reconcile_authoritative_terminal(&proof, 4),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        assert!(wrong_device.quarantine("desktop-a").is_some());

        let mut wrong_capability = base.clone();
        let mut proof = exact.clone();
        proof.capability = DeviceCapability::ExecuteProcess;
        assert_eq!(
            wrong_capability.reconcile_authoritative_terminal(&proof, 4),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        assert!(wrong_capability.quarantine("desktop-a").is_some());

        let mut wrong_revision = base.clone();
        let mut proof = exact.clone();
        proof.capability_revision = 24;
        assert_eq!(
            wrong_revision.reconcile_authoritative_terminal(&proof, 4),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        assert!(wrong_revision.quarantine("desktop-a").is_some());

        let mut wrong_fence = base;
        let mut proof = exact;
        proof.dispatch_grant_id = "grant_fence_other".into();
        assert_eq!(
            wrong_fence.reconcile_authoritative_terminal(&proof, 4),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        assert!(wrong_fence.quarantine("desktop-a").is_some());
    }

    #[test]
    fn exact_backend_receipt_reuses_authoritative_reconciliation_without_replay() {
        let binding = OperationDispatchBinding::new(31, "grant_backend_receipt_exact").unwrap();
        let mut ledger = controller();
        let operation = op("op-backend-receipt-reconcile", 9);
        let recovery_target = OperationRecoveryTarget::ApplicationProcess {
            process_id: 4242,
            application: "KaruPic".into(),
        };
        ledger
            .prepare_with_metadata(
                operation.clone(),
                alice(),
                DeviceCapability::TerminateApplication,
                OperationAdmissionMetadata {
                    audit: OperationAuditMetadata::empty(),
                    request_fingerprint: None,
                    evidence_envelope: None,
                    recovery_target: Some(recovery_target),
                    semantic_constraint: None,
                },
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched_with_binding(
                &operation.operation_id,
                &alice(),
                operation.device_generation,
                Some(binding.clone()),
                2,
            )
            .unwrap();
        ledger
            .mark_connection_lost(&operation.operation_id, 3)
            .unwrap();

        assert!(ledger.quarantine("desktop-a").is_some());
        assert_eq!(
            ledger.state(&operation.operation_id),
            Some(HubOperationState::Indeterminate)
        );

        let receipt = BackendExecutionReceipt {
            schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            operation: operation.clone(),
            capability_revision: binding.capability_revision,
            capability: DeviceCapability::TerminateApplication,
            dispatch_grant_id: binding.grant_id.clone(),
            backend: "receipt-cu".into(),
            backend_version: "2".into(),
            provider_contract_schema_version: BACKEND_EXECUTION_RECEIPT_SCHEMA_VERSION,
            sequence: 17,
            target_binding: Some(BackendReceiptTargetBinding::ApplicationProcess {
                process_id: 4242,
            }),
            terminal_outcome: BackendReceiptTerminalOutcome::EffectCommitted,
        };
        receipt.validate().unwrap();

        let (next, terminal_receipt) = ledger
            .reconcile_authoritative_terminal(&receipt.as_terminal_evidence(), 4)
            .unwrap();
        assert_eq!(next, CompletionDecision::Idle);
        assert_eq!(
            terminal_receipt.terminal_state,
            HubOperationState::Completed
        );
        assert_eq!(
            ledger.state(&operation.operation_id),
            Some(HubOperationState::Completed)
        );
        assert!(ledger.quarantine("desktop-a").is_none());
        assert_eq!(ledger.auto_resolutions().len(), 1);
        assert_eq!(
            ledger.prepare(
                op(&operation.operation_id, 10),
                alice(),
                DeviceCapability::TerminateApplication,
                5,
            ),
            Err(ExecutionError::OperationReplay)
        );
    }

    #[test]
    fn missing_or_non_authoritative_evidence_never_clears_quarantine() {
        let binding = OperationDispatchBinding::new(9, "grant_gap").unwrap();
        let mut ledger = controller();
        ledger
            .prepare(op("op-gap", 2), alice(), DeviceCapability::Shell, 1)
            .unwrap();
        ledger
            .mark_dispatched_with_binding("op-gap", &alice(), 2, Some(binding.clone()), 2)
            .unwrap();
        ledger.mark_connection_lost("op-gap", 3).unwrap();
        ledger.mark_reconciliation_evidence_gap("op-gap").unwrap();
        assert_eq!(
            ledger.quarantine_inspections().unwrap()[0].reconciliation_status,
            ReconciliationStatus::UnrecoverableEvidenceGap
        );
        let proof = AgentTerminalEvidence {
            operation: op("op-gap", 2),
            capability_revision: 9,
            capability: DeviceCapability::Shell,
            dispatch_grant_id: binding.grant_id,
            terminal_state: HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };
        assert!(matches!(
            ledger.reconcile_authoritative_terminal(&proof, 4),
            Err(ExecutionError::OwnershipFenceMismatch)
        ));
        assert!(ledger.quarantine("desktop-a").is_some());

        let mut operator = controller();
        operator
            .prepare(
                op("op-operator", 3),
                alice(),
                DeviceCapability::PointerClick,
                10,
            )
            .unwrap();
        operator
            .mark_dispatched_with_binding(
                "op-operator",
                &alice(),
                3,
                Some(OperationDispatchBinding::new(10, "grant_operator").unwrap()),
                11,
            )
            .unwrap();
        operator
            .mark_indeterminate(
                "op-operator",
                &alice(),
                3,
                IndeterminateReason::CancellationUnproven,
                12,
            )
            .unwrap();
        assert_eq!(
            operator.quarantine_inspections().unwrap()[0].reconciliation_status,
            ReconciliationStatus::OperatorRequired
        );
    }

    #[test]
    fn forged_auto_resolved_state_requires_matching_bounded_audit_history() {
        let mut ledger = controller();
        let binding = OperationDispatchBinding::new(13, "grant_history_exact").unwrap();
        ledger
            .prepare(
                op("op-history", 5),
                alice(),
                DeviceCapability::PointerClick,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched_with_binding("op-history", &alice(), 5, Some(binding.clone()), 2)
            .unwrap();
        ledger.mark_connection_lost("op-history", 3).unwrap();
        ledger
            .reconcile_authoritative_terminal(
                &AgentTerminalEvidence {
                    operation: op("op-history", 5),
                    capability_revision: binding.capability_revision,
                    capability: DeviceCapability::PointerClick,
                    dispatch_grant_id: binding.grant_id,
                    terminal_state: HubOperationState::Completed,
                    evidence: ExecutionEvidence::VerifiedAgentResult,
                },
                4,
            )
            .unwrap();

        let valid = ledger.snapshot_for_restart();
        assert!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                valid.clone(),
            )
            .is_ok()
        );

        let mut missing_history = valid.clone();
        missing_history.auto_resolutions.clear();
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                missing_history,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));

        let mut mismatched_history = valid;
        mismatched_history.auto_resolutions[0]
            .dispatch_binding
            .grant_id = "grant_history_other".into();
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                mismatched_history,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn reconciliation_evidence_ids_are_explicitly_bounded_below_transport_limits() {
        let base = AgentTerminalEvidence {
            operation: op("op-bounded", 2),
            capability_revision: 1,
            capability: DeviceCapability::Shell,
            dispatch_grant_id: "grant_bounded".into(),
            terminal_state: HubOperationState::Completed,
            evidence: ExecutionEvidence::VerifiedAgentResult,
        };
        assert!(base.validate().is_ok());

        let mut oversized_operation = base.clone();
        oversized_operation.operation.operation_id =
            "x".repeat(MAX_RECONCILIATION_OPERATION_ID_BYTES + 1);
        assert_eq!(
            oversized_operation.validate(),
            Err(ExecutionError::InvalidOperation)
        );

        let mut oversized_device = base;
        oversized_device.operation.device_id = "d".repeat(MAX_RECONCILIATION_DEVICE_ID_BYTES + 1);
        assert_eq!(
            oversized_device.validate(),
            Err(ExecutionError::InvalidOperation)
        );
    }

    #[test]
    fn schema_v3_remains_readable_but_cannot_claim_v4_reconciliation_state() {
        let mut v3_source = controller();
        v3_source
            .prepare_with_metadata(
                op("op-v3-readable", 3),
                alice(),
                DeviceCapability::Shell,
                OperationAdmissionMetadata {
                    audit: OperationAuditMetadata {
                        operation_purpose: None,
                        workflow_id: Some("wf-v3".into()),
                        workflow_step_id: None,
                        client_correlation_id: None,
                    },
                    request_fingerprint: None,
                    evidence_envelope: None,
                    recovery_target: None,
                    semantic_constraint: None,
                },
                1,
            )
            .unwrap();
        v3_source
            .mark_dispatched("op-v3-readable", &alice(), 3, 2)
            .unwrap();
        v3_source
            .finalize(
                "op-v3-readable",
                &alice(),
                3,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                3,
            )
            .unwrap();
        let mut v3 = v3_source.snapshot_for_restart();
        v3.schema_version = AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION;
        v3.operations[0].receipt.as_mut().unwrap().schema_version =
            AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION;
        assert!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                v3,
            )
            .is_ok()
        );

        let mut v4 = controller();
        v4.prepare(op("op-v4-only", 4), alice(), DeviceCapability::Shell, 10)
            .unwrap();
        v4.mark_dispatched_with_binding(
            "op-v4-only",
            &alice(),
            4,
            Some(OperationDispatchBinding::new(11, "grant-v4-only").unwrap()),
            11,
        )
        .unwrap();
        v4.mark_connection_lost("op-v4-only", 12).unwrap();
        assert!(matches!(
            v4.snapshot_for_restart_compatible_with(AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION),
            Err(ExecutionError::InvalidSnapshot)
        ));
        let mut forged_v3 = v4.snapshot_for_restart();
        forged_v3.schema_version = AUDIT_EXECUTION_SAFETY_SCHEMA_VERSION;
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                forged_v3,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn recovery_evidence_read_preserves_original_quarantine_and_fails_safe_on_loss() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-ambiguous", 7),
                alice(),
                DeviceCapability::TypeText,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-ambiguous", &alice(), 7, 2)
            .unwrap();
        ledger
            .mark_indeterminate(
                "op-ambiguous",
                &alice(),
                7,
                IndeterminateReason::BackendOutcomeUnproven,
                3,
            )
            .unwrap();

        assert_eq!(
            ledger.prepare(op("op-mutation", 7), alice(), DeviceCapability::TypeText, 4,),
            Err(ExecutionError::DeviceIndeterminate {
                operation_id: "op-ambiguous".into()
            })
        );
        assert!(matches!(
            ledger
                .prepare(
                    op("op-evidence", 7),
                    alice(),
                    DeviceCapability::ListWindows,
                    4,
                )
                .unwrap(),
            AdmissionDecision::StartNow(_)
        ));
        assert!(ledger.is_recovery_evidence_read("op-evidence"));
        ledger
            .mark_dispatched("op-evidence", &alice(), 7, 5)
            .unwrap();
        ledger.mark_connection_lost("op-evidence", 6).unwrap();

        assert_eq!(ledger.state("op-evidence"), Some(HubOperationState::Failed));
        let evidence_receipt = ledger.receipt("op-evidence").unwrap();
        assert_eq!(
            evidence_receipt.evidence,
            ExecutionEvidence::RecoveryReadInterrupted
        );
        assert_eq!(
            ledger.quarantine("desktop-a").unwrap().operation_id,
            "op-ambiguous"
        );

        let snapshot = ledger.snapshot_for_restart();
        let encoded = serde_json::to_string(&snapshot).unwrap();
        assert!(encoded.contains("recovery_evidence_read"));
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored.quarantine("desktop-a").unwrap().operation_id,
            "op-ambiguous"
        );
        assert_eq!(
            restored.state("op-evidence"),
            Some(HubOperationState::Failed)
        );
    }

    #[test]
    fn successful_recovery_evidence_read_never_settles_original_quarantine() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-original-ambiguity", 9),
                alice(),
                DeviceCapability::TypeText,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-original-ambiguity", &alice(), 9, 2)
            .unwrap();
        ledger
            .mark_connection_lost("op-original-ambiguity", 3)
            .unwrap();

        ledger
            .prepare(
                op("op-list-windows-evidence", 9),
                alice(),
                DeviceCapability::ListWindows,
                4,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-list-windows-evidence", &alice(), 9, 5)
            .unwrap();
        let (_, receipt) = ledger
            .finalize(
                "op-list-windows-evidence",
                &alice(),
                9,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                6,
            )
            .unwrap();
        assert_eq!(receipt.terminal_state, HubOperationState::Completed);
        assert_eq!(
            ledger.quarantine("desktop-a").unwrap().operation_id,
            "op-original-ambiguity"
        );
        assert_eq!(
            ledger.prepare(
                op("op-mutation-still-blocked", 9),
                alice(),
                DeviceCapability::PointerClick,
                7,
            ),
            Err(ExecutionError::DeviceIndeterminate {
                operation_id: "op-original-ambiguity".into()
            })
        );
    }

    #[test]
    fn recovery_evidence_read_is_explicitly_allowlisted_and_v8_only() {
        for capability in [
            DeviceCapability::ListApplications,
            DeviceCapability::ScreenGeometry,
            DeviceCapability::Screenshot,
            DeviceCapability::ReadFile,
            DeviceCapability::ListDirectory,
            DeviceCapability::StorageCapacity,
            DeviceCapability::ListWindows,
            DeviceCapability::InspectWindow,
            DeviceCapability::VerifyUiState,
            DeviceCapability::ClipboardRead,
            DeviceCapability::PointerPosition,
            DeviceCapability::CaptureRegion,
            DeviceCapability::BrowserInspect,
        ] {
            assert!(capability.is_recovery_evidence_read_only());
        }
        for capability in [
            DeviceCapability::TypeText,
            DeviceCapability::PointerClick,
            DeviceCapability::ExecuteProcess,
            DeviceCapability::Shell,
            DeviceCapability::LaunchApplication,
            DeviceCapability::TerminateApplication,
            DeviceCapability::ActivateWindow,
            DeviceCapability::ClipboardWrite,
            DeviceCapability::BrowserNavigate,
            DeviceCapability::BrowserType,
            DeviceCapability::BrowserDownload,
        ] {
            assert!(!capability.is_recovery_evidence_read_only());
        }

        let mut ledger = controller();
        ledger
            .prepare(
                op("op-ambiguous-v8", 7),
                alice(),
                DeviceCapability::TypeText,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-ambiguous-v8", &alice(), 7, 2)
            .unwrap();
        ledger.mark_connection_lost("op-ambiguous-v8", 3).unwrap();
        ledger
            .prepare(
                op("op-evidence-v8", 7),
                alice(),
                DeviceCapability::ListWindows,
                4,
            )
            .unwrap();
        assert!(matches!(
            ledger.snapshot_for_restart_compatible_with(
                EVIDENCE_ENVELOPE_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn text_input_evidence_envelope_is_keyed_payload_free_and_restart_durable() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let sensitive = "low-entropy-sensitive-value\n";
        let command = DeviceCommand::TypeTextAdvanced {
            context_id: None,
            text: sensitive.into(),
            target: InputTarget::Window {
                process_id: 42,
                window_id: Some(77),
            },
            delivery: InputDeliveryMode::Foreground,
            delay_ms: 5,
        };
        let envelope = text_input_evidence_envelope(Some(secret), &command)
            .unwrap()
            .unwrap();
        let candidate = fingerprint_text_input_candidate(secret, sensitive).unwrap();
        assert_eq!(
            compare_request_fingerprint(envelope.fingerprint(), Some(&candidate)),
            RequestFingerprintComparison::SameRequest
        );
        let changed =
            fingerprint_text_input_candidate(secret, "low-entropy-sensitive-value").unwrap();
        assert_eq!(
            compare_request_fingerprint(envelope.fingerprint(), Some(&changed)),
            RequestFingerprintComparison::DifferentRequest
        );
        let serialized_envelope = serde_json::to_string(&envelope).unwrap();
        assert!(!serialized_envelope.contains(sensitive));
        assert!(!serialized_envelope.contains("low-entropy-sensitive-value"));
        match &envelope {
            OperationEvidenceEnvelope::TextInput {
                payload_bytes,
                payload_chars,
                line_count,
                ends_with_newline,
                separate_submit_requested,
                target,
                delivery,
                delay_ms,
                ..
            } => {
                assert_eq!(*payload_bytes, u32::try_from(sensitive.len()).unwrap());
                assert_eq!(
                    *payload_chars,
                    u32::try_from(sensitive.chars().count()).unwrap()
                );
                assert_eq!(*line_count, 2);
                assert!(*ends_with_newline);
                assert!(!*separate_submit_requested);
                assert_eq!(
                    target,
                    &TextInputTargetEvidence::Window {
                        process_id: 42,
                        window_id: Some(77),
                    }
                );
                assert_eq!(*delivery, Some(InputDeliveryMode::Foreground));
                assert_eq!(*delay_ms, Some(5));
            }
        }

        let mut ledger = controller();
        ledger
            .prepare_with_metadata(
                op("op-evidence-envelope", 7),
                alice(),
                DeviceCapability::TypeText,
                OperationAdmissionMetadata {
                    audit: OperationAuditMetadata::empty(),
                    request_fingerprint: None,
                    evidence_envelope: Some(envelope.clone()),
                    recovery_target: None,
                    semantic_constraint: None,
                },
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-evidence-envelope", &alice(), 7, 11)
            .unwrap();
        ledger
            .mark_connection_lost("op-evidence-envelope", 12)
            .unwrap();
        let snapshot = ledger.snapshot_for_restart();
        let serialized_snapshot = serde_json::to_string(&snapshot).unwrap();
        assert!(!serialized_snapshot.contains(sensitive));
        assert!(!serialized_snapshot.contains("low-entropy-sensitive-value"));
        assert!(matches!(
            ledger.snapshot_for_restart_compatible_with(
                PARTIAL_INPUT_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        let inspection = restored.quarantine_inspections().unwrap().remove(0);
        assert_eq!(inspection.evidence_envelope, Some(envelope));
    }

    #[test]
    fn text_input_shape_envelope_exists_without_fingerprint_secret() {
        let envelope = text_input_evidence_envelope(
            None,
            &DeviceCommand::TypeText {
                text: "shape-only".into(),
            },
        )
        .unwrap()
        .unwrap();
        assert!(envelope.fingerprint().is_none());
        assert!(envelope.validate(DeviceCapability::TypeText).is_ok());
    }

    #[test]
    fn new_v14_application_admission_requires_private_recovery_target() {
        let mut ledger = controller();
        for capability in [
            DeviceCapability::LaunchApplication,
            DeviceCapability::TerminateApplication,
        ] {
            let operation_id = match capability {
                DeviceCapability::LaunchApplication => "op-launch-missing-target",
                DeviceCapability::TerminateApplication => "op-terminate-missing-target",
                _ => unreachable!(),
            };
            assert_eq!(
                ledger.prepare_with_metadata(
                    op(operation_id, 7),
                    alice(),
                    capability,
                    OperationAdmissionMetadata::empty(),
                    10,
                ),
                Err(ExecutionError::InvalidOperation)
            );
        }
    }

    #[test]
    fn recovery_target_v14_survives_restart_and_blocks_lossy_v13_downgrade() {
        let mut ledger = controller();
        let target = OperationRecoveryTarget::ApplicationProcess {
            process_id: 42,
            application: "Monokura".into(),
        };
        ledger
            .prepare_with_metadata(
                op("op-terminate-target", 7),
                alice(),
                DeviceCapability::TerminateApplication,
                OperationAdmissionMetadata {
                    audit: OperationAuditMetadata::empty(),
                    request_fingerprint: None,
                    evidence_envelope: None,
                    recovery_target: Some(target.clone()),
                    semantic_constraint: None,
                },
                10,
            )
            .unwrap();
        ledger
            .mark_dispatched("op-terminate-target", &alice(), 7, 11)
            .unwrap();
        ledger
            .mark_connection_lost("op-terminate-target", 12)
            .unwrap();

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        assert_eq!(snapshot.operations[0].recovery_target, Some(target.clone()));
        assert!(
            serde_json::to_string(&snapshot)
                .unwrap()
                .contains("Monokura")
        );
        assert_eq!(
            ledger.snapshot_for_restart_compatible_with(
                MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        );

        let mut restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        let inspections = restored.quarantine_inspections().unwrap();
        assert_eq!(inspections.len(), 1);
        assert_eq!(inspections[0].recovery_target, Some(target));
        assert_eq!(
            restored.prepare(
                op("op-terminate-target", 8),
                alice(),
                DeviceCapability::TerminateApplication,
                20,
            ),
            Err(ExecutionError::OperationReplay)
        );
    }

    #[test]
    fn recovery_target_v14_rejects_corrupt_or_mismatched_target_and_reads_v13_without_one() {
        let mut legacy = controller();
        legacy
            .prepare(
                op("op-v13-compatible", 1),
                alice(),
                DeviceCapability::Shell,
                1,
            )
            .unwrap();
        let v13 = legacy
            .snapshot_for_restart_compatible_with(MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION)
            .unwrap();
        assert_eq!(
            v13.schema_version,
            MUTATION_RESUME_EXECUTION_SAFETY_SCHEMA_VERSION
        );
        AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            v13,
        )
        .unwrap();

        let mut current = controller();
        current
            .prepare_with_metadata(
                op("op-corrupt-target", 2),
                alice(),
                DeviceCapability::TerminateApplication,
                OperationAdmissionMetadata {
                    audit: OperationAuditMetadata::empty(),
                    request_fingerprint: None,
                    evidence_envelope: None,
                    recovery_target: Some(OperationRecoveryTarget::ApplicationProcess {
                        process_id: 9,
                        application: "KaruPic".into(),
                    }),
                    semantic_constraint: None,
                },
                2,
            )
            .unwrap();
        let mut corrupt = current.snapshot_for_restart();
        corrupt.operations[0].recovery_target = Some(OperationRecoveryTarget::ApplicationProcess {
            process_id: 9,
            application: String::new(),
        });
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                corrupt,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));

        let mut mismatch = current.snapshot_for_restart();
        mismatch.operations[0].recovery_target = Some(OperationRecoveryTarget::ApplicationLaunch {
            identifier: Some("jp.ksk.karupic".into()),
            name: None,
        });
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 8,
                },
                mismatch,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn semantic_constraint_v12_persists_exact_bounded_evidence_and_blocks_lossy_downgrade() {
        let mut ledger = AuthoritativeOperationController::new(AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 2,
        })
        .unwrap();
        let operation = OperationRef {
            device_id: "dev-semantic".into(),
            device_generation: 7,
            operation_id: "op-semantic-v12".into(),
        };
        let metadata = OperationAdmissionMetadata {
            audit: OperationAuditMetadata::empty(),
            request_fingerprint: None,
            evidence_envelope: None,
            recovery_target: None,
            semantic_constraint: Some(SemanticConstraintAdmissionEvidence {
                revision: 12,
                snapshot_digest: "a".repeat(64),
                kind: "type_text_max_utf8_bytes".into(),
                rule_id: "text-small".into(),
            }),
        };
        ledger
            .prepare_with_metadata(
                operation.clone(),
                alice(),
                DeviceCapability::TypeText,
                metadata,
                100,
            )
            .unwrap();

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        let evidence = snapshot.operations[0].semantic_constraint.as_ref().unwrap();
        assert_eq!(evidence.revision, 12);
        assert_eq!(evidence.snapshot_digest, "a".repeat(64));
        assert_eq!(evidence.kind, "type_text_max_utf8_bytes");
        assert_eq!(evidence.rule_id, "text-small");
        assert!(matches!(
            ledger.snapshot_for_restart_compatible_with(
                REPLAY_TOMBSTONE_EXECUTION_SAFETY_SCHEMA_VERSION
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));

        let restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 2,
            },
            snapshot.clone(),
        )
        .unwrap();
        assert_eq!(
            restored.snapshot_for_restart().operations[0].semantic_constraint,
            snapshot.operations[0].semantic_constraint
        );

        let mut mismatched = snapshot;
        mismatched.operations[0]
            .semantic_constraint
            .as_mut()
            .unwrap()
            .kind = "browser_navigate_requested_origins".into();
        assert!(matches!(
            AuthoritativeOperationController::restore_after_restart(
                AdmissionLimits {
                    max_global_active: 1,
                    max_queued_per_device: 2,
                },
                mismatched,
            ),
            Err(ExecutionError::InvalidSnapshot)
        ));
    }

    #[test]
    fn type_text_reconciliation_distinguishes_no_effect_uncommitted_and_committed() {
        fn indeterminate_type_text(operation_id: &str) -> AuthoritativeOperationController {
            let mut ledger = controller();
            ledger
                .prepare(op(operation_id, 4), alice(), DeviceCapability::TypeText, 1)
                .unwrap();
            ledger
                .mark_dispatched(operation_id, &alice(), 4, 2)
                .unwrap();
            ledger
                .mark_indeterminate(
                    operation_id,
                    &alice(),
                    4,
                    IndeterminateReason::ConnectionLost,
                    3,
                )
                .unwrap();
            ledger
        }

        let mut before_delivery = indeterminate_type_text("op-before-delivery");
        let (_, no_effect_receipt) = before_delivery
            .resolve_indeterminate(
                "op-before-delivery",
                alice(),
                IndeterminateResolution::ConfirmedNotExecuted,
                "independent evidence proved input was not delivered",
                4,
            )
            .unwrap();
        assert_eq!(
            no_effect_receipt.terminal_state,
            HubOperationState::Cancelled
        );

        let mut after_delivery = indeterminate_type_text("op-after-delivery");
        let (_, partial_receipt) = after_delivery
            .resolve_indeterminate(
                "op-after-delivery",
                alice(),
                IndeterminateResolution::ConfirmedEffectAppliedUncommitted,
                "independent evidence proved text was present without submit",
                4,
            )
            .unwrap();
        assert_eq!(partial_receipt.terminal_state, HubOperationState::Completed);
        assert_eq!(
            after_delivery.resolutions()[0].decision,
            IndeterminateResolution::ConfirmedEffectAppliedUncommitted
        );
        assert!(matches!(
            after_delivery
                .snapshot_for_restart_compatible_with(RETIREMENT_EXECUTION_SAFETY_SCHEMA_VERSION),
            Err(ExecutionError::InvalidSnapshot)
        ));
        let snapshot = after_delivery.snapshot_for_restart();
        let mut restored = AuthoritativeOperationController::restore_after_restart(
            AdmissionLimits {
                max_global_active: 1,
                max_queued_per_device: 8,
            },
            snapshot,
        )
        .unwrap();
        assert_eq!(
            restored.prepare(
                op("op-after-delivery", 5),
                alice(),
                DeviceCapability::TypeText,
                5,
            ),
            Err(ExecutionError::OperationReplay)
        );

        let mut after_submit = indeterminate_type_text("op-after-submit");
        let (_, committed_receipt) = after_submit
            .resolve_indeterminate(
                "op-after-submit",
                alice(),
                IndeterminateResolution::ConfirmedCompleted,
                "independent evidence proved submit committed the intended effect",
                4,
            )
            .unwrap();
        assert_eq!(
            committed_receipt.terminal_state,
            HubOperationState::Completed
        );
    }

    #[test]
    fn partial_effect_resolution_is_restricted_to_text_input_capabilities() {
        let mut ledger = controller();
        ledger
            .prepare(
                op("op-click", 4),
                alice(),
                DeviceCapability::PointerClick,
                1,
            )
            .unwrap();
        ledger.mark_dispatched("op-click", &alice(), 4, 2).unwrap();
        ledger
            .mark_indeterminate(
                "op-click",
                &alice(),
                4,
                IndeterminateReason::ConnectionLost,
                3,
            )
            .unwrap();

        assert_eq!(
            ledger.resolve_indeterminate(
                "op-click",
                alice(),
                IndeterminateResolution::ConfirmedEffectAppliedUncommitted,
                "not a valid commit model for pointer click",
                4,
            ),
            Err(ExecutionError::InvalidTransition)
        );
        assert_eq!(
            ledger.state("op-click"),
            Some(HubOperationState::Indeterminate)
        );
        assert!(ledger.quarantine("desktop-a").is_some());
    }

    #[test]
    fn hub_pre_enqueue_non_delivery_is_terminal_idempotent_and_v15_only() {
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut ledger = controller();
        let binding = OperationDispatchBinding::new(7, "grant-pre-enqueue").unwrap();
        ledger
            .prepare(op("op-pre-enqueue", 4), alice(), DeviceCapability::Shell, 1)
            .unwrap();
        ledger
            .mark_dispatched_with_binding("op-pre-enqueue", &alice(), 4, Some(binding.clone()), 2)
            .unwrap();

        let (next, receipt) = ledger
            .resolve_hub_pre_enqueue_non_delivery(
                "op-pre-enqueue",
                &alice(),
                4,
                &binding,
                ExecutionEvidence::HubOutboundClosedBeforeEnqueue,
                3,
            )
            .unwrap();
        assert_eq!(next, CompletionDecision::Idle);
        assert_eq!(receipt.terminal_state, HubOperationState::Cancelled);
        assert_eq!(
            receipt.evidence,
            ExecutionEvidence::HubOutboundClosedBeforeEnqueue
        );
        assert_eq!(
            ledger.state("op-pre-enqueue"),
            Some(HubOperationState::Cancelled)
        );
        assert!(ledger.quarantine("desktop-a").is_none());
        assert_eq!(ledger.auto_resolutions().len(), 1);

        let (_, duplicate) = ledger
            .resolve_hub_pre_enqueue_non_delivery(
                "op-pre-enqueue",
                &alice(),
                4,
                &binding,
                ExecutionEvidence::HubOutboundClosedBeforeEnqueue,
                4,
            )
            .unwrap();
        assert_eq!(duplicate, receipt);
        assert_eq!(ledger.auto_resolutions().len(), 1);

        let snapshot = ledger.snapshot_for_restart();
        assert_eq!(snapshot.schema_version, EXECUTION_SAFETY_SCHEMA_VERSION);
        assert_eq!(
            ledger.snapshot_for_restart_compatible_with(
                RECOVERY_TARGET_EXECUTION_SAFETY_SCHEMA_VERSION,
            ),
            Err(ExecutionError::InvalidSnapshot)
        );

        let restored =
            AuthoritativeOperationController::restore_after_restart(limits, snapshot).unwrap();
        assert_eq!(
            restored.state("op-pre-enqueue"),
            Some(HubOperationState::Cancelled)
        );
        assert_eq!(
            restored.receipt("op-pre-enqueue").unwrap().evidence,
            ExecutionEvidence::HubOutboundClosedBeforeEnqueue
        );
        assert_eq!(restored.auto_resolutions().len(), 1);
    }

    #[test]
    fn failed_pre_enqueue_checkpoint_commit_leaves_live_dispatch_fail_closed() {
        let limits = AdmissionLimits {
            max_global_active: 1,
            max_queued_per_device: 8,
        };
        let mut live = controller();
        let binding = OperationDispatchBinding::new(7, "grant-pre-enqueue-persist").unwrap();
        live.prepare(
            op("op-pre-enqueue-persist", 4),
            alice(),
            DeviceCapability::Shell,
            1,
        )
        .unwrap();
        live.mark_dispatched_with_binding(
            "op-pre-enqueue-persist",
            &alice(),
            4,
            Some(binding.clone()),
            2,
        )
        .unwrap();

        // The Hub resolves a clone and persists it before swapping live state.
        // If checkpoint publication fails, this candidate is discarded.
        let mut candidate = live.clone();
        candidate
            .resolve_hub_pre_enqueue_non_delivery(
                "op-pre-enqueue-persist",
                &alice(),
                4,
                &binding,
                ExecutionEvidence::HubEncodeFailedBeforeEnqueue,
                3,
            )
            .unwrap();
        assert_eq!(
            candidate.state("op-pre-enqueue-persist"),
            Some(HubOperationState::Cancelled)
        );
        assert_eq!(
            live.state("op-pre-enqueue-persist"),
            Some(HubOperationState::Dispatched)
        );
        assert!(live.auto_resolutions().is_empty());

        // A restart from the last durable live snapshot remains conservative.
        let restored = AuthoritativeOperationController::restore_after_restart(
            limits,
            live.snapshot_for_restart(),
        )
        .unwrap();
        assert_eq!(
            restored.state("op-pre-enqueue-persist"),
            Some(HubOperationState::Indeterminate)
        );
        let quarantine = restored.quarantine("desktop-a").unwrap();
        assert_eq!(quarantine.operation_id, "op-pre-enqueue-persist");
        assert_eq!(
            quarantine.reason,
            IndeterminateReason::HubRestartAfterDispatch
        );
        assert!(restored.auto_resolutions().is_empty());
    }

    #[test]
    fn hub_pre_enqueue_non_delivery_rejects_wrong_fence_or_non_hub_evidence() {
        let mut ledger = controller();
        let binding = OperationDispatchBinding::new(7, "grant-pre-enqueue").unwrap();
        ledger
            .prepare(
                op("op-pre-enqueue-fence", 4),
                alice(),
                DeviceCapability::Shell,
                1,
            )
            .unwrap();
        ledger
            .mark_dispatched_with_binding(
                "op-pre-enqueue-fence",
                &alice(),
                4,
                Some(binding.clone()),
                2,
            )
            .unwrap();

        let wrong_binding = OperationDispatchBinding::new(8, "grant-pre-enqueue-other").unwrap();
        assert_eq!(
            ledger.resolve_hub_pre_enqueue_non_delivery(
                "op-pre-enqueue-fence",
                &alice(),
                4,
                &wrong_binding,
                ExecutionEvidence::HubEncodeFailedBeforeEnqueue,
                3,
            ),
            Err(ExecutionError::OwnershipFenceMismatch)
        );
        assert_eq!(
            ledger.resolve_hub_pre_enqueue_non_delivery(
                "op-pre-enqueue-fence",
                &alice(),
                4,
                &binding,
                ExecutionEvidence::VerifiedRemoteError,
                3,
            ),
            Err(ExecutionError::InvalidOperation)
        );
        assert_eq!(
            ledger.state("op-pre-enqueue-fence"),
            Some(HubOperationState::Dispatched)
        );
        assert!(ledger.auto_resolutions().is_empty());
    }

    proptest! {
        #[test]
        fn stale_owner_or_generation_can_never_finalize(
            stale_generation in 1_u64..100_u64,
            use_competing_owner in any::<bool>(),
        ) {
            prop_assume!(stale_generation != 7 || use_competing_owner);
            let mut ledger = controller();
            ledger
                .prepare(op("op-prop-fence", 7), alice(), DeviceCapability::Shell, 1)
                .unwrap();
            ledger
                .mark_dispatched("op-prop-fence", &alice(), 7, 2)
                .unwrap();
            let owner = if use_competing_owner { bob() } else { alice() };
            let result = ledger.finalize(
                "op-prop-fence",
                &owner,
                stale_generation,
                HubOperationState::Completed,
                ExecutionEvidence::VerifiedAgentResult,
                3,
            );
            prop_assert_eq!(result, Err(ExecutionError::OwnershipFenceMismatch));
            prop_assert_eq!(ledger.state("op-prop-fence"), Some(HubOperationState::Dispatched));
        }

        #[test]
        fn quarantine_blocks_arbitrary_competing_principals_and_generations(
            generation in 2_u64..100_u64,
            subject in "[a-z]{1,12}",
        ) {
            let mut ledger = controller();
            ledger
                .prepare(op("op-prop-ambiguous", 1), alice(), DeviceCapability::PointerDrag, 1)
                .unwrap();
            ledger
                .mark_dispatched("op-prop-ambiguous", &alice(), 1, 2)
                .unwrap();
            ledger
                .mark_indeterminate(
                    "op-prop-ambiguous",
                    &alice(),
                    1,
                    IndeterminateReason::ConnectionLost,
                    3,
                )
                .unwrap();

            let principal = OperationOwner::new("https://issuer", subject).unwrap();
            let result = ledger.prepare(
                op("op-prop-next", generation),
                principal,
                DeviceCapability::Shell,
                4,
            );
            prop_assert_eq!(
                result.unwrap_err(),
                ExecutionError::DeviceIndeterminate {
                    operation_id: "op-prop-ambiguous".into(),
                }
            );
            prop_assert_eq!(ledger.state("op-prop-ambiguous"), Some(HubOperationState::Indeterminate));
        }
    }
}
