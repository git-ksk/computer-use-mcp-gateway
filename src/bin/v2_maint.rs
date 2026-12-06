use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use computer_use_mcp_gateway::{
    mutation_authority::{
        MutationAuthorityRole, initialize_mutation_authority, inspect_mutation_authority,
        switch_mutation_authority_guarded,
    },
    v2_execution_safety::RetirementPolicy,
    v2_handoff_control::{LocalHandoffControlRequest, exchange_unix_handoff_control},
    v2_incident_brief::{build_incident_brief_read_only, render_incident_brief_text},
    v2_m0_execution::IndeterminateResolution,
    v2_m1_keys::{KeyMaterialError, load_secret_text},
    v2_maintenance::{
        audit_reconciliation_read_only, clear_managed_job_fail_closed_offline,
        compare_quarantined_request_read_only, inspect_auto_resolutions_read_only,
        inspect_managed_job_safety_read_only, inspect_quarantines_read_only,
        resolve_indeterminate_offline, retire_indeterminate_offline,
    },
    v2_upgrade_transaction::{read_upgrade_transaction, upgrade_transaction_path},
};
use std::path::PathBuf;

const MAX_AUDIT_FINGERPRINT_SECRET_BYTES: u64 = 4 * 1024;
const MAX_CANDIDATE_REQUEST_BYTES: u64 = 256 * 1024;
const MAX_INCIDENT_DIAGNOSTICS_BYTES: u64 = 64 * 1024;
const MIN_AUDIT_FINGERPRINT_SECRET_BYTES: usize = 32;

fn handoff_is_idle(socket: &std::path::Path) -> bool {
    match exchange_unix_handoff_control(socket, &LocalHandoffControlRequest::Status) {
        Ok(response) if response.ok => response.status.is_some_and(|status| {
            status.active.is_none()
                && !status.recovery_required
                && !status.resume_requested
                && !status.faulted
        }),
        _ => false,
    }
}

#[derive(Debug, Parser)]
#[command(name = "v2_maint")]
#[command(about = "Offline operator maintenance for durable V2 Hub state")]
#[command(version = env!("CUMG_BUILD_VERSION"))]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Resolve one durable indeterminate operation while the Hub is stopped.
    Resolve {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long, value_enum)]
        decision: ResolutionDecision,
        /// Audit metadata only; never include commands, results, desktop content, or secrets.
        #[arg(long)]
        evidence: String,
    },
    /// Retire one policy-eligible unknowable indeterminate operation while the Hub is stopped.
    /// This clears quarantine without asserting success/non-execution and never replays the old work.
    RetireIndeterminate {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long)]
        operation_id: String,
        /// Explicitly pin the reviewed retirement policy; future policies are never selected implicitly.
        #[arg(long, value_enum)]
        policy: RetirementPolicyArg,
        /// Bounded audit rationale only; never include commands, results, desktop content, URLs, or secrets.
        #[arg(long)]
        reason: String,
    },
    /// Inspect durable quarantine metadata without resolving or dispatching work.
    InspectQuarantine {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        /// Optionally restrict output to one stable device ID.
        #[arg(long)]
        device_id: Option<String>,
    },
    /// Inspect Agent-local managed-job termination safety without changing state.
    InspectManagedJobSafety {
        #[arg(long, env = "CUMG_V2_AGENT_STATE_DIR")]
        agent_state_dir: PathBuf,
    },
    /// Clear persisted managed-job fail-closed state while the Agent is stopped.
    /// Use only after independent operator evidence proves no orphan managed process remains.
    ClearManagedJobFailClosed {
        #[arg(long, env = "CUMG_V2_AGENT_STATE_DIR")]
        agent_state_dir: PathBuf,
        /// Bounded audit rationale only; never include argv, cwd, env, output, or secrets.
        #[arg(long)]
        evidence: String,
    },
    /// Inspect bounded self-reconciliation history without exposing raw requests or results.
    InspectReconciliationHistory {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        /// Optionally restrict output to one stable device ID.
        #[arg(long)]
        device_id: Option<String>,
    },
    /// Audit one quarantine against durable Hub and Agent reconciliation evidence.
    /// This is inspection-only and never resolves, retries, replays, signs, or dispatches work.
    AuditReconciliation {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, env = "CUMG_V2_AGENT_STATE_DIR")]
        agent_state_dir: PathBuf,
        #[arg(long)]
        operation_id: String,
    },
    /// Produce one read-only operator incident brief from the authoritative reconciliation audit.
    /// Optional diagnostics are bounded observational findings and can never create recovery authority.
    IncidentBrief {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, env = "CUMG_V2_AGENT_STATE_DIR")]
        agent_state_dir: PathBuf,
        #[arg(long)]
        operation_id: String,
        /// Optional shared mutation-authority directory; inspection is read-only.
        #[arg(long, env = "CUMG_MUTATION_AUTHORITY_DIR")]
        mutation_authority_dir: Option<PathBuf>,
        /// Owner-private schema-v1 JSON containing only allowlisted diagnostic findings.
        #[arg(long)]
        diagnostics_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "json")]
        format: IncidentBriefFormat,
    },
    /// Compare one local candidate shell/process/text-input request to a quarantined request.
    /// Output is only same_request, different_request, or unavailable; request content
    /// and the keyed fingerprint are never printed.
    CompareQuarantineRequest {
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long, value_enum)]
        tool: CandidateTool,
        /// Private JSON file containing the candidate tool arguments.
        #[arg(long)]
        request_file: PathBuf,
        #[arg(long, env = "CUMG_V2_AUDIT_FINGERPRINT_SECRET_FILE")]
        fingerprint_secret_file: Option<PathBuf>,
    },
    /// Inspect the latest durable single-Mac upgrade transaction. This is read-only and never resumes maintenance.
    UpgradeStatus {
        /// Override the install root used to locate v2/maintenance/upgrade-transaction.json.
        #[arg(long, env = "CUMG_V2_INSTALL_ROOT")]
        install_root: Option<PathBuf>,
        /// Override the exact transaction file. Mainly useful for recovery tooling/tests.
        #[arg(long, env = "CUMG_V2_UPGRADE_TRANSACTION_FILE")]
        transaction_file: Option<PathBuf>,
    },
    /// Initialize the private shared V1/V2 mutation-authority state.
    MutationAuthorityInit {
        #[arg(long, env = "CUMG_MUTATION_AUTHORITY_DIR")]
        authority_dir: PathBuf,
        #[arg(long, value_enum)]
        owner: MutationAuthorityRoleArg,
    },
    /// Inspect the shared mutation owner without changing authority.
    MutationAuthorityStatus {
        #[arg(long, env = "CUMG_MUTATION_AUTHORITY_DIR")]
        authority_dir: PathBuf,
    },
    /// CAS-switch the shared mutation owner after proving V2 has no quarantine and Handoff is idle.
    MutationAuthoritySwitch {
        #[arg(long, env = "CUMG_MUTATION_AUTHORITY_DIR")]
        authority_dir: PathBuf,
        #[arg(long, value_enum)]
        from: MutationAuthorityRoleArg,
        #[arg(long, value_enum)]
        to: MutationAuthorityRoleArg,
        #[arg(long, env = "CUMG_V2_HUB_STATE_DIR")]
        hub_state_dir: PathBuf,
        #[arg(long, env = "CUMG_V2_HANDOFF_CONTROL_SOCKET")]
        handoff_control_socket: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MutationAuthorityRoleArg {
    #[value(name = "v1")]
    V1,
    #[value(name = "v2")]
    V2,
}

impl From<MutationAuthorityRoleArg> for MutationAuthorityRole {
    fn from(value: MutationAuthorityRoleArg) -> Self {
        match value {
            MutationAuthorityRoleArg::V1 => Self::V1,
            MutationAuthorityRoleArg::V2 => Self::V2,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IncidentBriefFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CandidateTool {
    #[value(name = "shell")]
    Shell,
    #[value(name = "execute_process")]
    ExecuteProcess,
    #[value(name = "type_text")]
    TypeText,
}

impl CandidateTool {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::ExecuteProcess => "execute_process",
            Self::TypeText => "type_text",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RetirementPolicyArg {
    #[value(name = "transient_ui_interaction_v1")]
    TransientUiInteractionV1,
}

impl From<RetirementPolicyArg> for RetirementPolicy {
    fn from(value: RetirementPolicyArg) -> Self {
        match value {
            RetirementPolicyArg::TransientUiInteractionV1 => Self::TransientUiInteractionV1,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ResolutionDecision {
    #[value(name = "confirmed_completed")]
    Completed,
    #[value(name = "confirmed_not_executed")]
    NotExecuted,
    #[value(name = "confirmed_effect_applied_uncommitted")]
    EffectAppliedUncommitted,
}

impl From<ResolutionDecision> for IndeterminateResolution {
    fn from(value: ResolutionDecision) -> Self {
        match value {
            ResolutionDecision::Completed => Self::ConfirmedCompleted,
            ResolutionDecision::NotExecuted => Self::ConfirmedNotExecuted,
            ResolutionDecision::EffectAppliedUncommitted => Self::ConfirmedEffectAppliedUncommitted,
        }
    }
}

fn main() -> Result<()> {
    let _observability = computer_use_mcp_gateway::v2_observability::init("cumg-v2-maint")?;
    let args = Args::parse();
    match args.command {
        Command::Resolve {
            state_dir,
            operation_id,
            decision,
            evidence,
        } => {
            let result =
                resolve_indeterminate_offline(&state_dir, &operation_id, decision.into(), evidence)
                    .context("offline quarantine resolution failed")?;
            computer_use_mcp_gateway::v2_observability::quarantine_resolved();
            tracing::info!(
                event = "v2_quarantine_resolved",
                operation_id = %result.receipt.operation.operation_id,
                device_id = %result.receipt.operation.device_id,
                generation = result.receipt.operation.device_generation,
                capability = computer_use_mcp_gateway::v2_observability::capability_name(result.receipt.capability),
                outcome = computer_use_mcp_gateway::v2_observability::resolution_name(&result.resolution.decision),
                resolver = "local_maintenance_operator",
                "indeterminate operation explicitly resolved offline; quarantine cleared"
            );
            println!(
                "resolved operation={} device={} generation={} terminal_state={:?}",
                result.receipt.operation.operation_id,
                result.receipt.operation.device_id,
                result.receipt.operation.device_generation,
                result.receipt.terminal_state,
            );
        }
        Command::RetireIndeterminate {
            state_dir,
            operation_id,
            policy,
            reason,
        } => {
            let result =
                retire_indeterminate_offline(&state_dir, &operation_id, policy.into(), reason)
                    .context("offline indeterminate retirement failed")?;
            tracing::info!(
                event = "v2_quarantine_retired",
                operation_id = %result.retirement.operation.operation_id,
                device_id = %result.retirement.operation.device_id,
                generation = result.retirement.operation.device_generation,
                authorized_generation = result.retirement.authorized_device_generation,
                capability = computer_use_mcp_gateway::v2_observability::capability_name(result.retirement.capability),
                outcome = "indeterminate",
                disposition = "retired",
                resolver = "local_maintenance_operator",
                replayed = false,
                "indeterminate operation retired offline without replay; quarantine cleared"
            );
            println!(
                "retired operation={} device={} generation={} authorized_generation={} outcome=indeterminate replayed=false",
                result.retirement.operation.operation_id,
                result.retirement.operation.device_id,
                result.retirement.operation.device_generation,
                result.retirement.authorized_device_generation,
            );
        }
        Command::InspectQuarantine {
            state_dir,
            device_id,
        } => {
            let report = inspect_quarantines_read_only(&state_dir, device_id.as_deref())
                .context("read-only quarantine inspection failed")?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::InspectManagedJobSafety { agent_state_dir } => {
            let report = inspect_managed_job_safety_read_only(&agent_state_dir)
                .context("read-only managed-job safety inspection failed")?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::ClearManagedJobFailClosed {
            agent_state_dir,
            evidence,
        } => {
            let result = clear_managed_job_fail_closed_offline(&agent_state_dir, evidence)
                .context("offline managed-job fail-closed clear failed")?;
            tracing::warn!(
                event = "v2_managed_job_fail_closed_cleared",
                device_id = %result.device_id,
                outcome = "operator_resolved",
                evidence_supplied = true,
                "offline operator explicitly cleared managed-job fail-closed state after independent verification"
            );
            println!(
                "cleared managed_job_fail_closed device={} checkpoint={}",
                result.device_id,
                result.checkpoint.display(),
            );
        }
        Command::InspectReconciliationHistory {
            state_dir,
            device_id,
        } => {
            let report = inspect_auto_resolutions_read_only(&state_dir, device_id.as_deref())
                .context("read-only reconciliation history inspection failed")?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::AuditReconciliation {
            state_dir,
            agent_state_dir,
            operation_id,
        } => {
            let report =
                audit_reconciliation_read_only(&state_dir, &agent_state_dir, &operation_id)
                    .context("read-only reconciliation readiness audit failed")?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::IncidentBrief {
            state_dir,
            agent_state_dir,
            operation_id,
            mutation_authority_dir,
            diagnostics_file,
            format,
        } => {
            let diagnostics_text = diagnostics_file
                .as_deref()
                .map(|path| {
                    load_secret_text(path, MAX_INCIDENT_DIAGNOSTICS_BYTES)
                        .context("failed to load private bounded incident diagnostics")
                })
                .transpose()?;
            let brief = build_incident_brief_read_only(
                &state_dir,
                &agent_state_dir,
                &operation_id,
                mutation_authority_dir.as_deref(),
                diagnostics_text.as_deref(),
            )
            .context("read-only incident brief generation failed")?;
            match format {
                IncidentBriefFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&brief)?);
                }
                IncidentBriefFormat::Text => println!("{}", render_incident_brief_text(&brief)),
            }
        }
        Command::UpgradeStatus {
            install_root,
            transaction_file,
        } => {
            let path = match transaction_file {
                Some(path) => path,
                None => {
                    let root = match install_root {
                        Some(root) => root,
                        None => {
                            let home = std::env::var_os("HOME").context(
                                "HOME is required to locate the default CUMG install root",
                            )?;
                            PathBuf::from(home)
                                .join("Library/Application Support/computer-use-mcp-gateway")
                        }
                    };
                    upgrade_transaction_path(&root)
                }
            };
            let status = read_upgrade_transaction(&path)
                .context("read-only upgrade transaction inspection failed")?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::MutationAuthorityInit {
            authority_dir,
            owner,
        } => {
            let status = initialize_mutation_authority(&authority_dir, owner.into())
                .context("shared mutation authority initialization failed")?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::MutationAuthorityStatus { authority_dir } => {
            let status = inspect_mutation_authority(&authority_dir)
                .context("shared mutation authority inspection failed")?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::MutationAuthoritySwitch {
            authority_dir,
            from,
            to,
            hub_state_dir,
            handoff_control_socket,
        } => {
            let quarantine = inspect_quarantines_read_only(&hub_state_dir, None)
                .context("V2 quarantine preflight for mutation authority switch failed")?;
            ensure!(
                quarantine.quarantines.is_empty(),
                "mutation authority switch refused while V2 quarantine is non-empty"
            );
            let status =
                switch_mutation_authority_guarded(&authority_dir, from.into(), to.into(), || {
                    handoff_is_idle(&handoff_control_socket)
                })
                .context(
                    "shared mutation authority switch failed or Handoff was not provably idle",
                )?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::CompareQuarantineRequest {
            state_dir,
            operation_id,
            tool,
            request_file,
            fingerprint_secret_file,
        } => {
            let request_text = load_secret_text(&request_file, MAX_CANDIDATE_REQUEST_BYTES)
                .context("failed to load private candidate request file")?;
            let candidate_request = serde_json::from_str(&request_text)
                .context("candidate request file must contain one JSON object")?;
            // An absent or removed key cannot establish candidate equality.
            // Unsafe permissions, malformed keys and other I/O failures remain errors.
            let fingerprint_secret = match fingerprint_secret_file {
                None => String::new(),
                Some(path) => match load_secret_text(&path, MAX_AUDIT_FINGERPRINT_SECRET_BYTES) {
                    Ok(secret) => {
                        ensure!(
                            secret.len() >= MIN_AUDIT_FINGERPRINT_SECRET_BYTES,
                            "audit fingerprint secret must contain at least 32 bytes"
                        );
                        secret
                    }
                    Err(KeyMaterialError::Io(error))
                        if error.kind() == std::io::ErrorKind::NotFound =>
                    {
                        String::new()
                    }
                    Err(error) => {
                        return Err(error).context("failed to load audit fingerprint secret");
                    }
                },
            };
            let comparison = compare_quarantined_request_read_only(
                &state_dir,
                &operation_id,
                tool.as_str(),
                candidate_request,
                fingerprint_secret.as_bytes(),
            )
            .context("read-only quarantined-request comparison failed")?;
            println!("{}", serde_json::to_string(&comparison)?);
        }
    }
    Ok(())
}
