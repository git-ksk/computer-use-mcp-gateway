use clap::Parser;
use computer_use_mcp_gateway::v2_doctor::{
    DoctorConfig, default_single_mac_recovery_key_file, local_storage_observation, run_doctor,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(name = "v2_doctor")]
#[command(about = "Privacy-bounded diagnostics for a single-Mac CUMG V2 deployment")]
#[command(version = env!("CUMG_BUILD_VERSION"))]
struct Args {
    #[arg(long, env = "CUMG_V2_INSTALL_ROOT")]
    install_root: Option<PathBuf>,
    #[arg(long, env = "CUMG_V2_RUN_ROOT")]
    run_root: Option<PathBuf>,
    #[arg(long)]
    hub_state_dir: Option<PathBuf>,
    #[arg(long)]
    agent_state_dir: Option<PathBuf>,
    #[arg(long)]
    runtime_manifest: Option<PathBuf>,
    #[arg(long)]
    binary_dir: Option<PathBuf>,
    #[arg(long, default_value = "com.github.git-ksk.cumg-v2-hub")]
    hub_launchd_label: String,
    #[arg(long, default_value = "com.github.git-ksk.cumg-v2-agent")]
    agent_launchd_label: String,
    #[arg(long, default_value = "com.github.git-ksk.cumg-v2-grant-signer")]
    grant_signer_launchd_label: String,
    #[arg(long)]
    grant_signer_socket: Option<PathBuf>,
    #[arg(long)]
    tls_server_certificate: Option<PathBuf>,
    #[arg(long)]
    tls_root_certificate: Option<PathBuf>,
    #[arg(long)]
    cua_command: Option<PathBuf>,
    #[arg(long)]
    expected_cua_version: Option<String>,
    #[arg(long, env = "CUMG_V2_CUA_TOOL_TIMEOUT_SECS", default_value_t = 30)]
    cua_tool_timeout_secs: u64,
    #[arg(long, env = "CUMG_MUTATION_AUTHORITY_DIR")]
    mutation_authority_dir: Option<PathBuf>,
    /// Optional private local Handoff control socket. Status is queried read-only and locator/IDs are omitted.
    #[arg(long, env = "CUMG_V2_HANDOFF_CONTROL_SOCKET")]
    handoff_control_socket: Option<PathBuf>,
    /// Current reviewed one-shot maintenance label. Only this exact label is excluded from stale-job diagnostics.
    #[arg(long, env = "CUMG_V2_MAINTENANCE_JOB_LABEL")]
    maintenance_job_exclude_label: Option<String>,
    /// Owner-private local Secure Enclave sealed recovery-key representation. Read-only diagnostics never create or rotate it.
    #[arg(long, env = "CUMG_V2_RECOVERY_KEY_FILE")]
    recovery_key_file: Option<PathBuf>,
    /// Stable-signed Secure Enclave recovery helper used only for the non-interactive `public` operation.
    #[arg(long, env = "CUMG_V2_RECOVERY_HELPER")]
    recovery_helper: Option<PathBuf>,
    /// Inspect the configured audit key file, not proof that the live Hub loaded it.
    #[arg(long, env = "CUMG_V2_AUDIT_FINGERPRINT_SECRET_FILE")]
    audit_fingerprint_secret_file: Option<PathBuf>,
    /// Local capacity only; never dispatch or open checkpoints.
    #[arg(long)]
    storage_only: bool,
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let home = match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home),
        None => {
            eprintln!("v2_doctor: HOME is unavailable");
            return ExitCode::from(2);
        }
    };
    let root = args
        .install_root
        .unwrap_or_else(|| home.join("Library/Application Support/computer-use-mcp-gateway"));
    if args.storage_only {
        let state = args
            .agent_state_dir
            .unwrap_or_else(|| root.join("v2/state/agent"));
        let observation = local_storage_observation(&state);
        println!("{}", observation);
        return if observation["state_available_bytes"].is_null()
            || observation["temp_available_bytes"].is_null()
        {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }
    let run_root = args
        .run_root
        .unwrap_or_else(|| home.join("Library/Caches/cumg-v2"));
    let binary_dir = args.binary_dir.unwrap_or_else(|| root.join("bin"));
    let config = DoctorConfig {
        audit_fingerprint_secret_file: args.audit_fingerprint_secret_file.or_else(|| {
            computer_use_mcp_gateway::v2_status_collector::read_launchd_environment(
                &home,
                &args.hub_launchd_label,
                "CUMG_V2_AUDIT_FINGERPRINT_SECRET_FILE",
            )
            .map(PathBuf::from)
        }),

        hub_state_dir: args
            .hub_state_dir
            .unwrap_or_else(|| root.join("v2/state/hub")),
        agent_state_dir: args
            .agent_state_dir
            .unwrap_or_else(|| root.join("v2/state/agent")),
        runtime_manifest: args
            .runtime_manifest
            .unwrap_or_else(|| root.join("runtime-manifest.json")),
        binary_dir,
        hub_launchd_label: args.hub_launchd_label,
        agent_launchd_label: args.agent_launchd_label,
        grant_signer_launchd_label: Some(args.grant_signer_launchd_label),
        grant_signer_socket: args
            .grant_signer_socket
            .or_else(|| Some(run_root.join("grant-signer.sock"))),
        tls_server_certificate: args
            .tls_server_certificate
            .or_else(|| Some(root.join("v2/trust/tls-server.pem"))),
        tls_root_certificate: args
            .tls_root_certificate
            .or_else(|| Some(root.join("v2/trust/tls-root.der"))),
        cua_command: args
            .cua_command
            .or_else(|| Some(home.join(".local/bin/cua-driver"))),
        expected_cua_version: args.expected_cua_version,
        cua_tool_timeout_secs: args.cua_tool_timeout_secs,
        mutation_authority_dir: args
            .mutation_authority_dir
            .or_else(|| Some(root.join("mutation-authority"))),
        handoff_control_socket: args.handoff_control_socket,
        maintenance_job_exclude_label: args.maintenance_job_exclude_label,
        recovery_key_file: args
            .recovery_key_file
            .or_else(|| Some(default_single_mac_recovery_key_file(&root, &home))),
        recovery_helper: args
            .recovery_helper
            .or_else(|| Some(root.join("bin/v2_recovery_enclave_helper"))),
    };
    let report = run_doctor(&config);
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("doctor report serializes")
        );
    } else {
        println!("CUMG_V2_DOCTOR overall={}", report.overall);
        println!(
            "READINESS device={} control_plane={} computer_use_observation={} filesystem_observation={} workspace_mutation={} effectful_execution={} browser_effectful_execution={}",
            report.readiness.device,
            report.readiness.lanes.control_plane.as_str(),
            report.readiness.lanes.computer_use_observation.as_str(),
            report.readiness.lanes.filesystem_observation.as_str(),
            report.readiness.lanes.workspace_mutation.as_str(),
            report.readiness.lanes.effectful_execution.as_str(),
            report.readiness.lanes.browser_effectful_execution.as_str()
        );
        println!(
            "RUNTIME_PAIRING runtime_pairing={} operator_tooling={} checkpoint_reader_compatibility={}",
            report.runtime.runtime_pairing.as_str(),
            report.runtime.operator_tooling.as_str(),
            report.runtime.checkpoint_reader_compatibility.as_str()
        );
        println!(
            "ONLINE_RECOVERY readiness={}",
            report.recovery_key_readiness.status.as_str()
        );
        if let Some(action) = &report.readiness.operator_action {
            println!("OPERATOR_ACTION {action}");
        }
        for check in &report.checks {
            println!("{:?} {} {}", check.status, check.name, check.detail);
        }
    }
    ExitCode::from(report.exit_code())
}
