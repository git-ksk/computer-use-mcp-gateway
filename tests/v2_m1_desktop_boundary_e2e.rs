#![cfg(unix)]

use anyhow::{Context, Result, anyhow};
use computer_use_mcp_gateway::{
    v2_execution_safety::{ExecutionEvidence, IndeterminateReason, OperationOwner},
    v2_m0::{DeviceCommand, DeviceIdentity, DeviceResult, GrantAuthority, ShellRequest},
    v2_m0_execution::{HubOperationState, IndeterminateResolution},
    v2_m0_transport::{CancellationDisposition, HubIdentity},
    v2_m1::ReconnectPolicy,
    v2_m1_agent::{AgentService, AgentServiceConfig, CuaAgentConfig},
    v2_m1_grpc::{
        MAX_GRPC_TRANSPORT_MESSAGE_BYTES, proto::agent_control_server::AgentControlServer,
    },
    v2_m1_hub::{HubCommandError, HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
    v2_m1_keys::AgentProvisionedMaterial,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use std::{path::PathBuf, time::Duration};
use tokio::sync::watch;
use tonic::transport::{Identity, Server, ServerTlsConfig};

// This E2E validates the shared desktop ownership/quarantine boundary rather
// than heartbeat timeout precision. The Agent treats 3 missed heartbeat
// intervals as an acknowledgement timeout, so a 50 ms fixture interval turns
// an ordinary hosted-runner fsync/deschedule into a 150 ms reconnect deadline.
// Keep both sides comfortably outside that sub-second timing regime.
const E2E_EVENTUALLY: Duration = Duration::from_secs(10);
const E2E_AGENT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const E2E_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);

fn temp_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "cumg-{name}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

async fn wait_online(handle: &computer_use_mcp_gateway::v2_m1_hub::HubHandle) -> Result<()> {
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while !handle.is_online().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("Agent did not become online")?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_and_cua_share_one_owner_fence_quarantine_and_resolution_boundary() -> Result<()> {
    let cwd = std::env::current_dir()?;
    let state_root = temp_dir("desktop-boundary");
    let hub_state = state_root.join("hub");
    let agent_state = state_root.join("agent");
    std::fs::create_dir_all(&hub_state)?;
    std::fs::create_dir_all(&agent_state)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hub_state, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&agent_state, std::fs::Permissions::from_mode(0o700))?;
    let app_marker = state_root.join("app-launched");
    let ambiguous_click_marker = state_root.join("ambiguous-click");
    let successful_click_marker = state_root.join("successful-click");
    let drag_marker = state_root.join("drag-calls");
    let cancel_marker = state_root.join("drag-cancels");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/mock_cua_mcp_backend.py");

    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_pem = cert.pem();
    let cert_der = cert.der().to_vec();
    let key_pem = signing_key.serialize_pem();
    let device_identity = DeviceIdentity::generate();
    let hub_identity = HubIdentity::generate();
    let grant_authority = GrantAuthority::generate();

    let (hub, handle) = SingleDeviceHub::new(
        HubServiceConfig {
            state_dir: hub_state.clone(),
            heartbeat_timeout: E2E_HEARTBEAT_TIMEOUT,
            max_agent_session_lifetime: Duration::from_secs(60 * 60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 4,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 60,
        },
        HubProvisionedMaterial {
            hub_identity: hub_identity.clone(),
            grant_signer: grant_authority.clone().into(),
            device_verifier: device_identity.verifying_key(),
            device_rotation: None,
        },
    )?;
    let device_id = hub.device_id().to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server = tokio::spawn(async move {
        Server::builder()
            .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)))?
            .add_service(
                AgentControlServer::new(hub)
                    .max_decoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES),
            )
            .serve_with_incoming(incoming)
            .await
    });

    let mut agent = AgentService::new(
        AgentServiceConfig {
            hub_endpoint: format!("https://localhost:{}", address.port()),
            hub_domain: "localhost".into(),
            device_id,
            allowed_file_roots: vec![cwd.clone(), state_root.clone()],
            allowed_write_roots: vec![],
            denied_write_subpaths: vec![],
            allowed_cwd_roots: vec![cwd.clone(), state_root.clone()],
            state_dir: agent_state.clone(),
            ephemeral_data_parent: None,
            heartbeat_interval: E2E_AGENT_HEARTBEAT_INTERVAL,
            reconnect: ReconnectPolicy {
                initial_delay: Duration::from_millis(10),
                max_delay: Duration::from_millis(100),
                max_attempts: 10,
            },
            cua: Some(CuaAgentConfig {
                command: "python3".into(),
                args: vec![
                    fixture.to_string_lossy().into_owned(),
                    "--ambiguous-click-marker".into(),
                    ambiguous_click_marker.to_string_lossy().into_owned(),
                    "--successful-click-marker".into(),
                    successful_click_marker.to_string_lossy().into_owned(),
                    "--drag-marker".into(),
                    drag_marker.to_string_lossy().into_owned(),
                    "--cancel-marker".into(),
                    cancel_marker.to_string_lossy().into_owned(),
                ],
                backend_version: "1.0.0".into(),
                platform: "test".into(),
                revision: 1,
                connect_timeout: Duration::from_secs(3),
                tool_timeout: Duration::from_secs(30),
                reconnect_attempts: 3,
                reconnect_backoff: Duration::from_millis(20),
                mutation_authority_dir: None,
            }),
        },
        AgentProvisionedMaterial {
            device_identity,
            trusted_hub: hub_identity.verifier(),
            grant_verifier: grant_authority.verifier(),
            additional_grant_verifiers: vec![],
            hub_rotation: None,
            tls_root_der: cert_der,
        },
    )?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let agent_task = tokio::spawn(async move { agent.run(shutdown_rx).await });
    wait_online(&handle).await?;
    let initial_generation = handle
        .current_generation()
        .await
        .ok_or_else(|| anyhow!("missing initial Agent generation"))?;

    let alice = OperationOwner::new("https://issuer.example", "alice")?;
    let bob = OperationOwner::new("https://issuer.example", "bob")?;

    // Native shell and Cua both enter through `start_command_as`, so the same
    // operation owner/fence is used instead of separate shell and GUI ownership.
    let shell = handle
        .start_command_as(
            alice.clone(),
            DeviceCommand::Shell {
                request: ShellRequest {
                    command: format!("printf app-launched > '{}'", app_marker.display()),
                    cwd: cwd.to_string_lossy().into_owned(),
                    env: vec![],
                    timeout_ms: 5_000,
                },
            },
        )
        .await
        .context("shell command admission lost the Agent session")?
        .wait()
        .await
        .context("shell command result lost the Agent session")?;
    assert!(app_marker.is_file());
    assert_eq!(shell.receipt.owner, alice);
    assert_eq!(shell.receipt.terminal_state, HubOperationState::Completed);
    assert_eq!(
        shell.receipt.evidence,
        ExecutionEvidence::VerifiedAgentResult
    );

    // Real HTTP northbound -> signed Hub/Agent -> actual private staging
    // brokers with deterministic Cua-shaped browser responses. No physical
    // browser, real user file, or production state is involved.
    use computer_use_mcp_gateway::{
        v2_m0::DeviceCapability,
        v2_m0_trust::ClientAuthorizationPolicy,
        v2_m1_northbound::{TrustedProxyConfig, V2NorthboundMcp, build_trusted_proxy_router},
    };
    use serde_json::{Value, json};
    let proxy = TrustedProxyConfig::new(
        "https://hub.example/mcp",
        "https://access.example",
        "transfer-fixture",
    )?;
    let mut policy = ClientAuthorizationPolicy::default();
    for capability in [
        DeviceCapability::BrowserInspect,
        DeviceCapability::BrowserUploadFile,
        DeviceCapability::BrowserDownload,
    ] {
        policy.allow_device_capability(proxy.principal(), handle.device_id(), capability);
    }
    let router = build_trusted_proxy_router(V2NorthboundMcp::new(handle.clone(), policy), proxy);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/mcp", listener.local_addr()?);
    let transfer_server = tokio::spawn(async move { axum::serve(listener, router).await });
    let client = reqwest::Client::new();
    let transfer_rpc = |name: &str, arguments: Value| {
        let request = client.post(&endpoint)
            .header("Origin", "https://hub.example")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", name)
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                "name":name,"arguments":arguments,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
            }}));
        async move { Ok::<Value, anyhow::Error>(request.send().await?.json().await?) }
    };
    let transfer_payload = |body: Value| -> Result<Value> {
        anyhow::ensure!(
            body.get("error").is_none() && body["result"]["isError"] != true,
            "fixture transfer RPC refused: {body}"
        );
        let content = body["result"]["content"]
            .as_array()
            .context("transfer content")?;
        let text = content
            .iter()
            .find_map(|part| part["text"].as_str())
            .context("transfer text")?;
        Ok(serde_json::from_str(text)?)
    };
    let retired = transfer_payload(transfer_rpc("open_interaction_context", json!({})).await?)?;
    let sentinel = transfer_payload(transfer_rpc("open_interaction_context", json!({})).await?)?;
    let retired_id = &retired["context_id"];
    let sentinel_id = &sentinel["context_id"];
    let stage = |context: &Value| {
        transfer_rpc(
            "browser_stage_upload_file",
            json!({"context_id":context,"file_name":"fixture.txt","data_base64":"YWJj"}),
        )
    };
    let old_upload = transfer_payload(stage(retired_id).await?)?;
    let keep_upload = transfer_payload(stage(sentinel_id).await?)?;
    let bind = transfer_payload(
        transfer_rpc(
            "browser_bind",
            json!({"context_id":retired_id,"process_id":101,"window_id":77}),
        )
        .await?,
    )?;
    let target = &bind["target_ref"];
    let tab = &bind["tabs"][0]["tab_ref"];
    let snap = transfer_payload(transfer_rpc("browser_inspect", json!({"context_id":retired_id,"target_ref":target,"tab_ref":tab,"include_screenshot":false})).await?)?;
    let action = &snap["action_refs"][0]["element_ref"];
    let downloaded = transfer_payload(transfer_rpc("browser_download_file", json!({"context_id":retired_id,"target_ref":target,"tab_ref":tab,"element_ref":action,"destination_name":"fixture.txt","max_bytes":1024,"overwrite":false})).await?)?;
    assert_eq!(downloaded["data_base64"], "Zml4dHVyZS1kb3dubG9hZA==");
    let upload_root = agent_state.join("browser-upload-staging");
    let download_root = agent_state.join("browser-download-staging");
    assert_eq!(std::fs::read_dir(&upload_root)?.count(), 2);
    assert_eq!(std::fs::read_dir(&download_root)?.count(), 1);
    let closed = transfer_payload(
        transfer_rpc(
            "close_interaction_context",
            json!({"context_id":retired_id}),
        )
        .await?,
    )?;
    assert_eq!(closed["backend_session_ended"], true);
    assert_eq!(std::fs::read_dir(&upload_root)?.count(), 1);
    assert_eq!(std::fs::read_dir(&download_root)?.count(), 0);
    assert!(
        transfer_rpc(
            "browser_stage_upload_file",
            json!({"context_id":retired_id,"file_name":"fixture.txt","data_base64":"YWJj"})
        )
        .await?
        .to_string()
        .contains("interaction_context_stale")
    );
    let stale_download = transfer_rpc("browser_download_file", json!({"context_id":retired_id,"target_ref":target,"tab_ref":tab,"element_ref":action,"destination_name":"fixture.txt","max_bytes":1024,"overwrite":false})).await?;
    assert!(
        stale_download
            .to_string()
            .contains("interaction_context_stale")
    );
    // The other context's staged ref remains usable via its own new browser
    // binding, proving that the exact retirement did not remove it.
    let keep_bind = transfer_payload(
        transfer_rpc(
            "browser_bind",
            json!({"context_id":sentinel_id,"process_id":101,"window_id":77}),
        )
        .await?,
    )?;
    let keep_target = &keep_bind["target_ref"];
    let keep_tab = &keep_bind["tabs"][0]["tab_ref"];
    let keep_snap = transfer_payload(transfer_rpc("browser_inspect", json!({"context_id":sentinel_id,"target_ref":keep_target,"tab_ref":keep_tab,"include_screenshot":false})).await?)?;
    let upload_action = &keep_snap["action_refs"][1]["element_ref"];
    let cross = transfer_rpc("browser_upload_file", json!({"context_id":sentinel_id,"target_ref":keep_target,"tab_ref":keep_tab,"element_ref":upload_action,"file_refs":[old_upload["file_ref"]]})).await?;
    assert!(cross.to_string().contains("scoped_ref_stale"));
    let assigned = transfer_payload(transfer_rpc("browser_upload_file", json!({"context_id":sentinel_id,"target_ref":keep_target,"tab_ref":keep_tab,"element_ref":upload_action,"file_refs":[keep_upload["file_ref"]]})).await?)?;
    assert_eq!(assigned["file_count"], 1);
    assert_eq!(std::fs::read_dir(&upload_root)?.count(), 0);
    assert_eq!(
        transfer_payload(
            transfer_rpc(
                "close_interaction_context",
                json!({"context_id":sentinel_id})
            )
            .await?
        )?["backend_session_ended"],
        true
    );
    assert_eq!(handle.current_generation().await, Some(initial_generation));
    assert!(handle.desktop_quarantine().await.is_none());
    transfer_server.abort();

    // A provider-level error after an effectful request was dispatched is not
    // proof of non-execution. The Agent sends a closed signed indeterminate
    // signal; the Hub quarantines durably without tearing down this generation.
    let ambiguous_click = handle
        .start_command_as(
            alice.clone(),
            DeviceCommand::PointerClick {
                x: 11,
                y: 22,
                button: computer_use_mcp_gateway::v2_m0::PointerButton::Left,
            },
        )
        .await
        .context("ambiguous click admission lost the Agent session")?;
    let ambiguous_click_operation = ambiguous_click.operation_id.clone();
    let click_result = tokio::time::timeout(Duration::from_secs(3), ambiguous_click.wait())
        .await
        .context("post-effect backend error did not settle at Hub")?;
    assert!(matches!(
        click_result,
        Err(HubCommandError::DeviceIndeterminate { operation_id })
            if operation_id == ambiguous_click_operation
    ));
    assert!(ambiguous_click_marker.is_file());
    assert_eq!(handle.current_generation().await, Some(initial_generation));
    let quarantine = handle
        .desktop_quarantine()
        .await
        .ok_or_else(|| anyhow!("post-effect backend error did not quarantine desktop"))?;
    assert_eq!(quarantine.operation_id, ambiguous_click_operation);
    assert_eq!(
        quarantine.reason,
        IndeterminateReason::BackendOutcomeUnproven
    );
    // Quarantine opens only the explicit evidence-read lane. The observation
    // completes normally but cannot settle or replace the original ambiguity.
    let recovery_read = handle
        .start_command_as(bob.clone(), DeviceCommand::ScreenGeometry)
        .await?
        .wait()
        .await?;
    assert_eq!(
        recovery_read.receipt.terminal_state,
        HubOperationState::Completed
    );
    assert_eq!(
        handle
            .desktop_quarantine()
            .await
            .expect("evidence read must not clear quarantine")
            .operation_id,
        ambiguous_click_operation
    );
    let storage = handle
        .start_command_as(bob.clone(), DeviceCommand::StorageCapacity)
        .await?
        .wait()
        .await?;
    assert_eq!(storage.receipt.terminal_state, HubOperationState::Completed);
    assert!(matches!(
        storage.result,
        DeviceResult::StorageCapacity {
            state_available_bytes: Some(_),
            temp_available_bytes: Some(_),
        }
    ));
    assert_eq!(
        handle.desktop_quarantine().await.unwrap().operation_id,
        ambiguous_click_operation
    );
    assert!(matches!(
        handle
            .start_command_as(
                bob.clone(),
                DeviceCommand::PointerClick {
                    x: 12,
                    y: 23,
                    button: computer_use_mcp_gateway::v2_m0::PointerButton::Left,
                },
            )
            .await?
            .wait()
            .await,
        Err(HubCommandError::DeviceIndeterminate { operation_id })
            if operation_id == ambiguous_click_operation
    ));
    let ambiguous_click_calls = std::fs::read_to_string(&ambiguous_click_marker)?;
    assert_eq!(
        ambiguous_click_calls.lines().count(),
        1,
        "quarantine rejection must not redispatch the ambiguous effect"
    );
    handle
        .resolve_indeterminate(
            &ambiguous_click_operation,
            alice.clone(),
            IndeterminateResolution::ConfirmedCompleted,
            "fixture recorded dispatch before returning a generic backend error",
        )
        .await?;
    assert!(handle.desktop_quarantine().await.is_none());

    // Model a caller losing the response after a successful GUI dispatch. The
    // caller retained the stable operation id before dispatch, so recovery is a
    // read-only ledger lookup and never replays the click.
    let lost_response_operation = "op_22222222222222222222222222222222".to_owned();
    let lost_response = handle
        .start_command_as_with_id(
            alice.clone(),
            lost_response_operation.clone(),
            DeviceCommand::PointerClick {
                x: 31,
                y: 41,
                button: computer_use_mcp_gateway::v2_m0::PointerButton::Left,
            },
        )
        .await?;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !successful_click_marker.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("successful GUI click never crossed the fixture dispatch boundary")?;
    drop(lost_response);

    let recovered = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match handle
                .operation_recovery_as(alice.clone(), &lost_response_operation)
                .await
            {
                Ok(recovery) if recovery.state == HubOperationState::Completed => break recovery,
                Ok(_) | Err(HubCommandError::UnknownOperation) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("unexpected GUI recovery lookup error: {error:?}"),
            }
        }
    })
    .await
    .context("lost GUI response did not become durably recoverable")?;
    assert_eq!(
        recovered.result,
        Some(computer_use_mcp_gateway::v2_execution_safety::RecoverableOperationResult::EffectfulStatus)
    );
    assert_eq!(
        recovered.receipt.unwrap().evidence,
        ExecutionEvidence::VerifiedAgentResult
    );
    assert!(handle.desktop_quarantine().await.is_none());
    assert_eq!(
        handle
            .operation_recovery_as(bob.clone(), &lost_response_operation)
            .await,
        Err(HubCommandError::UnknownOperation)
    );
    let replay = handle
        .start_command_as_with_id(
            alice.clone(),
            lost_response_operation.clone(),
            DeviceCommand::PointerClick {
                x: 31,
                y: 41,
                button: computer_use_mcp_gateway::v2_m0::PointerButton::Left,
            },
        )
        .await?;
    assert_eq!(replay.wait().await, Err(HubCommandError::OperationReplay));
    let click_calls = std::fs::read_to_string(&successful_click_marker)?;
    assert_eq!(click_calls.lines().count(), 1);

    let pending = handle
        .start_command_as(
            alice.clone(),
            DeviceCommand::PointerDrag {
                from_x: 10,
                from_y: 10,
                to_x: 20,
                to_y: 20,
                duration_ms: 10_000,
            },
        )
        .await
        .context("Cua drag admission lost the Agent session")?;
    let ambiguous_operation = pending.operation_id.clone();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !drag_marker.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("Cua fixture never received drag")?;

    // A competing principal cannot steal the in-flight operation, even to cancel it.
    assert_eq!(
        handle
            .cancel_as(bob.clone(), ambiguous_operation.clone())
            .await,
        Err(HubCommandError::Rejected)
    );
    let disposition = handle
        .cancel_as(alice.clone(), ambiguous_operation.clone())
        .await
        .context("Cua cancellation acknowledgement lost the Agent session")?;
    assert_eq!(
        disposition,
        CancellationDisposition::IndeterminateAfterPropagation
    );
    let pending_result = tokio::time::timeout(Duration::from_secs(3), pending.wait())
        .await
        .context("ambiguous Cua operation did not settle at Hub")?;
    assert!(matches!(
        pending_result,
        Err(HubCommandError::DeviceIndeterminate { operation_id }) if operation_id == ambiguous_operation
    ));
    assert!(cancel_marker.is_file());

    // Cancellation ambiguity no longer tears down the transport merely to signal
    // uncertainty. The same live generation remains connected, but liveness
    // still cannot clear the durable quarantine.
    assert_eq!(handle.current_generation().await, Some(initial_generation));
    let quarantine = handle
        .desktop_quarantine()
        .await
        .ok_or_else(|| anyhow!("desktop quarantine missing"))?;
    assert_eq!(quarantine.operation_id, ambiguous_operation);
    assert_eq!(quarantine.owner, alice);

    let recovery_read = handle
        .start_command_as(bob.clone(), DeviceCommand::ScreenGeometry)
        .await?
        .wait()
        .await?;
    assert!(matches!(
        recovery_read.result,
        DeviceResult::ScreenGeometry { .. }
    ));
    assert_eq!(
        handle
            .desktop_quarantine()
            .await
            .expect("recovery evidence must not settle cancellation ambiguity")
            .operation_id,
        ambiguous_operation
    );

    // Re-opening the desktop is persistence-gated. If the checkpoint cannot be
    // made durable, the in-memory resolution is rolled back to quarantine.
    std::fs::set_permissions(&hub_state, std::fs::Permissions::from_mode(0o500))?;
    assert_eq!(
        handle
            .resolve_indeterminate(
                &ambiguous_operation,
                alice.clone(),
                IndeterminateResolution::ConfirmedCompleted,
                "this resolution must fail because persistence is unavailable",
            )
            .await,
        Err(HubCommandError::Rejected)
    );
    assert_eq!(
        handle
            .desktop_quarantine()
            .await
            .map(|quarantine| quarantine.operation_id),
        Some(ambiguous_operation.clone())
    );
    let records_after_failed_resolution = handle.resolution_records().await;
    assert_eq!(records_after_failed_resolution.len(), 1);
    assert_eq!(
        records_after_failed_resolution[0].operation_id,
        ambiguous_click_operation
    );
    std::fs::set_permissions(&hub_state, std::fs::Permissions::from_mode(0o700))?;

    let receipt = handle
        .resolve_indeterminate(
            &ambiguous_operation,
            alice.clone(),
            IndeterminateResolution::ConfirmedCompleted,
            "explicit test resolution after reviewing modeled desktop state",
        )
        .await?;
    assert_eq!(receipt.operation.operation_id, ambiguous_operation);
    assert_eq!(receipt.evidence, ExecutionEvidence::OperatorResolution);
    assert!(handle.desktop_quarantine().await.is_none());
    let records = handle.resolution_records().await;
    let audit = records
        .last()
        .ok_or_else(|| anyhow!("resolution audit missing"))?;
    assert_eq!(audit.operation_id, ambiguous_operation);
    assert_eq!(audit.resolver, alice);

    assert_eq!(handle.current_generation().await, Some(initial_generation));
    let reused = handle
        .start_command_as(bob, DeviceCommand::ScreenGeometry)
        .await
        .context("post-resolution admission lost the Agent session")?
        .wait()
        .await
        .context("post-resolution result lost the Agent session")?;
    assert!(matches!(reused.result, DeviceResult::ScreenGeometry { .. }));

    // Resolution reopens the desktop but never replays the old Cua action.
    let drag_calls = std::fs::read_to_string(&drag_marker)?;
    assert_eq!(drag_calls.lines().count(), 1);

    // Repeat with a fresh operation and lose the authenticated Agent stream
    // while a mutation is in flight, racing its owner-authorized cancellation.
    // Either arrival order must leave the operation fenced and unreplayed.
    let disconnected = handle
        .start_command_as(
            alice.clone(),
            DeviceCommand::PointerDrag {
                from_x: 10,
                from_y: 10,
                to_x: 20,
                to_y: 20,
                duration_ms: 10_000,
            },
        )
        .await?;
    let disconnected_id = disconnected.operation_id.clone();
    tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            if std::fs::read_to_string(&drag_marker).is_ok_and(|calls| calls.lines().count() == 2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("second fixture drag never reached backend")?;
    let (closed, cancellation) = tokio::join!(
        handle.close_live_session_for_shutdown(),
        handle.cancel_as(alice.clone(), disconnected_id.clone())
    );
    assert!(closed);
    // A cancellation ack can reach the Hub first, or the transport can
    // disappear before the ack. Neither is proof that a mutation did not run.
    match cancellation {
        Ok(
            CancellationDisposition::IndeterminateAfterPropagation
            | CancellationDisposition::AlreadyTerminal,
        ) => {}
        Err(
            HubCommandError::AgentOffline
            | HubCommandError::SessionClosed
            | HubCommandError::SessionSuperseded,
        ) => {}
        other => panic!("unexpected cancellation race result: {other:?}"),
    }
    let settled = tokio::time::timeout(E2E_EVENTUALLY, disconnected.wait()).await?;
    assert!(
        settled.is_err(),
        "lost in-flight mutation cannot report success"
    );
    let next_generation = tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            if let Some(generation) = handle.current_generation().await
                && generation > initial_generation
            {
                break generation;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("fixture Agent failed to reconnect after in-flight loss")?;
    assert!(next_generation > initial_generation);
    let quarantine = handle
        .desktop_quarantine()
        .await
        .context("in-flight loss must leave quarantine")?;
    assert_eq!(quarantine.operation_id, disconnected_id);
    assert_eq!(quarantine.owner, alice);
    assert!(matches!(
        quarantine.reason,
        IndeterminateReason::ConnectionLost | IndeterminateReason::CancellationUnproven
    ));
    let recovery = handle
        .operation_recovery_as(alice.clone(), &disconnected_id)
        .await?;
    assert_eq!(recovery.state, HubOperationState::Indeterminate);
    assert_eq!(std::fs::read_to_string(&drag_marker)?.lines().count(), 2);
    // A new mutation is blocked, even with a fresh operation ID.
    let blocked = handle
        .start_command_as(
            alice.clone(),
            DeviceCommand::PointerDrag {
                from_x: 10,
                from_y: 10,
                to_x: 20,
                to_y: 20,
                duration_ms: 10_000,
            },
        )
        .await;
    match blocked {
        Ok(pending) => assert!(matches!(
            pending.wait().await,
            Err(HubCommandError::DeviceIndeterminate { .. })
        )),
        Err(HubCommandError::DeviceIndeterminate { .. }) => {}
        other => panic!(
            "unexpected mutation admission after loss: {}",
            if other.is_err() {
                "other refusal"
            } else {
                "admitted"
            }
        ),
    }
    assert_eq!(std::fs::read_to_string(&drag_marker)?.lines().count(), 2);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
    server.abort();
    let _ = std::fs::remove_dir_all(state_root);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_context_inspect_reuses_exact_authorization_and_legacy_contract() -> Result<()> {
    use computer_use_mcp_gateway::{
        v2_m0::DeviceCapability,
        v2_m0_trust::ClientAuthorizationPolicy,
        v2_m1_northbound::{TrustedProxyConfig, V2NorthboundMcp, build_trusted_proxy_router},
    };
    use serde_json::{Value, json};
    let cwd = std::env::current_dir()?;
    let state_root = temp_dir("open-inspect");
    let hub_state = state_root.join("hub");
    let agent_state = state_root.join("agent");
    std::fs::create_dir_all(&hub_state)?;
    std::fs::create_dir_all(&agent_state)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hub_state, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&agent_state, std::fs::Permissions::from_mode(0o700))?;
    let action_log = state_root.join("action-verify.jsonl");
    let delta_state = state_root.join("delta-state");
    let cleanup_fixture = state_root.join("cleanup-fixture");
    std::fs::create_dir(&cleanup_fixture)?;

    std::fs::write(&delta_state, "initial")?;
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/mock_mcp_backend.py");

    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_pem = cert.pem();
    let cert_der = cert.der().to_vec();
    let key_pem = signing_key.serialize_pem();
    let device_identity = DeviceIdentity::generate();
    let hub_identity = HubIdentity::generate();
    let grant_authority = GrantAuthority::generate();

    let (hub, handle) = SingleDeviceHub::new(
        HubServiceConfig {
            state_dir: hub_state.clone(),
            heartbeat_timeout: E2E_HEARTBEAT_TIMEOUT,
            max_agent_session_lifetime: Duration::from_secs(60 * 60),
            agent_session_reauth_drain: Duration::from_secs(30),
            checkpoint_generation_rollover_bytes: 512 * 1024,
            max_queued_per_device: 4,
            max_agent_sessions: 2,
            max_agent_session_starts_per_minute: 60,
        },
        HubProvisionedMaterial {
            hub_identity: hub_identity.clone(),
            grant_signer: grant_authority.clone().into(),
            device_verifier: device_identity.verifying_key(),
            device_rotation: None,
        },
    )?;
    let device_id = hub.device_id().to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server = tokio::spawn(async move {
        Server::builder()
            .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)))?
            .add_service(
                AgentControlServer::new(hub)
                    .max_decoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES),
            )
            .serve_with_incoming(incoming)
            .await
    });

    let mut agent = AgentService::new(
        AgentServiceConfig {
            hub_endpoint: format!("https://localhost:{}", address.port()),
            hub_domain: "localhost".into(),
            device_id,
            allowed_file_roots: vec![cwd.clone(), state_root.clone()],
            allowed_write_roots: vec![],
            denied_write_subpaths: vec![],
            allowed_cwd_roots: vec![cwd.clone(), state_root.clone()],
            state_dir: agent_state,
            ephemeral_data_parent: None,
            heartbeat_interval: E2E_AGENT_HEARTBEAT_INTERVAL,
            reconnect: ReconnectPolicy {
                initial_delay: Duration::from_millis(10),
                max_delay: Duration::from_millis(100),
                max_attempts: 10,
            },
            cua: Some(CuaAgentConfig {
                command: "python3".into(),
                args: vec![
                    fixture.to_string_lossy().into_owned(),
                    "--fail-inspect-window-id".into(),
                    "99".into(),
                    "--action-verify-log".into(),
                    action_log.to_string_lossy().into_owned(),
                    "--fail-verify-window-id".into(),
                    "98".into(),
                    "--fail-action-window-id".into(),
                    "96".into(),
                    "--delta-state-file".into(),
                    delta_state.to_string_lossy().into_owned(),
                    "--cleanup-fixture-dir".into(),
                    cleanup_fixture.to_string_lossy().into_owned(),
                ],
                backend_version: "1.0.0".into(),
                platform: "test".into(),
                revision: 1,
                connect_timeout: Duration::from_secs(3),
                tool_timeout: Duration::from_secs(30),
                reconnect_attempts: 3,
                reconnect_backoff: Duration::from_millis(20),
                mutation_authority_dir: None,
            }),
        },
        AgentProvisionedMaterial {
            device_identity,
            trusted_hub: hub_identity.verifier(),
            grant_verifier: grant_authority.verifier(),
            additional_grant_verifiers: vec![],
            hub_rotation: None,
            tls_root_der: cert_der,
        },
    )?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let agent_task = tokio::spawn(async move { agent.run(shutdown_rx).await });
    wait_online(&handle).await?;

    let proxy = TrustedProxyConfig::new(
        "https://hub.example/mcp",
        "https://access.example",
        "inspect-only",
    )?;
    let mut policy = ClientAuthorizationPolicy::default();
    policy.allow_device_capability(
        proxy.principal(),
        handle.device_id(),
        DeviceCapability::InspectWindow,
    );
    let held_response = std::sync::Arc::new(tokio::sync::Notify::new());
    let release_response = std::sync::Arc::new(tokio::sync::Notify::new());
    let router = build_trusted_proxy_router(V2NorthboundMcp::new(handle.clone(), policy), proxy)
        .layer(axum::middleware::from_fn({
            let held = held_response.clone();
            let release = release_response.clone();
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let held = held.clone();
                let release = release.clone();
                async move {
                    let delay = request.headers().contains_key("x-cumg-test-hold-response");
                    let response = next.run(request).await;
                    if delay {
                        held.notify_one();
                        // Bound the fixture even if the client disappears.
                        let _ = tokio::time::timeout(E2E_EVENTUALLY, release.notified()).await;
                    }
                    response
                }
            }
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/mcp", listener.local_addr()?);
    let http_server = tokio::spawn(async move { axum::serve(listener, router).await });
    let client = reqwest::Client::new();
    let rpc_at = |endpoint: String, name: &'static str, arguments: Value| {
        let client = client.clone();
        async move {
            let response = client
                .post(endpoint)
                .header("Origin", "https://hub.example")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", name)
                .header("Accept", "application/json, text/event-stream")
                .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":name,"arguments":arguments,"_meta":{
                        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities":{}
                    }}
                }))
                .send()
                .await?;
            let status = response.status();
            let body: Value = response.json().await?;
            anyhow::ensure!(
                status.is_success() || (status.as_u16() == 400 && body.get("error").is_some()),
                "unexpected MCP status for {name}: {status}: {body}"
            );
            Ok::<Value, anyhow::Error>(body)
        }
    };
    let rpc = |name, arguments| rpc_at(endpoint.clone(), name, arguments);
    let payload = |body: Value| -> Result<Value> {
        anyhow::ensure!(body.get("error").is_none(), "unexpected RPC error: {body}");
        anyhow::ensure!(
            body["result"]["isError"] != true,
            "unexpected tool error: {body}"
        );
        let content = body["result"]["content"]
            .as_array()
            .context("missing content")?;
        let text = content
            .iter()
            .find_map(|part| part["text"].as_str())
            .context("missing text")?;
        Ok(serde_json::from_str(text)?)
    };
    // Exercise the real inbox -> durable queue -> Agent -> backend cleanup
    // ordering with two accepted observations and an explicit close.
    let closing = payload(rpc("open_interaction_context", json!({})).await?)?;
    let closing_id = closing["context_id"]
        .as_str()
        .context("closing context")?
        .to_owned();
    let command = |window_id| DeviceCommand::InspectWindowContextual {
        context_id: closing_id.clone(),
        process_id: 101,
        window_id,
        query: None,
        max_elements: 20,
        max_depth: 5,
        include_screenshot: false,
    };
    let owner = OperationOwner::local_hub();
    let first = handle.start_command_as(owner.clone(), command(95)).await?;
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while !std::fs::read_to_string(cleanup_fixture.join("events"))
            .unwrap_or_default()
            .contains("inspect-95")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("first observation did not enter fixture")?;
    let second = handle.start_command_as(owner.clone(), command(94)).await?;
    tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            if handle
                .operation_recovery_as(owner.clone(), &second.operation_id)
                .await
                .is_ok_and(|r| r.state == HubOperationState::Queued)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("second observation was not queued")?;
    let close_task = tokio::spawn(rpc(
        "close_interaction_context",
        json!({"context_id":closing_id}),
    ));
    // The context's public authority closes immediately, before backend
    // acknowledgement. A deliberately invalid observation cannot enqueue.
    tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            let probe = tokio::time::timeout(
                Duration::from_millis(100),
                rpc(
                    "inspect_window",
                    json!({"context_id":closing_id,"process_id":101,
                "window_id":77,"include_screenshot":false}),
                ),
            )
            .await;
            let Ok(probe) = probe else {
                continue;
            };
            let probe = probe?;
            if probe.to_string().contains("interaction_context_stale") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    // The fixture remains blocked until explicitly released. Close must
    // not acknowledge early. A short bounded interval exercises delivery.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!close_task.is_finished());
    std::fs::write(cleanup_fixture.join("release"), "")?;
    first.wait().await?;
    second.wait().await?;
    let closed = payload(tokio::time::timeout(E2E_EVENTUALLY, close_task).await???)?;
    assert_eq!(closed["backend_session_ended"], true);
    assert_eq!(
        std::fs::read_to_string(cleanup_fixture.join("events"))?
            .lines()
            .collect::<Vec<_>>(),
        vec!["inspect-95", "inspect-94", "end-session"]
    );

    // Existing two-call path remains byte-shape compatible; new path returns the same
    // typed snapshot with one new context and no raw provider tokens.
    let opened = payload(rpc("open_interaction_context", json!({})).await?)?;
    let legacy_context = opened["context_id"].as_str().context("legacy context")?;
    let legacy = payload(
        rpc(
            "inspect_window",
            json!({"context_id":legacy_context,
        "process_id":101,"window_id":77,"include_screenshot":false}),
        )
        .await?,
    )?;
    assert!(legacy.get("context_id").is_none());
    assert_eq!(legacy["type"], "window_snapshot");
    assert_eq!(legacy["process_id"], 101);
    let combined = payload(
        rpc(
            "inspect_window",
            json!({"open_context":true,
        "process_id":101,"window_id":77,"include_screenshot":false}),
        )
        .await?,
    )?;
    let context_id = combined["context_id"]
        .as_str()
        .context("combined context")?;
    assert_ne!(context_id, legacy_context);
    assert!(context_id.starts_with("ctx_"));
    assert_eq!(combined["scope"], "window_scoped");
    assert_eq!(combined["device_generation"], opened["device_generation"]);
    assert_eq!(
        combined["capability_revision"],
        opened["capability_revision"]
    );
    assert_eq!(combined["process_id"], 101);
    assert_eq!(combined["window_id"], 77);
    assert_eq!(combined["screenshot"], Value::Null);
    assert!(
        combined["snapshot_ref"]
            .as_str()
            .unwrap()
            .starts_with("ref_")
    );
    let elements = combined["elements"].as_array().context("elements")?;
    assert_eq!(elements.len(), 2);
    assert_eq!(elements[1]["parent_ref"], elements[0]["element_ref"]);
    assert!(
        elements[1]["element_ref"]
            .as_str()
            .unwrap()
            .starts_with("ref_")
    );
    assert!(!combined.to_string().contains("sfixture1"));
    assert_eq!(elements[1]["label"], legacy["elements"][1]["label"]);
    // Neither the fresh context nor its refs grant click authority.
    let denied = rpc(
        "click",
        json!({"context_id":context_id,
        "process_id":101,"window_id":77,"element_ref":elements[1]["element_ref"]}),
    )
    .await?;
    assert!(denied.get("error").is_some() || denied["result"]["isError"] == true);
    assert!(denied.to_string().contains("capability_not_authorized"));
    let invalid = rpc(
        "inspect_window",
        json!({"open_context":true,"context_id":context_id,
        "process_id":101,"window_id":77}),
    )
    .await?;
    assert!(invalid.get("error").is_some() || invalid["result"]["isError"] == true);
    assert_eq!(
        payload(
            rpc(
                "close_interaction_context",
                json!({"context_id":context_id})
            )
            .await?
        )?["closed"],
        true
    );
    let stale = rpc(
        "inspect_window",
        json!({"context_id":context_id,"process_id":101,
        "window_id":77,"include_screenshot":false}),
    )
    .await?;
    assert!(stale.get("error").is_some() || stale["result"]["isError"] == true);
    assert_eq!(
        payload(
            rpc(
                "close_interaction_context",
                json!({"context_id":legacy_context})
            )
            .await?
        )?["closed"],
        true
    );
    // More than the per-owner context quota of refused inspections must not
    // exhaust it: each normally returned failure closes its newly opened context.
    for _ in 0..=computer_use_mcp_gateway::v2_interaction_context::DEFAULT_MAX_CONTEXTS_PER_OWNER {
        let failed = rpc(
            "inspect_window",
            json!({"open_context":true,
            "process_id":101,"window_id":99,"include_screenshot":false}),
        )
        .await?;
        assert_eq!(failed["result"]["isError"], true);
        assert!(!failed.to_string().contains("context_id"));
    }
    let after_failure = payload(
        rpc(
            "inspect_window",
            json!({"open_context":true,
        "process_id":101,"window_id":77,"include_screenshot":false}),
        )
        .await?,
    )?;
    assert_eq!(after_failure["type"], "window_snapshot");
    payload(
        rpc(
            "close_interaction_context",
            json!({"context_id":after_failure["context_id"]}),
        )
        .await?,
    )?;
    // The HTTP caller can disappear after cleanup insertion and before ACK.
    // Releasing the provider gate must complete the exact cleanup with no
    // further northbound activity and no semantic replay.
    let drop_context = payload(rpc("open_interaction_context", json!({})).await?)?;
    let drop_id = drop_context["context_id"]
        .as_str()
        .context("drop context")?;
    std::fs::write(cleanup_fixture.join("drop-close-target"), drop_id)?;
    let dropped_close = tokio::spawn(rpc(
        "close_interaction_context",
        json!({"context_id":drop_id}),
    ));
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while !cleanup_fixture.join("drop-close-entered").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("close did not enter provider")?;
    assert!(!dropped_close.is_finished());
    // A context-only request must not wait for blocked provider cleanup.
    let admission_started = std::time::Instant::now();
    let unrelated = payload(
        tokio::time::timeout(
            Duration::from_secs(2),
            rpc("open_interaction_context", json!({})),
        )
        .await??,
    )?;
    eprintln!(
        "unrelated context admission during blocked cleanup: {:?}",
        admission_started.elapsed()
    );
    let cleanup_generation = handle
        .current_generation()
        .await
        .context("cleanup generation")?;
    let make_unrelated = || DeviceCommand::InspectWindowContextual {
        context_id: unrelated["context_id"].as_str().unwrap().to_owned(),
        process_id: 101,
        window_id: 77,
        query: None,
        max_elements: 20,
        max_depth: 5,
        include_screenshot: false,
    };
    let waiting = handle
        .start_command_as(owner.clone(), make_unrelated())
        .await?;
    let following = handle
        .start_command_as(owner.clone(), make_unrelated())
        .await?;
    tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            if handle
                .operation_recovery_as(owner.clone(), &waiting.operation_id)
                .await
                .is_ok_and(|r| r.state == HubOperationState::ActiveNotDispatched)
                && handle
                    .operation_recovery_as(owner.clone(), &following.operation_id)
                    .await
                    .is_ok_and(|r| r.state == HubOperationState::Queued)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("cleanup must hold the original durable execution lane")?;
    // Exceed both Agent ACK and Hub heartbeat deadlines. The provider
    // is still blocked; no semantic grant/dispatch may cross the lane.
    tokio::time::sleep(E2E_HEARTBEAT_TIMEOUT + Duration::from_millis(500)).await;
    assert_eq!(handle.current_generation().await, Some(cleanup_generation));
    assert!(!cleanup_fixture.join("drop-close-ended").exists());
    assert_eq!(
        handle
            .operation_recovery_as(owner.clone(), &waiting.operation_id)
            .await?
            .state,
        HubOperationState::ActiveNotDispatched
    );
    assert_eq!(
        handle
            .cancel_as(owner.clone(), &waiting.operation_id)
            .await?,
        CancellationDisposition::CancelledBeforeExecution
    );
    assert!(matches!(
        waiting.wait().await,
        Err(HubCommandError::CancelledBeforeDispatch)
    ));
    assert_eq!(
        handle
            .operation_recovery_as(owner.clone(), &following.operation_id)
            .await?
            .state,
        HubOperationState::ActiveNotDispatched
    );
    dropped_close.abort();
    assert!(dropped_close.await.unwrap_err().is_cancelled());
    std::fs::write(cleanup_fixture.join("drop-close-release"), "")?;
    tokio::time::timeout(E2E_EVENTUALLY, following.wait()).await??;
    assert_eq!(handle.current_generation().await, Some(cleanup_generation));
    assert!(handle.desktop_quarantine().await.is_none());
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while !cleanup_fixture.join("drop-close-ended").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("provider cleanup lost with HTTP caller")?;
    let dropped_ref = rpc(
        "inspect_window",
        json!({"context_id":drop_id,"process_id":101,"window_id":77,"include_screenshot":false}),
    )
    .await?;
    assert!(
        dropped_ref
            .to_string()
            .contains("interaction_context_stale")
    );

    assert_eq!(
        payload(
            rpc(
                "close_interaction_context",
                json!({"context_id":unrelated["context_id"]})
            )
            .await?
        )?["backend_session_ended"],
        true
    );

    // Fail an exact context's provider cleanup in this generation. A
    // later generation may reclaim only that retired identity.
    let retry_context = payload(rpc("open_interaction_context", json!({})).await?)?;
    let retry_id = retry_context["context_id"]
        .as_str()
        .context("retry context")?;
    std::fs::write(cleanup_fixture.join("retry-target"), retry_id)?;
    let failed_cleanup =
        payload(rpc("close_interaction_context", json!({"context_id":retry_id})).await?)?;
    assert_eq!(failed_cleanup["closed"], true);
    assert_eq!(failed_cleanup["backend_session_ended"], false);
    assert!(cleanup_fixture.join("retry-first-failed").exists());
    assert!(!cleanup_fixture.join("retry-ended").exists());
    // Lose an HTTP response after the read-only inspection has completed.
    // The fixture holds only the response, not the Hub/Agent execution lane.
    let before_reconnect = payload(
        rpc(
            "inspect_window",
            json!({
                "open_context":true,"process_id":101,"window_id":77,"include_screenshot":false
            }),
        )
        .await?,
    )?;
    let old_generation = before_reconnect["device_generation"]
        .as_u64()
        .context("generation")?;
    let lost = tokio::spawn(client.post(&endpoint)
        .header("Origin", "https://hub.example")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", "inspect_window")
        .header("Accept", "application/json, text/event-stream")
        .header("x-cumg-test-hold-response", "1")
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":"inspect_window",
            "arguments":{"open_context":true,"process_id":101,"window_id":77,"include_screenshot":false},
            "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
        }})).send());
    tokio::time::timeout(E2E_EVENTUALLY, held_response.notified()).await?;
    assert!(!lost.is_finished());
    lost.abort();
    assert!(lost.await.unwrap_err().is_cancelled());
    release_response.notify_one();
    assert!(handle.desktop_quarantine().await.is_none());

    assert!(
        !cleanup_fixture.join("retry-ended").exists(),
        "same-generation cleanup must not replay"
    );
    // Force the isolated Agent stream closed, without draining the Hub.
    // The reconnect must fence both known and lost-response contexts.
    assert!(handle.close_live_session_for_shutdown().await);
    let generation = tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            if let Some(generation) = handle.current_generation().await
                && generation > old_generation
            {
                break generation;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("fixture Agent failed to reconnect")?;
    // No northbound call after reconnect: the bounded registry maintenance
    // must recover the exact retired identity on its own.
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while !cleanup_fixture.join("retry-ended").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("retired cleanup not recovered autonomously after reconnect")?;
    let fresh = payload(
        rpc(
            "inspect_window",
            json!({
                "open_context":true,"process_id":101,"window_id":77,"include_screenshot":false
            }),
        )
        .await?,
    )?;
    assert_eq!(fresh["device_generation"], generation);
    let retired_probe = rpc(
        "inspect_window",
        json!({"context_id":retry_id,"process_id":101,"window_id":77,"include_screenshot":false}),
    )
    .await?;
    assert!(
        retired_probe
            .to_string()
            .contains("interaction_context_stale")
    );
    // Concurrent stale and current-context calls must not destroy the fresh one.
    let (stale, current) = tokio::join!(
        rpc(
            "inspect_window",
            json!({"context_id":before_reconnect["context_id"],
            "process_id":101,"window_id":77,"include_screenshot":false})
        ),
        rpc(
            "inspect_window",
            json!({"context_id":fresh["context_id"],
            "process_id":101,"window_id":77,"include_screenshot":false})
        )
    );
    let stale = stale?;
    assert!(stale.to_string().contains("interaction_context_stale"));
    assert_eq!(payload(current?)?["type"], "window_snapshot");
    payload(
        rpc(
            "close_interaction_context",
            json!({"context_id":fresh["context_id"]}),
        )
        .await?,
    )?;
    // Allocate the full owner quota in the new generation; the lost response
    // cannot leak a slot across reconnect.
    let mut contexts = Vec::new();
    for _ in 0..computer_use_mcp_gateway::v2_interaction_context::DEFAULT_MAX_CONTEXTS_PER_OWNER {
        contexts.push(payload(rpc("open_interaction_context", json!({})).await?)?);
    }
    for context in contexts {
        payload(
            rpc(
                "close_interaction_context",
                json!({"context_id":context["context_id"]}),
            )
            .await?,
        )?;
    }
    assert!(handle.desktop_quarantine().await.is_none());

    // Matched short mixed-workload measurement on the isolated fixture.
    // Every round creates/inspects one disposable context and makes the
    // same unrelated observation. Alternate baseline/mixed ordering; only
    // the relative scheduling of the close changes. These descriptive
    // latencies are not a physical-desktop SLA or a p99 estimate.
    let sample_context = payload(rpc("open_interaction_context", json!({})).await?)?;
    let sample_generation = handle
        .current_generation()
        .await
        .context("mixed workload generation")?;
    let observe_sample = || {
        rpc(
            "inspect_window",
            json!({
                "context_id":sample_context["context_id"],"process_id":101,
                "window_id":77,"include_screenshot":false
            }),
        )
    };
    let mut baseline_us = Vec::new();
    let mut mixed_us = Vec::new();
    for round in 0..36 {
        let retired = payload(rpc("open_interaction_context", json!({})).await?)?;
        let setup = payload(
            rpc(
                "inspect_window",
                json!({
                    "context_id":retired["context_id"],"process_id":101,
                    "window_id":77,"include_screenshot":false
                }),
            )
            .await?,
        )?;
        assert_eq!(setup["type"], "window_snapshot");
        let close = rpc(
            "close_interaction_context",
            json!({"context_id":retired["context_id"]}),
        );
        let measured = async {
            let start = std::time::Instant::now();
            let observed = payload(observe_sample().await?)?;
            assert_eq!(observed["type"], "window_snapshot");
            Ok::<u128, anyhow::Error>(start.elapsed().as_micros())
        };
        let mixed = round % 4 == 1 || round % 4 == 2;
        let (elapsed, closed) = if mixed {
            let (elapsed, closed) = tokio::join!(measured, close);
            (elapsed?, payload(closed?)?)
        } else {
            (measured.await?, payload(close.await?)?)
        };
        assert_eq!(closed["backend_session_ended"], true);
        if round >= 4 {
            if mixed {
                mixed_us.push(elapsed);
            } else {
                baseline_us.push(elapsed);
            }
        }
        assert_eq!(handle.current_generation().await, Some(sample_generation));
    }
    let summarize = |values: &mut Vec<u128>| {
        values.sort_unstable();
        let median = (values[(values.len() - 1) / 2] + values[values.len() / 2]) as f64 / 2000.0;
        let max = *values.last().unwrap() as f64 / 1000.0;
        (median, max)
    };
    assert_eq!(baseline_us.len(), 16);
    assert_eq!(mixed_us.len(), 16);
    let (base_median, base_max) = summarize(&mut baseline_us);
    let (mix_median, mix_max) = summarize(&mut mixed_us);
    eprintln!(
        "cleanup mixed workload: baseline n=16 median={base_median:.3}ms max={base_max:.3}ms; mixed n=16 median={mix_median:.3}ms max={mix_max:.3}ms; 36/36 positive cleanup ACKs"
    );
    assert_eq!(
        payload(
            rpc(
                "close_interaction_context",
                json!({"context_id":sample_context["context_id"]})
            )
            .await?
        )?["backend_session_ended"],
        true
    );
    assert!(handle.desktop_quarantine().await.is_none());

    // Lose the Agent stream while the exact cleanup worker is in-flight.
    // Its provider work must settle before a fresh generation is opened,
    // and the Hub must recover the lost ACK rather than assume completion.
    for marker in [
        "drop-close-entered",
        "drop-close-release",
        "drop-close-ended",
    ] {
        std::fs::remove_file(cleanup_fixture.join(marker))?;
    }
    let interrupted = payload(rpc("open_interaction_context", json!({})).await?)?;
    let interrupted_id = interrupted["context_id"]
        .as_str()
        .context("interrupted context")?;
    std::fs::write(cleanup_fixture.join("drop-close-target"), interrupted_id)?;
    let interrupted_close = tokio::spawn(rpc(
        "close_interaction_context",
        json!({"context_id":interrupted_id}),
    ));
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while !cleanup_fixture.join("drop-close-entered").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let interrupted_generation = handle
        .current_generation()
        .await
        .context("interrupted generation")?;
    assert!(handle.close_live_session_for_shutdown().await);
    tokio::time::timeout(E2E_EVENTUALLY, async {
        while handle.is_online().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !handle.is_online().await,
        "cleanup worker must join before reconnect"
    );
    std::fs::write(cleanup_fixture.join("drop-close-release"), "")?;
    assert_eq!(
        payload(tokio::time::timeout(E2E_EVENTUALLY, interrupted_close).await???)?["backend_session_ended"],
        false
    );
    tokio::time::timeout(E2E_EVENTUALLY, async {
        loop {
            if handle
                .current_generation()
                .await
                .is_some_and(|g| g > interrupted_generation)
                && std::fs::read_to_string(cleanup_fixture.join("drop-close-ended"))
                    .unwrap_or_default()
                    .lines()
                    .count()
                    == 2
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("lost cleanup ACK must recover exactly once after reconnect")?;
    assert!(handle.desktop_quarantine().await.is_none());

    // Delay an actual northbound Handoff admission decision across close.
    // The provider is a deterministic authority fixture, not a real Human session.
    use computer_use_mcp_gateway::{
        v2_handoff_coordinator::{
            HandoffCoordinator, HandoffOperatorControlError, HandoffSessionFence,
        },
        v2_operator_handoff::{
            AgentAuthorityDecision, AgentAuthorityRequest, OperatorHandoffAuthority,
            OperatorHandoffError, VerificationReport,
        },
    };
    struct DelayedAuthority {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }
    #[async_trait::async_trait]
    impl OperatorHandoffAuthority for DelayedAuthority {
        async fn admit_agent(
            &self,
            request: AgentAuthorityRequest,
        ) -> std::result::Result<AgentAuthorityDecision, OperatorHandoffError> {
            if request
                .exact_window
                .as_ref()
                .is_some_and(|window| window.window_id == 93)
            {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(AgentAuthorityDecision::Allow)
        }
        async fn report_verification(
            &self,
            _: VerificationReport,
        ) -> std::result::Result<(), OperatorHandoffError> {
            Ok(())
        }
    }
    let authority = std::sync::Arc::new(DelayedAuthority {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let coordinator = std::sync::Arc::new(HandoffCoordinator::new(authority.clone()));
    let proxy = TrustedProxyConfig::new(
        "https://hub.example/mcp",
        "https://access.example",
        "handoff-race",
    )?;
    let mut policy = ClientAuthorizationPolicy::default();
    policy.allow_device_capability(
        proxy.principal(),
        handle.device_id(),
        DeviceCapability::InspectWindow,
    );
    policy.allow_device_capability(
        proxy.principal(),
        handle.device_id(),
        DeviceCapability::DesktopScope,
    );
    let race_router = build_trusted_proxy_router(
        V2NorthboundMcp::new(handle.clone(), policy).with_handoff_coordinator(coordinator.clone()),
        proxy,
    );
    let race_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let race_endpoint = format!("http://{}/mcp", race_listener.local_addr()?);
    let race_server = tokio::spawn(async move { axum::serve(race_listener, race_router).await });
    let race_rpc = |name, args| rpc_at(race_endpoint.clone(), name, args);
    let old = payload(race_rpc("open_interaction_context", json!({})).await?)?;
    let session = Some(HandoffSessionFence {
        generation: old["device_generation"].as_u64().unwrap(),
        capability_revision: old["capability_revision"].as_u64().unwrap(),
    });
    let stale_admission = tokio::spawn(race_rpc(
        "inspect_window",
        json!({"context_id":old["context_id"],"process_id":101,"window_id":93,"include_screenshot":false}),
    ));
    tokio::time::timeout(E2E_EVENTUALLY, authority.entered.notified()).await?;
    assert!(
        coordinator
            .issue_operator_context_handle(false, session)
            .is_ok()
    );
    assert_eq!(
        payload(
            race_rpc(
                "close_interaction_context",
                json!({"context_id":old["context_id"]})
            )
            .await?
        )?["backend_session_ended"],
        true
    );
    assert_eq!(
        coordinator.issue_operator_context_handle(false, session),
        Err(HandoffOperatorControlError::NoFreshExactWindow)
    );
    assert_eq!(
        coordinator.issue_operator_context_handle(true, session),
        Err(HandoffOperatorControlError::NoFreshExactWindow)
    );
    let newer = payload(race_rpc("open_interaction_context", json!({})).await?)?;
    payload(race_rpc("inspect_window", json!({"context_id":newer["context_id"],"process_id":101,"window_id":77,"include_screenshot":false})).await?)?;
    let observed = coordinator.issue_operator_context_handle(false, session)?;
    let admitted = coordinator.issue_operator_context_handle(true, session)?;
    authority.release.notify_one();
    let stale_admission = tokio::time::timeout(E2E_EVENTUALLY, stale_admission).await???;
    assert!(
        stale_admission
            .to_string()
            .contains("interaction_context_stale")
    );
    assert_eq!(
        coordinator.issue_operator_context_handle(false, session)?,
        observed
    );
    assert_eq!(
        coordinator.issue_operator_context_handle(true, session)?,
        admitted
    );
    assert_eq!(
        payload(
            race_rpc(
                "close_interaction_context",
                json!({"context_id":newer["context_id"]})
            )
            .await?
        )?["backend_session_ended"],
        true
    );
    assert_eq!(
        coordinator.issue_operator_context_handle(true, session),
        Err(HandoffOperatorControlError::NoFreshExactWindow)
    );
    let expanding = payload(race_rpc("open_interaction_context", json!({})).await?)?;
    payload(race_rpc("inspect_window", json!({"context_id":expanding["context_id"],"process_id":101,"window_id":77,"include_screenshot":false})).await?)?;
    assert!(
        coordinator
            .issue_operator_context_handle(true, session)
            .is_ok()
    );
    payload(
        race_rpc(
            "expand_interaction_scope",
            json!({"context_id":expanding["context_id"],"reason":"fixture scope expansion"}),
        )
        .await?,
    )?;
    assert_eq!(
        coordinator.issue_operator_context_handle(false, session),
        Err(HandoffOperatorControlError::NoFreshExactWindow)
    );
    assert_eq!(
        coordinator.issue_operator_context_handle(true, session),
        Err(HandoffOperatorControlError::NoFreshExactWindow)
    );
    payload(
        race_rpc(
            "close_interaction_context",
            json!({"context_id":expanding["context_id"]}),
        )
        .await?,
    )?;
    race_server.abort();

    // Separate principals with independently assigned capabilities; the
    // fixture's HTTP trust boundary is unchanged.
    let mut extra_servers = Vec::new();
    let mut endpoints = Vec::new();
    for (subject, verify_allowed) in [("click-only", false), ("action-verify", true)] {
        let proxy =
            TrustedProxyConfig::new("https://hub.example/mcp", "https://access.example", subject)?;
        let mut policy = ClientAuthorizationPolicy::default();
        for capability in [
            DeviceCapability::PointerClick,
            DeviceCapability::TypeText,
            DeviceCapability::KeyboardInput,
            DeviceCapability::SetUiValue,
            DeviceCapability::InspectWindow,
            DeviceCapability::DesktopScope,
        ] {
            policy.allow_device_capability(proxy.principal(), handle.device_id(), capability);
        }
        if verify_allowed {
            policy.allow_device_capability(
                proxy.principal(),
                handle.device_id(),
                DeviceCapability::VerifyUiState,
            );
        }
        let router =
            build_trusted_proxy_router(V2NorthboundMcp::new(handle.clone(), policy), proxy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        endpoints.push(format!("http://{}/mcp", listener.local_addr()?));
        extra_servers.push(tokio::spawn(
            async move { axum::serve(listener, router).await },
        ));
    }
    let click_only = |name, args| rpc_at(endpoints[0].clone(), name, args);
    let both = |name, args| rpc_at(endpoints[1].clone(), name, args);
    let count = || {
        std::fs::read_to_string(&action_log)
            .unwrap_or_default()
            .lines()
            .count()
    };
    let post = json!({"expect":[{"type":"window_exists","exists":true}],"stable_samples":1});
    let no_verify = payload(click_only("open_interaction_context", json!({})).await?)?;
    let denied = click_only(
        "click",
        json!({"context_id":no_verify["context_id"],
        "process_id":101,"window_id":77,"x":20,"y":30,"post_verify":post}),
    )
    .await?;
    assert!(denied.to_string().contains("capability_not_authorized"));
    assert_eq!(count(), 0);
    payload(
        click_only(
            "close_interaction_context",
            json!({"context_id":no_verify["context_id"]}),
        )
        .await?,
    )?;
    // Delta is opt-in, positional, text-only and bound to the live context.
    let baseline = payload(both("inspect_window", json!({
        "open_context":true,"process_id":101,"window_id":88,"include_screenshot":false,"delta":{}
    })).await?)?;
    let delta_ctx = &baseline["context_id"];
    assert_eq!(baseline["type"], "window_snapshot");
    assert_eq!(baseline["delta_status"], "full");
    let inspect = |base: Value| {
        both(
            "inspect_window",
            json!({
                "context_id":delta_ctx,"process_id":101,"window_id":88,"include_screenshot":false,
                "delta":{"base_snapshot_ref":base}
            }),
        )
    };
    let unchanged = payload(inspect(baseline["snapshot_ref"].clone()).await?)?;
    assert_eq!(unchanged["type"], "window_snapshot_delta");
    assert_eq!(unchanged["changes"], json!([]));
    assert_ne!(
        unchanged["element_refs"][1],
        baseline["elements"][1]["element_ref"]
    );
    assert!(unchanged.to_string().len() < baseline.to_string().len());
    println!(
        "compact fixture bytes: full={} unchanged={}",
        baseline.to_string().len(),
        unchanged.to_string().len()
    );
    let stale_ref = both(
        "click",
        json!({"context_id":delta_ctx,"process_id":101,"window_id":88,
        "element_ref":baseline["elements"][1]["element_ref"]}),
    )
    .await?;
    assert!(stale_ref.to_string().contains("ui_element_ref_stale"));
    assert_eq!(count(), 0);
    std::fs::write(&delta_state, "changed")?;
    let changed = payload(inspect(unchanged["snapshot_ref"].clone()).await?)?;
    assert_eq!(changed["type"], "window_snapshot_delta");
    assert_eq!(changed["changes"].as_array().unwrap().len(), 1);
    assert_eq!(changed["changes"][0]["index"], 2);
    assert_eq!(
        changed["changes"][0]["element"]["label"],
        "Updated fixture item"
    );
    println!(
        "compact fixture bytes: one_changed={}",
        changed.to_string().len()
    );

    // Reconstruct the ordered element array, including the complete ref
    // rebinding, then compare against a fresh full resync without opaque IDs.
    let mut reconstructed = baseline["elements"].as_array().unwrap().clone();
    for change in changed["changes"].as_array().unwrap() {
        reconstructed[change["index"].as_u64().unwrap() as usize] = change["element"].clone();
    }
    for (i, element) in reconstructed.iter_mut().enumerate() {
        element["element_ref"] = changed["element_refs"][i].clone();
        element["parent_ref"] = changed["parent_indices"][i]
            .as_u64()
            .map(|parent| changed["element_refs"][parent as usize].clone())
            .unwrap_or(Value::Null);
    }
    let fresh = payload(inspect(baseline["snapshot_ref"].clone()).await?)?;
    assert_eq!(fresh["type"], "window_snapshot"); // stale base -> full
    let normalize = |mut elements: Vec<Value>| {
        let refs: Vec<_> = elements
            .iter()
            .map(|element| element["element_ref"].clone())
            .collect();
        for element in &mut elements {
            element["parent_ref"] = refs
                .iter()
                .position(|r| *r == element["parent_ref"])
                .map(|index| json!(index))
                .unwrap_or(Value::Null);
            element["element_ref"] = Value::Null;
        }
        elements
    };
    assert_eq!(
        normalize(reconstructed),
        normalize(fresh["elements"].as_array().unwrap().clone())
    );
    let mut latest = fresh;
    for mode in ["extra", "incomplete", "changed"] {
        std::fs::write(&delta_state, mode)?;
        latest = payload(inspect(latest["snapshot_ref"].clone()).await?)?;
        assert_eq!(latest["type"], "window_snapshot");
    }
    // Change bounds, then ensure a legacy response keeps its wire shape.
    // Every accepted native inspection now retires previous action refs.
    let bounded = payload(
        both(
            "inspect_window",
            json!({"context_id":delta_ctx,
        "process_id":101,"window_id":88,"include_screenshot":false,"max_depth":24,
        "delta":{"base_snapshot_ref":latest["snapshot_ref"]}}),
        )
        .await?,
    )?;
    assert_eq!(bounded["type"], "window_snapshot");
    // Legacy and compact snapshots share the exact-target binding, not
    // provider-specific tokens. A wrong window or PID must fail before any
    // effectful backend call, even with otherwise valid authorization.
    let reject_wrong_target = |reference: Value| async move {
        for (pid, window) in [(101, 77), (102, 88)] {
            for (tool, extra) in [
                ("click", json!({})),
                (
                    "type_text",
                    json!({"target_kind":"element","text":"fixture"}),
                ),
                (
                    "keyboard_input",
                    json!({"target_kind":"element","key":"return"}),
                ),
                ("set_ui_value", json!({"value":"fixture"})),
            ] {
                let mut args = json!({"context_id":delta_ctx, "process_id":pid,"window_id":window,"element_ref":reference});
                args.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                let denied = both(tool, args).await?;
                assert!(
                    denied.to_string().contains("ui_element_ref_stale"),
                    "wrong-window ref for {tool} accepted or wrong error: {denied}"
                );
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    reject_wrong_target(bounded["elements"][1]["element_ref"].clone()).await?;
    let legacy_inspect = payload(
        both(
            "inspect_window",
            json!({"context_id":delta_ctx,
        "process_id":101,"window_id":88,"include_screenshot":false}),
        )
        .await?,
    )?;
    assert!(legacy_inspect.get("delta_status").is_none());
    assert!(legacy_inspect.get("context_id").is_none());
    reject_wrong_target(legacy_inspect["elements"][1]["element_ref"].clone()).await?;
    let stale_after_legacy = both(
        "click",
        json!({"context_id":delta_ctx,"process_id":101,"window_id":88,
        "element_ref":bounded["elements"][1]["element_ref"]}),
    )
    .await?;
    assert!(
        stale_after_legacy
            .to_string()
            .contains("ui_element_ref_stale")
    );
    // A failed inspection may have invalidated provider tokens; old refs
    // must not remain usable even if no new snapshot is published.
    let failed = both(
        "inspect_window",
        json!({"context_id":delta_ctx,"process_id":101,
        "window_id":99,"include_screenshot":false}),
    )
    .await?;
    assert_eq!(failed["result"]["isError"], true);
    let stale_after_failure = both(
        "click",
        json!({"context_id":delta_ctx,"process_id":101,"window_id":88,
        "element_ref":legacy_inspect["elements"][1]["element_ref"]}),
    )
    .await?;
    assert!(
        stale_after_failure
            .to_string()
            .contains("ui_element_ref_stale")
    );
    assert_eq!(count(), 0);

    // Other context's opaque base is never accepted as a patch baseline.
    let other = payload(both("open_interaction_context", json!({})).await?)?;
    let resync = payload(
        both(
            "inspect_window",
            json!({"context_id":other["context_id"],
        "process_id":101,"window_id":88,"include_screenshot":false,
        "delta":{"base_snapshot_ref":bounded["snapshot_ref"]}}),
        )
        .await?,
    )?;
    assert_eq!(resync["type"], "window_snapshot");
    let expanded = payload(
        both(
            "expand_interaction_scope",
            json!({
                "context_id":other["context_id"],"reason":"fixture scope test"
            }),
        )
        .await?,
    )?;
    assert_eq!(expanded["type"], "interaction_scope_expanded");
    let after_expand = both(
        "inspect_window",
        json!({"context_id":other["context_id"], "process_id":101,
        "window_id":88,"include_screenshot":false}),
    )
    .await?;
    assert!(
        after_expand
            .to_string()
            .contains("window_scope_context_required")
    );

    payload(
        both(
            "close_interaction_context",
            json!({"context_id":other["context_id"]}),
        )
        .await?,
    )?;
    payload(both("close_interaction_context", json!({"context_id":delta_ctx})).await?)?;
    assert_eq!(count(), 0);
    let action_ctx = payload(both("open_interaction_context", json!({})).await?)?;
    let ctx = &action_ctx["context_id"];
    let invalid = both(
        "click",
        json!({"context_id":ctx,"x":20,"y":30,"post_verify":post}),
    )
    .await?;
    assert!(invalid.get("error").is_some());
    assert_eq!(count(), 0);

    let legacy = payload(
        both(
            "click",
            json!({"context_id":ctx,"process_id":101,
        "window_id":77,"x":20,"y":30}),
        )
        .await?,
    )?;
    assert_eq!(legacy["type"], "pointer_click_completed");
    assert!(legacy.get("verification").is_none());
    assert_eq!(count(), 1);
    let op_id = handle.new_operation_id();
    let args = json!({"context_id":ctx,"process_id":101,"window_id":77,"x":20,"y":30,
        "operation_id":op_id,"post_verify":post});
    let complete = payload(both("click", args.clone()).await?)?;
    assert_eq!(complete["operation_id"], op_id);
    assert_eq!(complete["action_completed"], true);
    assert_eq!(complete["verified"], true);
    assert_ne!(complete["verification_operation_id"], op_id);
    assert_eq!(count(), 3);
    let evidence = payload(both("get_operation", json!({"operation_id":op_id})).await?)?;
    assert_eq!(evidence["state"], "succeeded");
    let replay = both("click", args).await?;
    assert_eq!(replay["result"]["isError"], true);
    assert_eq!(count(), 3);

    let typed = payload(
        both(
            "type_text",
            json!({"context_id":ctx,"target_kind":"window",
        "process_id":101,"window_id":77,"text":"fixture","post_verify":post}),
        )
        .await?,
    )?;
    assert_eq!(typed["action"]["type"], "type_text_completed");
    assert_eq!(typed["verified"], true);
    assert_eq!(count(), 5);
    // The fixture reports one sample; default two-sample requirement may not
    // be promoted to satisfied by the composite response.
    let short = payload(
        both(
            "click",
            json!({"context_id":ctx,"process_id":101,
        "window_id":77,"x":20,"y":30,"post_verify":{"expect":post["expect"]}}),
        )
        .await?,
    )?;
    assert_eq!(short["action_completed"], true);
    assert_eq!(short["verified"], false);
    assert_eq!(short["verification"]["status"], "unknown");
    assert_eq!(count(), 7);
    let partial = payload(
        both(
            "click",
            json!({"context_id":ctx,"process_id":101,
        "window_id":98,"x":20,"y":30,"post_verify":post}),
        )
        .await?,
    )?;
    assert_eq!(partial["action_completed"], true);
    assert_eq!(partial["verified"], false);
    assert_eq!(partial["retry_safe"], false);
    assert_eq!(partial["verification"]["status"], "unavailable");
    assert_eq!(count(), 9);
    let evidence = payload(
        both(
            "get_operation",
            json!({"operation_id":partial["operation_id"]}),
        )
        .await?,
    )?;
    assert_eq!(evidence["state"], "succeeded");
    let logs: Vec<Value> = std::fs::read_to_string(&action_log)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    for pair in logs[1..].chunks_exact(2) {
        assert_eq!(pair[1]["tool"], "verify_state");
        assert_eq!(pair[0]["pid"], pair[1]["pid"]);
        assert_eq!(pair[0]["window_id"], pair[1]["window_id"]);
    }
    // The newly published element ref of a patch is usable for the normal
    // exact-window action contract; the ordinal itself is never authority.
    let full = payload(
        both(
            "inspect_window",
            json!({"context_id":ctx,"process_id":101,
        "window_id":88,"include_screenshot":false,"delta":{}}),
        )
        .await?,
    )?;
    let patch = payload(both("inspect_window", json!({"context_id":ctx,"process_id":101,
        "window_id":88,"include_screenshot":false,"delta":{"base_snapshot_ref":full["snapshot_ref"]}})).await?)?;
    assert_eq!(patch["type"], "window_snapshot_delta");
    let parallel = payload(
        both(
            "inspect_window",
            json!({"open_context":true,
        "process_id":101,"window_id":77,"include_screenshot":false}),
        )
        .await?,
    )?;
    let click = payload(
        both(
            "click",
            json!({"context_id":ctx,"process_id":101,
        "window_id":88,"element_ref":patch["element_refs"][1]}),
        )
        .await?,
    )?;
    assert_eq!(click["type"], "pointer_click_completed");
    assert_eq!(count(), 10);
    for args in [
        json!({"context_id":ctx,"process_id":101,"window_id":88,"element_ref":patch["element_refs"][1]}),
        json!({"context_id":parallel["context_id"],"process_id":101,"window_id":77,"element_ref":parallel["elements"][1]["element_ref"]}),
    ] {
        let refused = both("click", args).await?;
        assert!(refused.to_string().contains("ui_element_ref_stale"));
    }
    assert_eq!(count(), 10);
    let after_action = payload(both("inspect_window",json!({"context_id":ctx,"process_id":101,
        "window_id":88,"include_screenshot":false,"delta":{"base_snapshot_ref":patch["snapshot_ref"]}})).await?)?;
    assert_eq!(after_action["type"], "window_snapshot_delta");
    // A producer outside the northbound service shares the Hub epoch.
    // The isolated mock backend never touches the physical desktop.
    handle
        .start_command(DeviceCommand::PointerClick {
            x: 20,
            y: 30,
            button: computer_use_mcp_gateway::v2_m0::PointerButton::Left,
        })
        .await?
        .wait()
        .await?;
    assert_eq!(count(), 11);
    let stale_direct = both(
        "click",
        json!({"context_id":ctx,"process_id":101,"window_id":88,
        "element_ref":after_action["element_refs"][1]}),
    )
    .await?;
    assert!(stale_direct.to_string().contains("ui_element_ref_stale"));
    assert_eq!(count(), 11);
    payload(
        both(
            "close_interaction_context",
            json!({"context_id":parallel["context_id"]}),
        )
        .await?,
    )?;
    // An ambiguous action must never start post verification.
    let ambiguous_id = handle.new_operation_id();
    let ambiguous = both(
        "click",
        json!({"context_id":ctx,"process_id":101,"window_id":96,
        "x":20,"y":30,"operation_id":ambiguous_id,"post_verify":post}),
    )
    .await?;
    assert_eq!(ambiguous["result"]["isError"], true);
    assert!(ambiguous.to_string().contains(&ambiguous_id));
    assert_eq!(count(), 12);
    assert_eq!(
        handle
            .desktop_quarantine()
            .await
            .context("ambiguous fixture action")?
            .operation_id,
        ambiguous_id
    );
    for server in extra_servers {
        server.abort();
    }
    shutdown_tx.send(true)?;
    tokio::time::timeout(E2E_EVENTUALLY, agent_task)
        .await??
        .context("Agent shutdown")?;
    http_server.abort();
    server.abort();
    std::fs::remove_dir_all(state_root)?;
    Ok(())
}
