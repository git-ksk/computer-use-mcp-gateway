#![cfg(unix)]

use anyhow::{Context, Result};
use computer_use_mcp_gateway::{
    v2_execution_safety::{IndeterminateReason, OperationOwner, OperationPurposeV1},
    v2_m0::{DeviceCommand, DeviceIdentity, DeviceResult, GrantAuthority, ShellRequest},
    v2_m0_execution::{HubOperationState, IndeterminateResolution},
    v2_m0_transport::HubIdentity,
    v2_m0_trust::ClientAuthorizationPolicy,
    v2_m1::ReconnectPolicy,
    v2_m1_agent::{AgentService, AgentServiceConfig},
    v2_m1_grpc::{
        MAX_GRPC_TRANSPORT_MESSAGE_BYTES, proto::agent_control_server::AgentControlServer,
    },
    v2_m1_hub::{HubCommandError, HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
    v2_m1_keys::AgentProvisionedMaterial,
    v2_m1_northbound::{TrustedProxyConfig, V2NorthboundMcp, build_trusted_proxy_router},
    v2_maintenance::{
        RequestComparisonReport, compare_quarantined_request_read_only,
        inspect_quarantines_read_only,
    },
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use std::{path::PathBuf, time::Duration};
use tokio::sync::watch;
use tonic::transport::{Identity, Server, ServerTlsConfig};

// Partition is created by explicitly aborting the transport. Do not make this
// recovery/quarantine test depend on hosted-runner sub-second scheduling. Keep
// the Agent acknowledgement deadline (3x interval) comfortably below the Hub
// timeout while leaving multi-second scheduling headroom under runner load.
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

async fn wait_generation(
    handle: &computer_use_mcp_gateway::v2_m1_hub::HubHandle,
    greater_than: u64,
) -> Result<u64> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(generation) = handle.current_generation().await
                && generation > greater_than
            {
                return generation;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("Agent did not connect with a newer generation")
}

fn agent_config(
    endpoint: String,
    device_id: String,
    cwd: PathBuf,
    state_dir: PathBuf,
) -> AgentServiceConfig {
    AgentServiceConfig {
        hub_endpoint: endpoint,
        hub_domain: "localhost".into(),
        device_id,
        allowed_file_roots: vec![cwd.clone()],
        allowed_write_roots: vec![],
        denied_write_subpaths: vec![],
        allowed_cwd_roots: vec![cwd],
        state_dir,
        ephemeral_data_parent: None,
        heartbeat_interval: E2E_AGENT_HEARTBEAT_INTERVAL,
        reconnect: ReconnectPolicy {
            initial_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
            max_attempts: 10,
        },
        cua: None,
    }
}

fn agent_material(
    device_identity: DeviceIdentity,
    hub_identity: &HubIdentity,
    grant_authority: &GrantAuthority,
    cert_der: Vec<u8>,
) -> AgentProvisionedMaterial {
    AgentProvisionedMaterial {
        device_identity,
        trusted_hub: hub_identity.verifier(),
        grant_verifier: grant_authority.verifier(),
        additional_grant_verifiers: vec![],
        hub_rotation: None,
        tls_root_der: cert_der,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partition_after_dispatch_quarantines_across_agent_restart_and_fences_competing_principal()
-> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = temp_dir("partition-recovery");
    let hub_state = root.join("hub");
    let agent_state = root.join("agent");
    std::fs::create_dir_all(&hub_state)?;
    std::fs::create_dir_all(&agent_state)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hub_state, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&agent_state, std::fs::Permissions::from_mode(0o700))?;
    let effect_marker = root.join("ambiguous-effect");
    let started_marker = root.join("worker-started");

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
    let endpoint = format!("https://localhost:{}", address.port());
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let first_cert_pem = cert_pem.clone();
    let first_key_pem = key_pem.clone();
    let server = tokio::spawn(async move {
        Server::builder()
            .tls_config(
                ServerTlsConfig::new().identity(Identity::from_pem(first_cert_pem, first_key_pem)),
            )?
            .add_service(
                AgentControlServer::new(hub)
                    .max_decoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES),
            )
            .serve_with_incoming(incoming)
            .await
    });

    let mut first_agent = AgentService::new(
        agent_config(
            endpoint.clone(),
            device_id.clone(),
            cwd.clone(),
            agent_state.clone(),
        ),
        agent_material(
            device_identity.clone(),
            &hub_identity,
            &grant_authority,
            cert_der.clone(),
        ),
    )?;
    let (_first_shutdown_tx, first_shutdown_rx) = watch::channel(false);
    let first_task = tokio::spawn(async move { first_agent.run(first_shutdown_rx).await });
    let initial_generation = wait_generation(&handle, 0).await?;

    let alice = OperationOwner::new("https://issuer.example", "alice")?;
    let bob = OperationOwner::new("https://issuer.example", "bob")?;
    let command = format!(
        "printf worker-started > '{}'; sleep 1; printf ambiguous-effect > '{}'",
        started_marker.display(),
        effect_marker.display()
    );
    let key = b"fixture-audit-key-32-bytes-minimum-only";
    let candidate = serde_json::json!({
        "command": command, "cwd": cwd.to_string_lossy(), "timeout_ms": 5000,
        "env": {}, "operation_purpose": "test_execution"
    });
    let operation_id = handle.new_operation_id();
    let proxy_config =
        TrustedProxyConfig::new("https://hub.example/mcp", "https://issuer.example", "alice")?;
    let mut policy = ClientAuthorizationPolicy::default();
    policy.allow_device_capability(
        proxy_config.principal(),
        &device_id,
        computer_use_mcp_gateway::v2_m0::DeviceCapability::Shell,
    );
    let mcp = build_trusted_proxy_router(
        V2NorthboundMcp::new(handle.clone(), policy)
            .with_request_fingerprint_secret(key.as_slice()),
        proxy_config,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let mcp_task = tokio::spawn(async move { axum::serve(listener, mcp).await });
    let mut arguments = candidate.clone();
    arguments["operation_id"] = serde_json::json!(operation_id);
    let pending = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "shell")
            .header("Accept", "application/json, text/event-stream")
            .json(&serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"shell","arguments":arguments,
                    "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                             "io.modelcontextprotocol/clientCapabilities":{}}}
            }))
            .send()
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !started_marker.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("Agent local worker did not start before partition")?;

    // Drop the Agent network/runtime future only after the exact local worker has
    // started. Hub dispatch admission alone does not prove spawn has occurred.
    // The already-spawned local worker can still complete, modeling a
    // partition where the side effect and result delivery race independently.
    first_task.abort();
    let _ = first_task.await;

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if handle
                .desktop_quarantine()
                .await
                .is_some_and(|q| q.operation_id == operation_id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("Hub did not quarantine partitioned operation")?;
    let response = tokio::time::timeout(Duration::from_secs(3), pending)
        .await
        .context("partitioned MCP request did not finish")???;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = response.json().await?;
    assert!(
        body.get("error").is_some() || body["result"]["isError"] == true,
        "MCP must report ambiguous result: {body}"
    );
    mcp_task.abort();
    let _ = mcp_task.await;
    let quarantine = handle.desktop_quarantine().await.unwrap();
    assert_eq!(quarantine.operation_id, operation_id);
    assert_eq!(quarantine.owner, alice);
    assert_eq!(quarantine.reason, IndeterminateReason::ConnectionLost);
    let recovery = handle
        .operation_recovery_as(alice.clone(), &operation_id)
        .await?;
    assert_eq!(recovery.state, HubOperationState::Indeterminate);
    assert_eq!(
        recovery.indeterminate_reason,
        Some(IndeterminateReason::ConnectionLost)
    );
    assert!(recovery.result.is_none());

    // The local effect can finish after transport loss. This is precisely why
    // reconnect cannot infer success/failure from liveness.
    tokio::time::timeout(Duration::from_secs(6), async {
        while !effect_marker.is_file() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("modeled side effect did not complete after partition")?;

    // Crash/restart the Hub itself after quarantine is durable. The replacement
    // process must reconstruct the exact owner/generation quarantine from the
    // checkpoint before any Agent reconnects.
    server.abort();
    let _ = server.await;
    drop(handle);

    let (restarted_hub, handle) = SingleDeviceHub::new(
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
    assert_eq!(restarted_hub.device_id(), device_id);
    let restored_quarantine = handle
        .desktop_quarantine()
        .await
        .ok_or_else(|| anyhow::anyhow!("Hub restart forgot desktop quarantine"))?;
    assert_eq!(restored_quarantine.operation_id, operation_id);
    assert_eq!(restored_quarantine.owner, alice);
    assert_eq!(restored_quarantine.device_generation, initial_generation);
    let report = inspect_quarantines_read_only(&hub_state, None)?;
    let audit = report
        .quarantines
        .iter()
        .find(|q| q.blocking_operation_id == operation_id)
        .unwrap();
    assert_eq!(audit.operation_purpose, OperationPurposeV1::TestExecution);
    assert!(audit.request_fingerprint_present);
    let public_report = serde_json::to_string(&report)?;
    assert!(!public_report.contains("worker-started"));
    assert!(!public_report.contains("fixture-audit-key"));
    for (input, secret, expected) in [
        (
            candidate.clone(),
            key.as_slice(),
            RequestComparisonReport::SameRequest,
        ),
        (
            candidate.clone(),
            b"another-generation-key-32-byte-fixture".as_slice(),
            RequestComparisonReport::Unavailable,
        ),
        (
            candidate.clone(),
            b"".as_slice(),
            RequestComparisonReport::Unavailable,
        ),
    ] {
        assert_eq!(
            compare_quarantined_request_read_only(
                &hub_state,
                &operation_id,
                "shell",
                input,
                secret
            )?,
            expected
        );
    }
    let mut different = candidate.clone();
    different["timeout_ms"] = serde_json::json!(5001);
    assert_eq!(
        compare_quarantined_request_read_only(&hub_state, &operation_id, "shell", different, key)?,
        RequestComparisonReport::DifferentRequest
    );
    assert!(
        handle
            .operation_recovery_as(bob.clone(), &operation_id)
            .await
            .is_err()
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let restarted_endpoint = format!("https://localhost:{}", address.port());
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let restarted_server = tokio::spawn(async move {
        Server::builder()
            .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)))?
            .add_service(
                AgentControlServer::new(restarted_hub)
                    .max_decoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_TRANSPORT_MESSAGE_BYTES),
            )
            .serve_with_incoming(incoming)
            .await
    });

    let mut second_agent = AgentService::new(
        agent_config(restarted_endpoint, device_id, cwd.clone(), agent_state),
        agent_material(device_identity, &hub_identity, &grant_authority, cert_der),
    )?;
    let (second_shutdown_tx, second_shutdown_rx) = watch::channel(false);
    let second_task = tokio::spawn(async move { second_agent.run(second_shutdown_rx).await });
    let new_generation = wait_generation(&handle, initial_generation).await?;
    assert!(new_generation > initial_generation);
    let still_quarantined = handle.desktop_quarantine().await.unwrap();
    assert_eq!(still_quarantined.operation_id, operation_id);
    assert_eq!(still_quarantined.owner, alice);

    let blocked = handle
        .start_command_as(
            bob.clone(),
            DeviceCommand::Shell {
                request: ShellRequest {
                    command: "printf should-not-run".into(),
                    cwd: cwd.to_string_lossy().into_owned(),
                    env: vec![],
                    timeout_ms: 2_000,
                },
            },
        )
        .await?
        .wait()
        .await;
    assert!(matches!(
        blocked,
        Err(HubCommandError::DeviceIndeterminate { operation_id: ref blocked_id }) if blocked_id == &operation_id
    ));

    handle
        .resolve_indeterminate(
            &operation_id,
            alice,
            IndeterminateResolution::ConfirmedCompleted,
            "integration fixture observed the post-partition side-effect marker",
        )
        .await?;
    let reused_shell = handle
        .start_command_as(
            bob,
            DeviceCommand::Shell {
                request: ShellRequest {
                    command: "printf reused".into(),
                    cwd: cwd.to_string_lossy().into_owned(),
                    env: vec![],
                    timeout_ms: 2_000,
                },
            },
        )
        .await?
        .wait()
        .await?;
    assert!(matches!(reused_shell.result, DeviceResult::Shell { .. }));

    let _ = second_shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), second_task).await;
    restarted_server.abort();
    let _ = restarted_server.await;
    let _ = std::fs::remove_dir_all(root);
    Ok(())
}

#[cfg(target_os = "macos")]
mod real_storage_partition {
    use super::*;
    use computer_use_mcp_gateway::{
        v2_execution_safety::ExecutionEvidence,
        v2_m0_transport::AgentToHub,
        v2_m1_grpc::{
            decode_agent_frame,
            proto::{
                AgentFrame, HubFrame, agent_control_client::AgentControlClient,
                agent_control_server::AgentControl,
            },
        },
        v2_m1_persistence::{AgentPersistentState, CheckpointStore},
    };
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, PermissionsExt},
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tokio::sync::mpsc;
    use tokio_stream::{
        Stream,
        wrappers::{ReceiverStream, TcpListenerStream},
    };
    use tonic::{Request, Response, Status, Streaming};

    // Test-only relay: forwards signed messages unchanged except for the first
    // terminal result, which is deliberately lost before the real Hub sees it.
    #[derive(Clone)]
    struct ResultLossRelay {
        upstream: String,
        dropped: Arc<AtomicBool>,
        reconnect_allowed: Arc<AtomicBool>,
    }

    #[tonic::async_trait]
    impl AgentControl for ResultLossRelay {
        type OpenSessionStream = Pin<Box<dyn Stream<Item = Result<HubFrame, Status>> + Send>>;
        async fn open_session(
            &self,
            request: Request<Streaming<AgentFrame>>,
        ) -> Result<Response<Self::OpenSessionStream>, Status> {
            if self.dropped.load(Ordering::SeqCst) && !self.reconnect_allowed.load(Ordering::SeqCst)
            {
                return Err(Status::unavailable("fixture partition"));
            }
            let mut client = AgentControlClient::connect(self.upstream.clone())
                .await
                .map_err(|_| Status::unavailable("fixture upstream"))?;
            let (to_hub, to_hub_rx) = mpsc::channel(16);
            let mut from_hub = client
                .open_session(ReceiverStream::new(to_hub_rx))
                .await?
                .into_inner();
            let mut from_agent = request.into_inner();
            let (to_agent, to_agent_rx) = mpsc::channel(16);
            let dropped = self.dropped.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        frame = from_agent.message() => {
                            let Ok(Some(frame)) = frame else { break; };
                            if matches!(decode_agent_frame(frame.clone()), Ok(AgentToHub::Result(_)))
                                && !dropped.swap(true, Ordering::SeqCst)
                            {
                                break;
                            }
                            if to_hub.send(frame).await.is_err() { break; }
                        }
                        frame = from_hub.message() => {
                            let Ok(Some(frame)) = frame else { break; };
                            if to_agent.send(Ok(frame)).await.is_err() { break; }
                        }
                    }
                }
            });
            Ok(Response::new(Box::pin(ReceiverStream::new(to_agent_rx))))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires disposable isolated <=512 MiB HFS+ volume"]
    async fn real_enospc_lost_shell_result_reconciles_without_replay() -> Result<()> {
        let mount = PathBuf::from(
            std::env::var_os("CUMG_TEST_ENOSPC_VOLUME").context("fixture volume required")?,
        );
        assert!(mount.is_absolute());
        assert!(fs2::total_space(&mount)? <= 512 * 1024 * 1024);
        assert_ne!(
            std::fs::metadata(&mount)?.dev(),
            std::fs::metadata(mount.parent().unwrap())?.dev()
        );
        assert_ne!(
            std::fs::metadata(&mount)?.dev(),
            std::fs::metadata(std::env::temp_dir())?.dev()
        );
        let root = temp_dir("physical-shell-partition");
        let hub_state = root.join("hub");
        let agent_state = mount.join("cumg-agent-partition-state");
        std::fs::create_dir(&agent_state)?;
        std::fs::set_permissions(&agent_state, std::fs::Permissions::from_mode(0o700))?;
        let cwd = root.clone();
        let started = root.join("started");
        let release = root.join("release");
        let effect = root.join("effect");
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".into()])?;
        let device_identity = DeviceIdentity::generate();
        let hub_identity = HubIdentity::generate();
        let grant_authority = GrantAuthority::generate();
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: hub_state,
                heartbeat_timeout: Duration::from_secs(10),
                max_agent_session_lifetime: Duration::from_secs(3600),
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
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream_url = format!("http://{}", upstream.local_addr()?);
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(AgentControlServer::new(hub))
                .serve_with_incoming(TcpListenerStream::new(upstream))
                .await
        });
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("https://localhost:{}", relay_listener.local_addr()?.port());
        let dropped = Arc::new(AtomicBool::new(false));
        let reconnect_allowed = Arc::new(AtomicBool::new(false));
        let relay = ResultLossRelay {
            upstream: upstream_url,
            dropped: dropped.clone(),
            reconnect_allowed: reconnect_allowed.clone(),
        };
        let cert_pem = cert.pem();
        let cert_der = cert.der().to_vec();
        let key_pem = signing_key.serialize_pem();
        let relay_task = tokio::spawn(async move {
            Server::builder()
                .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)))?
                .add_service(AgentControlServer::new(relay))
                .serve_with_incoming(TcpListenerStream::new(relay_listener))
                .await
        });
        let mut config = agent_config(endpoint, device_id, cwd.clone(), agent_state.clone());
        config.reconnect.initial_delay = Duration::from_millis(200);
        config.reconnect.max_delay = Duration::from_millis(500);
        config.reconnect.max_attempts = 30;
        let material = agent_material(device_identity, &hub_identity, &grant_authority, cert_der);
        let mut agent = AgentService::new(config.clone(), material.clone())?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let agent_task = tokio::spawn(async move { agent.run(shutdown_rx).await });
        let generation = wait_generation(&handle, 0).await?;
        let owner = OperationOwner::new("https://issuer.example", "alice")?;
        let pending = handle.start_command_as(owner.clone(), DeviceCommand::Shell {
            request: ShellRequest {
                command: format!("printf started > '{}'; while [ ! -f '{}' ]; do sleep 0.05; done; printf effect >> '{}'", started.display(), release.display(), effect.display()),
                cwd: cwd.to_string_lossy().into_owned(), env: vec![], timeout_ms: 30_000,
            },
        }).await?;
        let operation_id = pending.operation_id.clone();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !started.is_file() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        let filler_path = mount.join("cumg-partition-filler");
        let mut filler = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&filler_path)?;
        let mut total = 0;
        for size in [65536, 4096, 512] {
            let bytes = vec![0x5a; size];
            loop {
                assert!(total <= 512 * 1024 * 1024);
                match filler.write(&bytes) {
                    Ok(n) if n > 0 => total += n,
                    Err(error) if error.kind() == std::io::ErrorKind::StorageFull => break,
                    other => panic!("unexpected isolated filler write: {other:?}"),
                }
            }
        }
        let _ = filler.sync_all();
        assert_eq!(fs2::available_space(&mount)?, 0);
        std::fs::write(&release, b"release")?;
        tokio::time::timeout(Duration::from_secs(8), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("terminal result was not produced under real ENOSPC")?;
        let available_after_terminal = fs2::available_space(&mount)?;
        assert!(
            available_after_terminal > 4 * 1024 * 1024,
            "reserve was not released"
        );
        let persisted: AgentPersistentState =
            CheckpointStore::new(&agent_state, "agent")?.load_latest()?;
        assert!(
            persisted
                .terminal_evidence
                .iter()
                .any(|proof| proof.operation.operation_id == operation_id)
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            while handle
                .desktop_quarantine()
                .await
                .is_none_or(|q| q.operation_id != operation_id)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("lost result did not quarantine exact operation")?;
        assert!(pending.wait().await.is_err());
        drop(filler);
        std::fs::remove_file(&filler_path)?;
        // Stop the old Agent while the relay still rejects reconnects.
        // The replacement must reconstruct terminal proof from disk.
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), agent_task)
            .await
            .context("old Agent shutdown timed out")???;
        let mut restarted = AgentService::new(config, material)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        reconnect_allowed.store(true, Ordering::SeqCst);
        let agent_task = tokio::spawn(async move { restarted.run(shutdown_rx).await });
        wait_generation(&handle, generation).await?;
        tokio::time::timeout(Duration::from_secs(8), async {
            while handle.desktop_quarantine().await.is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("authoritative proof did not reconcile")?;
        let recovered = handle.operation_recovery_as(owner, &operation_id).await?;
        assert_eq!(recovered.state, HubOperationState::Completed);
        assert_eq!(
            recovered.receipt.unwrap().evidence,
            ExecutionEvidence::VerifiedAgentResult
        );
        assert_eq!(std::fs::read(&effect)?, b"effect");
        eprintln!(
            "real_enospc_lost_result_reconciled free_after_terminal={available_after_terminal}"
        );
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), agent_task)
            .await
            .context("fixture Agent shutdown timed out")???;
        drop(handle);
        relay_task.abort();
        server.abort();
        let _ = relay_task.await;
        let _ = server.await;
        // A server connection may still be finishing its final durable write.
        // Wait only on the fixture-owned directories, never the live state.
        for path in [&root, &agent_state] {
            for attempt in 0..20 {
                match std::fs::remove_dir_all(path) {
                    Ok(()) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                    Err(error) if attempt == 19 => return Err(error.into()),
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        }
        Ok(())
    }
}
