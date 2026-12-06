//! Standard OpenTelemetry/OTLP bootstrap and payload-safe V2 telemetry helpers.
//!
//! OTLP is opt-in through the standard `OTEL_EXPORTER_OTLP_*_ENDPOINT`
//! environment variables. Exporter protocol, headers, timeouts, and signal
//! overrides are resolved by `opentelemetry-otlp` from the standard OTel env
//! variables. Default structured logs stay local and payload-free.
//!
//! Metric helpers are intentionally typed. Callers cannot attach operation IDs,
//! device IDs, principals, paths, command names, or other high-cardinality data
//! as metric attributes.

use crate::{
    v2_execution_safety::{IndeterminateReason, RetirementCapacity, RetirementCapacityStatus},
    v2_m0::DeviceCapability,
    v2_m0_execution::IndeterminateResolution,
    v2_m0_transport::CancellationDisposition,
};
use anyhow::{Context, Result};
use opentelemetry::{KeyValue, global, metrics::Histogram, trace::TracerProvider as _};
use opentelemetry_sdk::{Resource, metrics::SdkMeterProvider, trace::SdkTracerProvider};
use std::{
    sync::OnceLock,
    time::{Duration, Instant},
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt as _, util::SubscriberInitExt as _};

pub trait SafeErrorCode {
    fn safe_error_code(&self) -> &'static str;
}

pub struct ObservabilityGuard {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
}

impl Drop for ObservabilityGuard {
    fn drop(&mut self) {
        if let Some(provider) = &self.tracer_provider {
            let _ = provider.shutdown_with_timeout(Duration::from_secs(5));
        }
        if let Some(provider) = &self.meter_provider {
            let _ = provider.shutdown_with_timeout(Duration::from_secs(5));
        }
    }
}

pub fn init(service_name: &'static str) -> Result<ObservabilityGuard> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let signals = OtlpSignals::from_environment();
    if signals.disabled || (!signals.traces && !signals.metrics) {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer())
            .try_init()
            .context("failed to initialize tracing subscriber")?;
        return Ok(ObservabilityGuard {
            tracer_provider: None,
            meter_provider: None,
        });
    }

    let resource = Resource::builder().with_service_name(service_name).build();
    let (tracer_provider, tracer) = if signals.traces {
        // `build()` intentionally delegates transport/protocol/endpoint/header/
        // timeout selection to opentelemetry-otlp's standard environment resolver.
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .build()
            .context("failed to build OTLP span exporter")?;
        let provider = SdkTracerProvider::builder()
            .with_resource(resource.clone())
            .with_batch_exporter(exporter)
            .build();
        let tracer = provider.tracer(service_name);
        (Some(provider), Some(tracer))
    } else {
        (None, None)
    };

    let meter_provider = if signals.metrics {
        let exporter = opentelemetry_otlp::MetricExporter::builder()
            .build()
            .context("failed to build OTLP metric exporter")?;
        let provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_periodic_exporter(exporter)
            .build();
        global::set_meter_provider(provider.clone());
        Some(provider)
    } else {
        None
    };

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .with(tracer.map(|tracer| tracing_opentelemetry::layer().with_tracer(tracer)))
        .try_init()
        .context("failed to initialize OpenTelemetry tracing subscriber")?;

    if meter_provider.is_some() {
        init_stage_histograms();
    }
    Ok(ObservabilityGuard {
        tracer_provider,
        meter_provider,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRejectReason {
    RateLimit,
    ConcurrencyLimit,
    WrongDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestRejectReason {
    RateLimit,
    ConcurrencyLimit,
    LocalTrustGate,
    PeerRateLimit,
    PeerConcurrencyLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationOutcome {
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceComponent {
    Hub,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailureReason {
    InvalidToken,
    Unavailable,
    InsufficientScope,
    AuthorizationDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendFailureReason {
    Connect,
    Tool,
    Timeout,
    AmbiguousOutcome,
    Reconnect,
}

/// Closed, process-local timing boundaries. These are nested measurements,
/// not mutually exclusive stages or cross-host timestamps.
#[repr(usize)]
#[derive(Debug, Clone, Copy)]
pub enum LatencyStage {
    NorthboundHandler,
    NorthboundExecution,
    HubDispatch,
    HubGrantSigning,
    HubPersistence,
    HubEncodeEnqueue,
    AgentPersistence,
    AgentComputerUse,
    CuaCall,
}

impl LatencyStage {
    const ALL: [Self; 9] = [
        Self::NorthboundHandler,
        Self::NorthboundExecution,
        Self::HubDispatch,
        Self::HubGrantSigning,
        Self::HubPersistence,
        Self::HubEncodeEnqueue,
        Self::AgentPersistence,
        Self::AgentComputerUse,
        Self::CuaCall,
    ];

    const fn metric_name(self) -> &'static str {
        match self {
            Self::NorthboundHandler => "cumg.v2.latency.northbound_handler",
            Self::NorthboundExecution => "cumg.v2.latency.northbound_execution",
            Self::HubDispatch => "cumg.v2.latency.hub_dispatch",
            Self::HubGrantSigning => "cumg.v2.latency.hub_grant_signing",
            Self::HubPersistence => "cumg.v2.latency.hub_persistence",
            Self::HubEncodeEnqueue => "cumg.v2.latency.hub_encode_enqueue",
            Self::AgentPersistence => "cumg.v2.latency.agent_persistence",
            Self::AgentComputerUse => "cumg.v2.latency.agent_computer_use",
            Self::CuaCall => "cumg.v2.latency.cua_call",
        }
    }
}

// Explicit millisecond bounds cover sub-ms signing and persistence, the
// 200ms local observation goal, and seconds-long end-to-end tails.
const STAGE_LATENCY_BUCKETS_MS: &[f64] = &[
    0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 50.0, 75.0, 100.0, 125.0, 150.0, 175.0, 200.0,
    225.0, 250.0, 300.0, 400.0, 500.0, 750.0, 1000.0, 1500.0, 2000.0, 3000.0, 4000.0, 5000.0,
    10000.0, 30000.0, 60000.0,
];

static STAGE_HISTOGRAMS: OnceLock<[Histogram<f64>; LatencyStage::ALL.len()]> = OnceLock::new();

fn build_stage_histograms(
    meter: &opentelemetry::metrics::Meter,
) -> [Histogram<f64>; LatencyStage::ALL.len()] {
    LatencyStage::ALL.map(|stage| {
        meter
            .f64_histogram(stage.metric_name())
            .with_unit("ms")
            .with_boundaries(STAGE_LATENCY_BUCKETS_MS.to_vec())
            .build()
    })
}

fn init_stage_histograms() {
    STAGE_HISTOGRAMS
        .get_or_init(|| build_stage_histograms(&global::meter("computer-use-mcp-gateway")));
}

/// No clock read or metric instrument creation occurs on the request path when
/// OTLP metrics are disabled. A timer records elapsed time even on refusal/cancellation, without
/// retaining IDs, arguments, backend payloads, or arbitrary labels.
#[must_use]
pub struct StageTimer(Option<(&'static Histogram<f64>, Instant)>);

impl StageTimer {
    pub fn start(stage: LatencyStage) -> Self {
        Self(
            STAGE_HISTOGRAMS
                .get()
                .map(|histograms| (&histograms[stage as usize], Instant::now())),
        )
    }
}

impl Drop for StageTimer {
    fn drop(&mut self) {
        if let Some((histogram, start)) = self.0.take() {
            histogram.record(start.elapsed().as_secs_f64() * 1_000.0, &[]);
        }
    }
}

pub fn agent_session_started() {
    increment_counter("cumg.v2.agent_session_started", &[]);
}

pub fn agent_session_reauth_requested() {
    increment_counter("cumg.v2.agent_session_reauth_requested", &[]);
}

pub fn agent_session_lifetime_exceeded() {
    increment_counter("cumg.v2.agent_session_lifetime_exceeded", &[]);
}

pub fn grant_signing_failed() {
    increment_counter("cumg.v2.grant_signing_failed", &[]);
}

pub fn external_grant_signed() {
    increment_counter("cumg.v2.external_grant_signed", &[]);
}

pub fn external_grant_rejected() {
    increment_counter("cumg.v2.external_grant_rejected", &[]);
}

pub fn agent_session_rejected(reason: SessionRejectReason) {
    increment_counter(
        "cumg.v2.agent_session_rejected",
        &[KeyValue::new("reason", session_reject_reason_name(reason))],
    );
}

pub fn northbound_request_rejected(reason: RequestRejectReason) {
    increment_counter(
        "cumg.v2.northbound_request_rejected",
        &[KeyValue::new("reason", request_reject_reason_name(reason))],
    );
}

pub fn reconnect_attempt() {
    increment_counter("cumg.v2.reconnect_attempt", &[]);
}

pub fn reconnect_exhausted() {
    increment_counter("cumg.v2.reconnect_exhausted", &[]);
}

pub fn operation_completed(capability: DeviceCapability, outcome: OperationOutcome) {
    increment_counter(
        "cumg.v2.operation_completed",
        &[
            KeyValue::new("capability", capability_name(capability)),
            KeyValue::new("outcome", operation_outcome_name(outcome)),
        ],
    );
}

pub fn operation_indeterminate(reason: IndeterminateReason) {
    increment_counter(
        "cumg.v2.operation_indeterminate",
        &[KeyValue::new("reason", indeterminate_reason_name(reason))],
    );
}

pub fn quarantine_created() {
    increment_counter("cumg.v2.quarantine_created", &[]);
}

pub fn quarantine_resolved() {
    increment_counter("cumg.v2.quarantine_resolved", &[]);
}

pub fn retirement_capacity_observed(capacity: RetirementCapacity) {
    record_gauge("cumg.v2.retirement_capacity_used", capacity.used as u64);
    record_gauge("cumg.v2.retirement_capacity_limit", capacity.limit as u64);
    if !matches!(capacity.status, RetirementCapacityStatus::Normal) {
        increment_counter(
            "cumg.v2.retirement_capacity_warning",
            &[KeyValue::new(
                "reason",
                retirement_capacity_status_name(capacity.status),
            )],
        );
    }
}

pub fn retirement_capacity_exhausted() {
    increment_counter("cumg.v2.retirement_capacity_exhausted", &[]);
}

pub fn persistence_failure(component: PersistenceComponent) {
    increment_counter(
        "cumg.v2.persistence_failure",
        &[KeyValue::new(
            "component",
            persistence_component_name(component),
        )],
    );
}

pub fn auth_failure(reason: AuthFailureReason) {
    increment_counter(
        "cumg.v2.auth_failure",
        &[KeyValue::new("reason", auth_failure_reason_name(reason))],
    );
}

pub fn backend_failure(reason: BackendFailureReason) {
    increment_counter(
        "cumg.v2.backend_failure",
        &[KeyValue::new("reason", backend_failure_reason_name(reason))],
    );
}

pub fn stale_result_rejected() {
    increment_counter("cumg.v2.stale_result_rejected", &[]);
}

fn record_gauge(name: &'static str, value: u64) {
    global::meter("computer-use-mcp-gateway")
        .u64_gauge(name)
        .build()
        .record(value, &[]);
}

fn increment_counter(name: &'static str, attributes: &[KeyValue]) {
    global::meter("computer-use-mcp-gateway")
        .u64_counter(name)
        .build()
        .add(1, attributes);
}

pub const fn capability_name(capability: DeviceCapability) -> &'static str {
    match capability {
        DeviceCapability::ListApplications => "list_applications",
        DeviceCapability::ScreenGeometry => "screen_geometry",
        DeviceCapability::Screenshot => "screenshot",
        DeviceCapability::PointerClick => "pointer_click",
        DeviceCapability::PointerDrag => "pointer_drag",
        DeviceCapability::TypeText => "type_text",
        DeviceCapability::ExecuteProcess => "execute_process",
        DeviceCapability::Shell => "shell",
        DeviceCapability::ReadProcessOutput => "read_process_output",
        DeviceCapability::ManagedJobControl => "managed_job_control",
        DeviceCapability::ManagedJobObserve => "managed_job_observe",
        DeviceCapability::PlaywrightTestControl => "playwright_test_control",
        DeviceCapability::PlaywrightTestObserve => "playwright_test_observe",
        DeviceCapability::ReadFile => "read_file",
        DeviceCapability::ListDirectory => "list_directory",
        DeviceCapability::StorageCapacity => "storage_capacity",
        DeviceCapability::WriteWorkspaceFile => "write_workspace_file",
        DeviceCapability::ListWindows => "list_windows",
        DeviceCapability::LaunchApplication => "launch_application",
        DeviceCapability::InspectWindow => "inspect_window",
        DeviceCapability::VerifyUiState => "verify_ui_state",
        DeviceCapability::TerminateApplication => "terminate_application",
        DeviceCapability::ActivateWindow => "activate_window",
        DeviceCapability::SetWindowFrame => "set_window_frame",
        DeviceCapability::InvokeMenu => "invoke_menu",
        DeviceCapability::KeyboardInput => "keyboard_input",
        DeviceCapability::Scroll => "scroll",
        DeviceCapability::ClipboardRead => "clipboard_read",
        DeviceCapability::ClipboardWrite => "clipboard_write",
        DeviceCapability::PointerPosition => "pointer_position",
        DeviceCapability::MovePointer => "move_pointer",
        DeviceCapability::SetUiValue => "set_ui_value",
        DeviceCapability::CaptureRegion => "capture_region",
        DeviceCapability::DesktopScope => "desktop_scope",
        DeviceCapability::BrowserInspect => "browser_inspect",
        DeviceCapability::BrowserPrepare => "browser_prepare",
        DeviceCapability::BrowserNavigate => "browser_navigate",
        DeviceCapability::BrowserClick => "browser_click",
        DeviceCapability::BrowserType => "browser_type",
        DeviceCapability::BrowserDialog => "browser_dialog",
        DeviceCapability::BrowserPointer => "browser_pointer",
        DeviceCapability::BrowserUploadFile => "browser_upload_file",
        DeviceCapability::BrowserDownload => "browser_download",
    }
}

pub const fn indeterminate_reason_name(reason: IndeterminateReason) -> &'static str {
    match reason {
        IndeterminateReason::CancellationUnproven => "cancellation_unproven",
        IndeterminateReason::BackendTimedOut => "backend_timed_out",
        IndeterminateReason::BackendOutcomeUnproven => "backend_outcome_unproven",
        IndeterminateReason::ConnectionLost => "connection_lost",
        IndeterminateReason::HubRestartAfterDispatch => "hub_restart_after_dispatch",
        IndeterminateReason::AgentRestartAfterDispatch => "agent_restart_after_dispatch",
        IndeterminateReason::ResultDeliveryLost => "result_delivery_lost",
    }
}

pub const fn resolution_name(resolution: &IndeterminateResolution) -> &'static str {
    match resolution {
        IndeterminateResolution::ConfirmedCompleted => "confirmed_completed",
        IndeterminateResolution::ConfirmedNotExecuted => "confirmed_not_executed",
        IndeterminateResolution::ConfirmedEffectAppliedUncommitted => {
            "confirmed_effect_applied_uncommitted"
        }
    }
}

pub const fn cancellation_disposition_name(disposition: &CancellationDisposition) -> &'static str {
    match disposition {
        CancellationDisposition::CancelledBeforeExecution => "cancelled_before_execution",
        CancellationDisposition::CancellationRequested => "cancellation_requested",
        CancellationDisposition::IndeterminateAfterPropagation => "indeterminate_after_propagation",
        CancellationDisposition::AlreadyTerminal => "already_terminal",
    }
}

const fn session_reject_reason_name(reason: SessionRejectReason) -> &'static str {
    match reason {
        SessionRejectReason::RateLimit => "rate_limit",
        SessionRejectReason::ConcurrencyLimit => "concurrency_limit",
        SessionRejectReason::WrongDevice => "wrong_device",
    }
}

const fn request_reject_reason_name(reason: RequestRejectReason) -> &'static str {
    match reason {
        RequestRejectReason::RateLimit => "rate_limit",
        RequestRejectReason::ConcurrencyLimit => "concurrency_limit",
        RequestRejectReason::LocalTrustGate => "local_trust_gate",
        RequestRejectReason::PeerRateLimit => "peer_rate_limit",
        RequestRejectReason::PeerConcurrencyLimit => "peer_concurrency_limit",
    }
}

const fn operation_outcome_name(outcome: OperationOutcome) -> &'static str {
    match outcome {
        OperationOutcome::Completed => "completed",
        OperationOutcome::Failed => "failed",
        OperationOutcome::Cancelled => "cancelled",
    }
}

const fn persistence_component_name(component: PersistenceComponent) -> &'static str {
    match component {
        PersistenceComponent::Hub => "hub",
        PersistenceComponent::Agent => "agent",
    }
}

const fn auth_failure_reason_name(reason: AuthFailureReason) -> &'static str {
    match reason {
        AuthFailureReason::InvalidToken => "invalid_token",
        AuthFailureReason::Unavailable => "unavailable",
        AuthFailureReason::InsufficientScope => "insufficient_scope",
        AuthFailureReason::AuthorizationDenied => "authorization_denied",
    }
}

pub const fn retirement_capacity_status_name(status: RetirementCapacityStatus) -> &'static str {
    match status {
        RetirementCapacityStatus::Normal => "normal",
        RetirementCapacityStatus::Warning => "warning",
        RetirementCapacityStatus::Critical => "critical",
        RetirementCapacityStatus::Exhausted => "exhausted",
    }
}

const fn backend_failure_reason_name(reason: BackendFailureReason) -> &'static str {
    match reason {
        BackendFailureReason::Connect => "connect",
        BackendFailureReason::Tool => "tool",
        BackendFailureReason::Timeout => "timeout",
        BackendFailureReason::AmbiguousOutcome => "ambiguous_outcome",
        BackendFailureReason::Reconnect => "reconnect",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OtlpSignals {
    disabled: bool,
    traces: bool,
    metrics: bool,
}

impl OtlpSignals {
    fn from_environment() -> Self {
        let disabled = std::env::var("OTEL_SDK_DISABLED")
            .ok()
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        let generic = std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some();
        Self {
            disabled,
            traces: generic || std::env::var_os("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_some(),
            metrics: generic || std::env::var_os("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT").is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const METRIC_ATTRIBUTE_KEYS: &[&str] = &["reason", "capability", "outcome", "component"];

    #[tokio::test]
    async fn compiled_otlp_transport_defaults_to_grpc() {
        assert_eq!(
            opentelemetry_otlp::Protocol::default(),
            opentelemetry_otlp::Protocol::Grpc
        );
        opentelemetry_otlp::SpanExporter::builder()
            .with_tonic()
            .build()
            .expect("compiled OTLP gRPC trace exporter");
        opentelemetry_otlp::MetricExporter::builder()
            .with_tonic()
            .build()
            .expect("compiled OTLP gRPC metric exporter");
    }

    #[test]
    fn standard_otlp_environment_names_are_the_only_activation_inputs() {
        let source = include_str!("v2_observability.rs");
        assert!(source.contains("OTEL_EXPORTER_OTLP_ENDPOINT"));
        assert!(source.contains("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"));
        assert!(source.contains("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"));
        assert!(source.contains("OTEL_SDK_DISABLED"));
        assert!(!source.contains(&["CUMG", "OTLP", "TOKEN"].join("_")));
        assert!(!source.contains(&["CUMG", "OTLP", "ENDPOINT"].join("_")));
    }

    #[test]
    fn metric_attributes_are_low_cardinality_only() {
        assert_eq!(
            METRIC_ATTRIBUTE_KEYS,
            &["reason", "capability", "outcome", "component"]
        );
        let source = include_str!("v2_observability.rs");
        let mut remainder = source;
        while let Some(start) = remainder.find("KeyValue::new(\"") {
            let after = &remainder[start + "KeyValue::new(\"".len()..];
            let end = after.find('"').expect("metric attribute key closes");
            let key = &after[..end];
            assert!(
                METRIC_ATTRIBUTE_KEYS.contains(&key),
                "unreviewed metric attribute key: {key}"
            );
            remainder = &after[end + 1..];
        }
        for forbidden in [
            "operation_id",
            "device_id",
            "principal",
            "subject",
            "path",
            "command",
            "tool",
        ] {
            assert!(!METRIC_ATTRIBUTE_KEYS.contains(&forbidden));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn latency_histograms_reach_loopback_otlp_grpc_receiver() {
        use opentelemetry::metrics::MeterProvider as _;
        use opentelemetry_otlp::WithExportConfig as _;
        use opentelemetry_proto::tonic::{
            collector::metrics::v1::{
                ExportMetricsServiceRequest, ExportMetricsServiceResponse,
                metrics_service_server::{MetricsService, MetricsServiceServer},
            },
            metrics::v1::metric::Data,
        };
        #[derive(Clone)]
        struct Receiver(tokio::sync::mpsc::UnboundedSender<ExportMetricsServiceRequest>);
        #[tonic::async_trait]
        impl MetricsService for Receiver {
            async fn export(
                &self,
                request: tonic::Request<ExportMetricsServiceRequest>,
            ) -> Result<tonic::Response<ExportMetricsServiceResponse>, tonic::Status> {
                self.0
                    .send(request.into_inner())
                    .map_err(|_| tonic::Status::unavailable("fixture stopped"))?;
                Ok(tonic::Response::new(ExportMetricsServiceResponse::default()))
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(MetricsServiceServer::new(Receiver(tx)))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        let exporter = opentelemetry_otlp::MetricExporter::builder()
            .with_tonic()
            .with_endpoint(format!("http://{address}"))
            .with_timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let provider = SdkMeterProvider::builder()
            .with_periodic_exporter(exporter)
            .build();
        let histograms = build_stage_histograms(&provider.meter("cumg-otlp-fixture"));
        for histogram in &histograms {
            for value in [0.05, 190.0, 200.0, 201.0, 65000.0] {
                histogram.record(value, &[]);
            }
        }
        // Flush off the async runtime worker so the gRPC exporter and receiver
        // can make progress. No process-global metrics or deployment secrets.
        let flush = provider.clone();
        tokio::task::spawn_blocking(move || flush.force_flush())
            .await
            .unwrap()
            .unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let metrics: Vec<_> = request
            .resource_metrics
            .iter()
            .flat_map(|resource| &resource.scope_metrics)
            .flat_map(|scope| &scope.metrics)
            .collect();
        assert_eq!(metrics.len(), LatencyStage::ALL.len());
        for stage in LatencyStage::ALL {
            let metric = metrics
                .iter()
                .find(|metric| metric.name == stage.metric_name())
                .unwrap();
            assert_eq!(metric.unit, "ms");
            let Some(Data::Histogram(histogram)) = &metric.data else {
                panic!("expected histogram")
            };
            assert_eq!(histogram.data_points.len(), 1);
            let point = &histogram.data_points[0];
            assert!(point.attributes.is_empty());
            assert_eq!(point.explicit_bounds, STAGE_LATENCY_BUCKETS_MS);
            assert_eq!(point.count, 5);
            assert_eq!(point.bucket_counts.iter().sum::<u64>(), 5);
            assert_eq!(point.bucket_counts[0], 1);
            assert_eq!(*point.bucket_counts.last().unwrap(), 1);
            let goal = STAGE_LATENCY_BUCKETS_MS
                .iter()
                .position(|bound| *bound == 200.0)
                .unwrap();
            assert_eq!(point.bucket_counts[goal], 2);
            assert_eq!(point.bucket_counts[goal + 1], 1);
        }
        tokio::task::spawn_blocking(move || provider.shutdown())
            .await
            .unwrap()
            .unwrap();
        server.abort();
    }

    #[test]
    fn stage_latency_buckets_cover_acceptance_and_submillisecond_work() {
        assert!(
            STAGE_LATENCY_BUCKETS_MS
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
        assert!(STAGE_LATENCY_BUCKETS_MS.contains(&200.0));
        assert!(STAGE_LATENCY_BUCKETS_MS[0] < 1.0);
        assert_eq!(STAGE_LATENCY_BUCKETS_MS.last(), Some(&60000.0));
    }

    #[test]
    fn stage_metric_names_are_closed_unique_and_indexed() {
        let mut names = std::collections::BTreeSet::new();
        for (index, stage) in LatencyStage::ALL.into_iter().enumerate() {
            assert_eq!(stage as usize, index);
            assert!(stage.metric_name().starts_with("cumg.v2.latency."));
            assert!(names.insert(stage.metric_name()));
        }
    }

    #[test]
    fn metric_value_domains_are_closed_enums() {
        assert_eq!(
            session_reject_reason_name(SessionRejectReason::RateLimit),
            "rate_limit"
        );
        assert_eq!(
            request_reject_reason_name(RequestRejectReason::ConcurrencyLimit),
            "concurrency_limit"
        );
        assert_eq!(
            operation_outcome_name(OperationOutcome::Completed),
            "completed"
        );
        assert_eq!(
            persistence_component_name(PersistenceComponent::Agent),
            "agent"
        );
        assert_eq!(
            auth_failure_reason_name(AuthFailureReason::AuthorizationDenied),
            "authorization_denied"
        );
        assert_eq!(
            backend_failure_reason_name(BackendFailureReason::AmbiguousOutcome),
            "ambiguous_outcome"
        );
        assert_eq!(
            retirement_capacity_status_name(RetirementCapacityStatus::Critical),
            "critical"
        );
    }
}
