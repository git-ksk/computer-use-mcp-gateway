//! Standard MCP Authorization boundary for the V2 Hub.
//!
//! This module deliberately keeps OAuth access tokens northbound. The bearer
//! token is validated at the HTTP resource-server boundary and reduced to an
//! [`AuthenticatedClientPrincipal`] plus OAuth scopes. Only that principal is
//! passed into the local principal -> device -> exact `DeviceCapability`
//! policy. Southbound Hub/Agent messages continue to carry only typed commands
//! and short-lived exact capability grants.

use crate::v2_observability::SafeErrorCode;
use crate::{
    v2_browser::{
        BrowserAction, BrowserBindRequest, BrowserBindingResult, BrowserClickRequest,
        BrowserClickTarget, BrowserContractError, BrowserDialogAction, BrowserDialogRequest,
        BrowserDialogResult, BrowserDownloadRequest, BrowserDownloadResult, BrowserInspectRequest,
        BrowserNavigateRequest, BrowserPointerAction, BrowserPointerRequest, BrowserPrepareRequest,
        BrowserSemanticRef, BrowserSnapshotResult, BrowserStageUploadRequest,
        BrowserStagedUploadResult, BrowserTabSummary, BrowserTypeRequest, BrowserUploadRequest,
        MAX_BROWSER_DOWNLOAD_BASE64_BYTES, MAX_BROWSER_DOWNLOAD_BYTES,
        MAX_BROWSER_DOWNLOAD_NAME_BYTES, MAX_BROWSER_PROFILE_NAME_BYTES,
        MAX_BROWSER_PROMPT_TEXT_BYTES, MAX_BROWSER_QUERY_BYTES, MAX_BROWSER_SCROLL_DELTA_CSS_PX,
        MAX_BROWSER_TEXT_BYTES, MAX_BROWSER_UPLOAD_BASE64_BYTES, MAX_BROWSER_UPLOAD_FILES,
        MAX_BROWSER_UPLOAD_NAME_BYTES, MAX_BROWSER_URL_BYTES,
    },
    v2_browser_refs::{BrowserRefError, BrowserRefRegistry, DEFAULT_MAX_BROWSER_REFS_PER_CONTEXT},
    v2_browser_runtime::{
        BrowserBackendClickTarget, BrowserBackendCommand, BrowserBackendResult,
        BrowserBackendSemanticRef, BrowserStagedUploadFile,
    },
    v2_ephemeral_data_refs::DEFAULT_MAX_AGENT_EPHEMERAL_READ_BYTES,
    v2_execution_safety::{
        ExecutionEvidence, MAX_RECOVERY_TARGET_TEXT_BYTES, OperationAdmissionMetadata,
        OperationAuditMetadata, OperationEvidenceEnvelope, OperationOwner, OperationPurposeV1,
        OperationRecoveryTarget, OperationRequestFingerprint, RecoverableOperationResult,
        SemanticConstraintAdmissionEvidence, fingerprint_pointer_click_request,
        fingerprint_process_request, fingerprint_shell_request, recovery_target_for_command,
        text_input_evidence_envelope,
    },
    v2_handoff_coordinator::{HandoffAdmission, HandoffCoordinator, HandoffCoordinatorError},
    v2_interaction_context::{
        DEFAULT_CONTEXT_IDLE_TIMEOUT_MS, DEFAULT_CONTEXT_MAX_LIFETIME_MS,
        DEFAULT_MAX_REFS_PER_CONTEXT, InteractionContextBinding, InteractionContextId,
        InteractionContextLimits, InteractionContextManager, InteractionScope,
        ScopedBackendRefRegistry, ScopedRefError, ScopedRefKind,
    },
    v2_m0::{
        BrowserUploadPayload, CapabilityAdvertisement, DeviceCapability, DeviceCommand,
        DeviceResult, InputDeliveryMode, InputTarget, KeyboardModifier, MAX_CLIPBOARD_TEXT_BYTES,
        MAX_KEYBOARD_MODIFIERS, MAX_MENU_PATH_SEGMENTS, MAX_MENU_SEGMENT_BYTES,
        MAX_TYPE_TEXT_BYTES, MAX_UI_ELEMENTS, MAX_UI_PREDICATES, MAX_UI_QUERY_BYTES, PointerButton,
        PointerTarget, ProcessEnvVar, ProcessOutputStream, ProcessRequest, ScrollDirection,
        ScrollGranularity, ScrollTarget, ShellRequest, UiElementAction, UiPredicate, UiRect,
        UiRole, WorkspaceWritePath, WorkspaceWritePayload, WorkspaceWritePrecondition,
    },
    v2_m0_execution::HubOperationState,
    v2_m0_trust::{AuthenticatedClientPrincipal, ClientAuthorizationPolicy, TrustError},
    v2_m1_filesystem::DEFAULT_MAX_FILE_BYTES,
    v2_m1_hub::{HubCommandError, HubHandle, HubManagedJobOutputRead, HubPlaywrightTestOutputRead},
    v2_m1_workspace_mutation::{
        DEFAULT_MAX_WORKSPACE_PATH_BYTES, DEFAULT_MAX_WORKSPACE_WRITE_BYTES, sha256_hex,
    },
    v2_managed_job::{
        MAX_MANAGED_JOB_LEASE_MS, MAX_MANAGED_JOB_LIFETIME_MS, MAX_MANAGED_JOB_OUTPUT_READ_BYTES,
    },
    v2_operator_status::{GatewayLiveStatus, apply_gateway_live_status},
    v2_playwright_sandbox::{
        MAX_PLAYWRIGHT_GREP_BYTES, MAX_PLAYWRIGHT_OUTPUT_READ_BYTES, MAX_PLAYWRIGHT_PROJECT_BYTES,
        MAX_PLAYWRIGHT_TEST_LIFETIME_MS, MAX_PLAYWRIGHT_TEST_PATH_BYTES, MAX_PLAYWRIGHT_TEST_PATHS,
        MAX_PLAYWRIGHT_WORKERS, PlaywrightTestRequest,
    },
    v2_semantic_constraints::{SemanticConstraintError, SemanticConstraintPolicy},
    v2_status_collector::OperatorStatusProvider,
};
use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, ORIGIN, WWW_AUTHENTICATE},
        request::Parts,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Url, redirect::Policy as RedirectPolicy};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        InitializeRequestParams, InitializeResult, JsonObject, ListToolsResult,
        PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerInfo, Tool,
        ToolAnnotations,
    },
    service::{RequestContext, RoleServer},
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex as TokioMutex;
use tracing::warn;

const DEFAULT_INTROSPECTION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;
const MAX_AUDIT_CLIENT_NAME_BYTES: usize = 128;
const MAX_AUDIT_CLIENT_VERSION_BYTES: usize = 64;
const MAX_AUDIT_CLIENT_DESCRIPTION_BYTES: usize = 256;
const TOOL_LIST_APPS: &str = "list_apps";
const TOOL_GET_SCREEN_SIZE: &str = "get_screen_size";
const TOOL_SCREENSHOT: &str = "screenshot";
const TOOL_CLICK: &str = "click";
const TOOL_DRAG: &str = "drag";
const TOOL_TYPE_TEXT: &str = "type_text";
const TOOL_EXECUTE_PROCESS: &str = "execute_process";
const TOOL_SHELL: &str = "shell";
const TOOL_READ_PROCESS_OUTPUT: &str = "read_process_output";
const TOOL_MANAGED_JOB_START: &str = "managed_job_start";
const TOOL_MANAGED_JOB_STATUS: &str = "managed_job_status";
const TOOL_MANAGED_JOB_OUTPUT: &str = "managed_job_output";
const TOOL_MANAGED_JOB_RENEW: &str = "managed_job_renew";
const TOOL_MANAGED_JOB_STOP: &str = "managed_job_stop";
const TOOL_PLAYWRIGHT_TEST_START: &str = "playwright_test_start";
const TOOL_PLAYWRIGHT_TEST_STATUS: &str = "playwright_test_status";
const TOOL_PLAYWRIGHT_TEST_OUTPUT: &str = "playwright_test_output";
const TOOL_PLAYWRIGHT_TEST_STOP: &str = "playwright_test_stop";
const TOOL_GET_OPERATION: &str = "get_operation";
const TOOL_CUMG_STATUS: &str = "cumg_status";
const TOOL_READ_FILE: &str = "read_file";
const TOOL_LIST_DIRECTORY: &str = "list_directory";
const TOOL_STORAGE_CAPACITY: &str = "storage_capacity";
const TOOL_WRITE_WORKSPACE_FILE: &str = "write_workspace_file";
const TOOL_LIST_WINDOWS: &str = "list_windows";
const TOOL_LAUNCH_APPLICATION: &str = "launch_application";
const TOOL_INSPECT_WINDOW: &str = "inspect_window";
const TOOL_VERIFY_UI_STATE: &str = "verify_ui_state";
const TOOL_TERMINATE_APPLICATION: &str = "terminate_application";
const TOOL_ACTIVATE_WINDOW: &str = "activate_window";
const TOOL_SET_WINDOW_FRAME: &str = "set_window_frame";
const TOOL_INVOKE_MENU: &str = "invoke_menu";
const TOOL_KEYBOARD_INPUT: &str = "keyboard_input";
const TOOL_SCROLL: &str = "scroll";
const TOOL_CLIPBOARD_READ: &str = "clipboard_read";
const TOOL_CLIPBOARD_WRITE: &str = "clipboard_write";
const TOOL_GET_POINTER_POSITION: &str = "get_pointer_position";
const TOOL_MOVE_POINTER: &str = "move_pointer";
const TOOL_OPEN_INTERACTION_CONTEXT: &str = "open_interaction_context";
const TOOL_CLOSE_INTERACTION_CONTEXT: &str = "close_interaction_context";
const TOOL_EXPAND_INTERACTION_SCOPE: &str = "expand_interaction_scope";
const TOOL_SET_UI_VALUE: &str = "set_ui_value";
const TOOL_CAPTURE_REGION: &str = "capture_region";
const TOOL_BROWSER_PREPARE: &str = "browser_prepare";
const TOOL_BROWSER_BIND: &str = "browser_bind";
const TOOL_BROWSER_INSPECT: &str = "browser_inspect";
const TOOL_BROWSER_NAVIGATE: &str = "browser_navigate";
const TOOL_BROWSER_CLICK: &str = "browser_click";
const TOOL_BROWSER_TYPE: &str = "browser_type";
const TOOL_BROWSER_DIALOG: &str = "browser_dialog";
const TOOL_BROWSER_POINTER: &str = "browser_pointer";
const TOOL_BROWSER_STAGE_UPLOAD_FILE: &str = "browser_stage_upload_file";
const TOOL_BROWSER_UPLOAD_FILE: &str = "browser_upload_file";
const TOOL_BROWSER_DOWNLOAD: &str = "browser_download_file";

const CONTEXT_ELIGIBLE_CAPABILITIES: &[DeviceCapability] = &[
    DeviceCapability::Screenshot,
    DeviceCapability::PointerClick,
    DeviceCapability::PointerDrag,
    DeviceCapability::TypeText,
    DeviceCapability::ListWindows,
    DeviceCapability::LaunchApplication,
    DeviceCapability::InspectWindow,
    DeviceCapability::VerifyUiState,
    DeviceCapability::ActivateWindow,
    DeviceCapability::SetWindowFrame,
    DeviceCapability::InvokeMenu,
    DeviceCapability::KeyboardInput,
    DeviceCapability::Scroll,
    DeviceCapability::ClipboardRead,
    DeviceCapability::ClipboardWrite,
    DeviceCapability::PointerPosition,
    DeviceCapability::MovePointer,
    DeviceCapability::SetUiValue,
    DeviceCapability::CaptureRegion,
    DeviceCapability::DesktopScope,
    DeviceCapability::BrowserInspect,
    DeviceCapability::BrowserPrepare,
    DeviceCapability::BrowserNavigate,
    DeviceCapability::BrowserClick,
    DeviceCapability::BrowserType,
    DeviceCapability::BrowserDialog,
    DeviceCapability::BrowserPointer,
    DeviceCapability::BrowserUploadFile,
    DeviceCapability::BrowserDownload,
];

#[derive(Debug, Clone)]
pub struct NorthboundMcpConfig {
    resource: String,
    authorization_server: String,
    resource_url: Url,
    metadata_url: Url,
    required_scopes: Vec<String>,
}

impl NorthboundMcpConfig {
    pub fn new(
        resource: impl Into<String>,
        authorization_server: impl Into<String>,
        required_scopes: Vec<String>,
    ) -> Result<Self, NorthboundConfigError> {
        let resource = resource.into();
        let authorization_server = authorization_server.into();
        let resource_url = validate_https_url(&resource, "MCP resource")?;
        if resource_url.query().is_some() || resource_url.fragment().is_some() {
            return Err(NorthboundConfigError::InvalidResourceUri);
        }
        let authorization_url = validate_https_url(&authorization_server, "authorization server")?;
        if authorization_url.query().is_some() || authorization_url.fragment().is_some() {
            return Err(NorthboundConfigError::InvalidAuthorizationServerUri);
        }
        if required_scopes.is_empty()
            || required_scopes
                .iter()
                .any(|scope| !valid_scope_token(scope))
        {
            return Err(NorthboundConfigError::InvalidScope);
        }
        let mut seen = HashSet::new();
        if required_scopes
            .iter()
            .any(|scope| !seen.insert(scope.clone()))
        {
            return Err(NorthboundConfigError::DuplicateScope);
        }

        let metadata_path = protected_resource_metadata_path(resource_url.path());
        let mut metadata_url = resource_url.clone();
        metadata_url.set_path(&metadata_path);
        metadata_url.set_query(None);
        metadata_url.set_fragment(None);

        Ok(Self {
            resource,
            authorization_server,
            resource_url,
            metadata_url,
            required_scopes,
        })
    }

    pub fn resource(&self) -> &str {
        &self.resource
    }

    pub fn authorization_server(&self) -> &str {
        &self.authorization_server
    }

    pub fn mcp_path(&self) -> &str {
        let path = self.resource_url.path();
        if path.is_empty() { "/" } else { path }
    }

    pub fn metadata_path(&self) -> &str {
        self.metadata_url.path()
    }

    pub fn metadata_url(&self) -> &str {
        self.metadata_url.as_str()
    }

    pub fn required_scopes(&self) -> &[String] {
        &self.required_scopes
    }

    pub fn protected_resource_metadata(&self) -> Value {
        json!({
            "resource": self.resource,
            "authorization_servers": [self.authorization_server],
            "scopes_supported": self.required_scopes,
            "bearer_methods_supported": ["header"]
        })
    }
}

#[derive(Clone)]
pub struct TrustedProxyConfig {
    resource: String,
    resource_url: Url,
    principal: AuthenticatedClientPrincipal,
}

impl fmt::Debug for TrustedProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedProxyConfig")
            .field("resource", &self.resource)
            .field("principal", &"[REDACTED]")
            .finish()
    }
}

impl TrustedProxyConfig {
    /// Configure an explicitly single-principal deployment behind a reviewed
    /// authenticated proxy/tunnel. The proxy owns authentication; CUMG never
    /// trusts caller-supplied identity headers in this mode.
    pub fn new(
        resource: impl Into<String>,
        issuer: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<Self, NorthboundConfigError> {
        let resource = resource.into();
        let issuer = issuer.into();
        let resource_url = validate_https_url(&resource, "MCP resource")?;
        if resource_url.query().is_some() || resource_url.fragment().is_some() {
            return Err(NorthboundConfigError::InvalidResourceUri);
        }
        validate_https_url(&issuer, "trusted proxy issuer")
            .map_err(|_| NorthboundConfigError::InvalidTrustedProxyIssuerUri)?;
        let principal = AuthenticatedClientPrincipal::new(issuer, subject)
            .map_err(|_| NorthboundConfigError::InvalidTrustedProxyPrincipal)?;
        Ok(Self {
            resource,
            resource_url,
            principal,
        })
    }

    pub fn resource(&self) -> &str {
        &self.resource
    }

    pub fn issuer(&self) -> &str {
        &self.principal.issuer
    }

    pub fn mcp_path(&self) -> &str {
        let path = self.resource_url.path();
        if path.is_empty() { "/" } else { path }
    }

    pub fn principal(&self) -> &AuthenticatedClientPrincipal {
        &self.principal
    }
}

fn validate_https_url(value: &str, _kind: &'static str) -> Result<Url, NorthboundConfigError> {
    let url = Url::parse(value).map_err(|_| NorthboundConfigError::InvalidUrl)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(NorthboundConfigError::HttpsRequired);
    }
    Ok(url)
}

fn protected_resource_metadata_path(resource_path: &str) -> String {
    let suffix = resource_path.trim_start_matches('/');
    if suffix.is_empty() {
        "/.well-known/oauth-protected-resource".to_owned()
    } else {
        format!("/.well-known/oauth-protected-resource/{suffix}")
    }
}

fn valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .as_bytes()
            .iter()
            .all(|byte| matches!(*byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

#[derive(Clone)]
pub struct OAuthIntrospectionConfig {
    pub issuer: String,
    pub resource: String,
    pub endpoint: String,
    pub client_id: String,
    pub client_secret: String,
    pub timeout: Duration,
}

impl fmt::Debug for OAuthIntrospectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthIntrospectionConfig")
            .field("issuer", &self.issuer)
            .field("resource", &self.resource)
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl OAuthIntrospectionConfig {
    pub fn new(
        issuer: impl Into<String>,
        resource: impl Into<String>,
        endpoint: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            resource: resource.into(),
            endpoint: endpoint.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            timeout: DEFAULT_INTROSPECTION_TIMEOUT,
        }
    }
}

#[derive(Clone)]
pub struct OAuthIntrospectionVerifier {
    client: Client,
    config: OAuthIntrospectionConfig,
}

impl OAuthIntrospectionVerifier {
    pub fn new(config: OAuthIntrospectionConfig) -> Result<Self, TokenVerificationError> {
        validate_https_url(&config.issuer, "issuer")
            .map_err(|_| TokenVerificationError::InvalidConfiguration)?;
        validate_https_url(&config.resource, "resource")
            .map_err(|_| TokenVerificationError::InvalidConfiguration)?;
        validate_https_url(&config.endpoint, "introspection endpoint")
            .map_err(|_| TokenVerificationError::InvalidConfiguration)?;
        if config.client_id.trim().is_empty()
            || config.client_secret.is_empty()
            || config.timeout.is_zero()
        {
            return Err(TokenVerificationError::InvalidConfiguration);
        }
        let client = Client::builder()
            .redirect(RedirectPolicy::none())
            .timeout(config.timeout)
            .build()
            .map_err(|_| TokenVerificationError::InvalidConfiguration)?;
        Ok(Self { client, config })
    }

    fn validate_response(
        &self,
        response: IntrospectionResponse,
    ) -> Result<VerifiedAccessToken, TokenVerificationError> {
        if !response.active {
            return Err(TokenVerificationError::InvalidToken);
        }
        let subject = response
            .sub
            .filter(|subject| !subject.trim().is_empty())
            .ok_or(TokenVerificationError::InvalidToken)?;
        let audiences = response.aud.ok_or(TokenVerificationError::InvalidToken)?;
        if !audiences.matches(&self.config.resource) {
            return Err(TokenVerificationError::InvalidToken);
        }
        if let Some(exp) = response.exp
            && exp <= unix_time_secs().map_err(|_| TokenVerificationError::Unavailable)?
        {
            return Err(TokenVerificationError::InvalidToken);
        }
        if let Some(issuer) = response.iss
            && issuer != self.config.issuer
        {
            return Err(TokenVerificationError::InvalidToken);
        }

        let principal = AuthenticatedClientPrincipal::new(self.config.issuer.clone(), subject)
            .map_err(|_| TokenVerificationError::InvalidToken)?;
        let scopes = response
            .scope
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        Ok(VerifiedAccessToken { principal, scopes })
    }
}

#[async_trait]
impl AccessTokenVerifier for OAuthIntrospectionVerifier {
    async fn verify(&self, token: &str) -> Result<VerifiedAccessToken, TokenVerificationError> {
        if token.is_empty() {
            return Err(TokenVerificationError::InvalidToken);
        }
        let response = self
            .client
            .post(&self.config.endpoint)
            .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
            .form(&[("token", token), ("token_type_hint", "access_token")])
            .send()
            .await
            .map_err(|_| TokenVerificationError::Unavailable)?;
        if !response.status().is_success() {
            return Err(TokenVerificationError::Unavailable);
        }
        let body = response
            .json::<IntrospectionResponse>()
            .await
            .map_err(|_| TokenVerificationError::Unavailable)?;
        self.validate_response(body)
    }
}

#[derive(Debug, Deserialize)]
struct IntrospectionResponse {
    active: bool,
    sub: Option<String>,
    aud: Option<AudienceClaim>,
    scope: Option<String>,
    exp: Option<u64>,
    iss: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudienceClaim {
    One(String),
    Many(Vec<String>),
}

impl AudienceClaim {
    fn matches(&self, expected: &str) -> bool {
        match self {
            Self::One(value) => canonical_resource_eq(value, expected),
            Self::Many(values) => values
                .iter()
                .any(|value| canonical_resource_eq(value, expected)),
        }
    }
}

fn canonical_resource_eq(candidate: &str, expected: &str) -> bool {
    let (Ok(candidate), Ok(expected)) = (Url::parse(candidate), Url::parse(expected)) else {
        return false;
    };
    candidate.scheme().eq_ignore_ascii_case(expected.scheme())
        && candidate
            .host_str()
            .zip(expected.host_str())
            .is_some_and(|(left, right)| left.eq_ignore_ascii_case(right))
        && candidate.port_or_known_default() == expected.port_or_known_default()
        && candidate.path() == expected.path()
        && candidate.query() == expected.query()
        && candidate.fragment().is_none()
        && expected.fragment().is_none()
}

fn unix_time_secs() -> Result<u64, std::time::SystemTimeError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn unix_time_ms() -> Result<u64, std::time::SystemTimeError> {
    Ok(
        u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
            .unwrap_or(u64::MAX),
    )
}

fn handoff_context_valid_for(binding: &InteractionContextBinding) -> Option<Duration> {
    let now_ms = unix_time_ms().ok()?;
    let idle_deadline = binding
        .last_used_at_ms
        .saturating_add(DEFAULT_CONTEXT_IDLE_TIMEOUT_MS);
    let absolute_deadline = binding
        .created_at_ms
        .saturating_add(DEFAULT_CONTEXT_MAX_LIFETIME_MS);
    let deadline = idle_deadline.min(absolute_deadline);
    Some(Duration::from_millis(deadline.saturating_sub(now_ms)))
}

#[derive(Clone)]
pub struct VerifiedAccessToken {
    pub principal: AuthenticatedClientPrincipal,
    pub scopes: HashSet<String>,
}

impl fmt::Debug for VerifiedAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedAccessToken")
            .field("principal", &"[REDACTED]")
            .field("scope_count", &self.scopes.len())
            .finish()
    }
}

#[async_trait]
pub trait AccessTokenVerifier: Send + Sync {
    async fn verify(&self, token: &str) -> Result<VerifiedAccessToken, TokenVerificationError>;

    fn unavailable_error_code(&self) -> &'static str {
        "oauth_introspection_unavailable"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenVerificationError {
    InvalidConfiguration,
    InvalidToken,
    Unavailable,
}

impl fmt::Display for TokenVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TokenVerificationError {}

#[derive(Debug, Deserialize)]
pub struct NorthboundPolicyDocument {
    pub grants: Vec<NorthboundPolicyGrant>,
}

#[derive(Debug, Deserialize)]
pub struct NorthboundPolicyGrant {
    pub issuer: String,
    pub subject: String,
    pub device_id: String,
    pub capabilities: Vec<DeviceCapability>,
}

impl NorthboundPolicyDocument {
    pub fn from_json(value: &str) -> Result<Self, NorthboundPolicyError> {
        serde_json::from_str(value).map_err(NorthboundPolicyError::Json)
    }

    pub fn build_policy(
        self,
        expected_issuer: &str,
        expected_device_id: &str,
    ) -> Result<ClientAuthorizationPolicy, NorthboundPolicyError> {
        if self.grants.is_empty() {
            return Err(NorthboundPolicyError::EmptyPolicy);
        }
        let mut policy = ClientAuthorizationPolicy::default();
        let mut seen = HashSet::new();
        for grant in self.grants {
            if grant.issuer != expected_issuer {
                return Err(NorthboundPolicyError::IssuerMismatch);
            }
            if grant.device_id != expected_device_id {
                return Err(NorthboundPolicyError::DeviceMismatch);
            }
            if grant.capabilities.is_empty() {
                return Err(NorthboundPolicyError::EmptyCapabilities);
            }
            let principal = AuthenticatedClientPrincipal::new(grant.issuer, grant.subject)
                .map_err(NorthboundPolicyError::Trust)?;
            for capability in grant.capabilities {
                let key = (
                    principal.issuer.clone(),
                    principal.subject.clone(),
                    grant.device_id.clone(),
                    capability,
                );
                if !seen.insert(key) {
                    return Err(NorthboundPolicyError::DuplicateGrant);
                }
                policy.allow_device_capability(&principal, &grant.device_id, capability);
            }
        }
        Ok(policy)
    }
}

#[derive(Debug)]
pub enum NorthboundPolicyError {
    Json(serde_json::Error),
    Trust(TrustError),
    EmptyPolicy,
    IssuerMismatch,
    DeviceMismatch,
    EmptyCapabilities,
    DuplicateGrant,
}

impl fmt::Display for NorthboundPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NorthboundPolicyError {}

#[derive(Debug, Clone)]
struct NorthboundAuthContext {
    principal: AuthenticatedClientPrincipal,
}

#[derive(Clone)]
struct NorthboundAuthState {
    verifier: Arc<dyn AccessTokenVerifier>,
    config: Arc<NorthboundMcpConfig>,
}

#[derive(Clone)]
struct TrustedProxyAuthState {
    principal: AuthenticatedClientPrincipal,
    resource_url: Url,
}

#[derive(Debug, Clone, Copy)]
enum ExactOriginError {
    BadRequest,
    Forbidden,
}

impl ExactOriginError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest => (
                StatusCode::BAD_REQUEST,
                "Bad Request: invalid Origin header",
            )
                .into_response(),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "Forbidden: Origin header is not allowed",
            )
                .into_response(),
        }
    }
}

fn validate_exact_browser_origin(
    headers: &HeaderMap,
    resource_url: &Url,
) -> Result<(), ExactOriginError> {
    let mut values = headers.get_all(ORIGIN).iter();
    let Some(value) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(ExactOriginError::BadRequest);
    }
    let raw = value.to_str().map_err(|_| ExactOriginError::BadRequest)?;
    let origin = Url::parse(raw).map_err(|_| ExactOriginError::BadRequest)?;
    if !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err(ExactOriginError::BadRequest);
    }
    if origin.origin() != resource_url.origin() {
        return Err(ExactOriginError::Forbidden);
    }
    Ok(())
}

/// Build a northbound MCP resource for an explicitly single-principal deployment
/// whose loopback origin is reachable only through a reviewed authenticated proxy.
///
/// This adapter deliberately does not read `X-User`, Cloudflare identity headers,
/// or any other caller-controlled identity value. The principal comes only from
/// operator configuration. Use a signed-token/OIDC adapter for multi-principal use.
pub fn build_trusted_proxy_router(handler: V2NorthboundMcp, config: TrustedProxyConfig) -> Router {
    let mut allowed_hosts = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    if let Some(host) = config.resource_url.host_str() {
        allowed_hosts.push(host.to_owned());
    }
    let allowed_origins = vec![config.resource_url.origin().ascii_serialization()];
    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(allowed_hosts)
        .with_allowed_origins(allowed_origins)
        .with_stateless_protocol_metadata_required(true);
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        LocalSessionManager::default().into(),
        http_config,
    );
    let state = TrustedProxyAuthState {
        principal: config.principal.clone(),
        resource_url: config.resource_url.clone(),
    };
    Router::new()
        .nest_service(config.mcp_path(), service)
        .layer(DefaultBodyLimit::max(24 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state, trusted_proxy_guard))
}

async fn trusted_proxy_guard(
    State(state): State<TrustedProxyAuthState>,
    mut request: Request,
    next: Next,
) -> Response {
    if let Err(error) = validate_exact_browser_origin(request.headers(), &state.resource_url) {
        return error.into_response();
    }
    // Authentication is completed by the reviewed proxy before this loopback
    // listener. Strip known credentials/identity hints so neither rmcp nor the
    // Hub/Agent path can accidentally consume or log them. None of these values
    // participates in principal selection.
    for name in [
        "authorization",
        "cf-access-jwt-assertion",
        "cf-access-authenticated-user-email",
        "cf-access-client-id",
        "cf-access-client-secret",
        "x-user",
        "x-authenticated-user",
    ] {
        request.headers_mut().remove(name);
    }
    request.extensions_mut().insert(NorthboundAuthContext {
        principal: state.principal,
    });
    next.run(request).await
}

pub fn build_northbound_router(
    handler: V2NorthboundMcp,
    config: NorthboundMcpConfig,
    verifier: Arc<dyn AccessTokenVerifier>,
) -> Router {
    let config = Arc::new(config);
    let mut allowed_hosts = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    if let Some(host) = config.resource_url.host_str() {
        allowed_hosts.push(host.to_owned());
    }
    let allowed_origins = vec![config.resource_url.origin().ascii_serialization()];
    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(allowed_hosts)
        .with_allowed_origins(allowed_origins)
        .with_stateless_protocol_metadata_required(true);
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        LocalSessionManager::default().into(),
        http_config,
    );
    let auth_state = NorthboundAuthState {
        verifier,
        config: config.clone(),
    };
    let protected = Router::new()
        .nest_service(config.mcp_path(), service)
        .layer(DefaultBodyLimit::max(24 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            auth_state,
            oauth_resource_guard,
        ));
    let metadata = config.protected_resource_metadata();
    let metadata_path = config.metadata_path().to_owned();

    Router::new()
        .route(
            &metadata_path,
            get(move || {
                let metadata = metadata.clone();
                async move { Json(metadata) }
            }),
        )
        .merge(protected)
}

async fn oauth_resource_guard(
    State(state): State<NorthboundAuthState>,
    mut request: Request,
    next: Next,
) -> Response {
    if let Err(error) = validate_exact_browser_origin(request.headers(), &state.config.resource_url)
    {
        return error.into_response();
    }
    if query_contains_access_token(request.uri().query()) {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            None,
            "invalid_request",
            "OAuth access tokens must not be sent in the request URI",
        );
    }
    let token = match bearer_token(request.headers()) {
        Ok(Some(token)) => token,
        Ok(None) => {
            crate::v2_observability::auth_failure(
                crate::v2_observability::AuthFailureReason::InvalidToken,
            );
            let challenge = bearer_challenge(&state.config, None);
            return oauth_error_response(
                StatusCode::UNAUTHORIZED,
                Some(challenge),
                "invalid_token",
                "Bearer access token required",
            );
        }
        Err(()) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                None,
                "invalid_request",
                "Malformed Authorization header",
            );
        }
    };
    let verified = match state.verifier.verify(token).await {
        Ok(verified) => verified,
        Err(TokenVerificationError::InvalidToken) => {
            crate::v2_observability::auth_failure(
                crate::v2_observability::AuthFailureReason::InvalidToken,
            );
            let challenge = bearer_challenge(&state.config, Some("invalid_token"));
            return oauth_error_response(
                StatusCode::UNAUTHORIZED,
                Some(challenge),
                "invalid_token",
                "Access token is invalid or expired",
            );
        }
        Err(TokenVerificationError::Unavailable | TokenVerificationError::InvalidConfiguration) => {
            crate::v2_observability::auth_failure(
                crate::v2_observability::AuthFailureReason::Unavailable,
            );
            warn!(
                event = "v2_northbound_auth_unavailable",
                outcome = "denied",
                error_code = state.verifier.unavailable_error_code(),
                "Northbound token validation unavailable"
            );
            return oauth_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "temporarily_unavailable",
                "Token validation is temporarily unavailable",
            );
        }
    };

    if !state
        .config
        .required_scopes()
        .iter()
        .all(|scope| verified.scopes.contains(scope))
    {
        crate::v2_observability::auth_failure(
            crate::v2_observability::AuthFailureReason::InsufficientScope,
        );
        warn!(
            event = "v2_northbound_auth_denied",
            outcome = "denied",
            error_code = "insufficient_scope",
            "OAuth token lacks required resource scope"
        );
        let challenge = bearer_challenge(&state.config, Some("insufficient_scope"));
        return oauth_error_response(
            StatusCode::FORBIDDEN,
            Some(challenge),
            "insufficient_scope",
            "Access token does not contain the required MCP resource scope",
        );
    }

    // The bearer token has served its only purpose at the resource-server boundary.
    // Strip it before rmcp captures HTTP Parts into RequestContext extensions so no
    // downstream handler (and therefore no Hub/Agent command path) can observe it.
    request.headers_mut().remove(AUTHORIZATION);
    request.extensions_mut().insert(NorthboundAuthContext {
        principal: verified.principal,
    });
    next.run(request).await
}

fn query_contains_access_token(query: Option<&str>) -> bool {
    query.is_some_and(|query| {
        query
            .split('&')
            .filter_map(|field| field.split_once('=').map(|(key, _)| key).or(Some(field)))
            .any(|key| key == "access_token")
    })
}

fn bearer_token(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let value = value.to_str().map_err(|_| ())?;
    let mut parts = value.split_ascii_whitespace();
    let scheme = parts.next().ok_or(())?;
    let token = parts.next().ok_or(())?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.len() > MAX_BEARER_TOKEN_BYTES
        || parts.next().is_some()
    {
        return Err(());
    }
    Ok(Some(token))
}

fn bearer_challenge(config: &NorthboundMcpConfig, error: Option<&str>) -> String {
    let mut challenge = String::from("Bearer");
    if let Some(error) = error {
        challenge.push_str(&format!(" error=\"{error}\","));
    }
    challenge.push_str(&format!(
        " resource_metadata=\"{}\", scope=\"{}\"",
        config.metadata_url(),
        config.required_scopes().join(" ")
    ));
    challenge
}

fn oauth_error_response(
    status: StatusCode,
    challenge: Option<String>,
    error: &'static str,
    description: &'static str,
) -> Response {
    let mut response = (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    if let Some(challenge) = challenge
        && let Ok(value) = HeaderValue::from_str(&challenge)
    {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    response
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NorthboundClientAudit {
    name: String,
    version: String,
    description: Option<String>,
}

impl NorthboundClientAudit {
    fn from_implementation(client: &Implementation) -> Self {
        Self {
            name: bounded_audit_text(&client.name, MAX_AUDIT_CLIENT_NAME_BYTES, "unknown"),
            version: bounded_audit_text(&client.version, MAX_AUDIT_CLIENT_VERSION_BYTES, "unknown"),
            description: client
                .description
                .as_deref()
                .map(|value| bounded_audit_text(value, MAX_AUDIT_CLIENT_DESCRIPTION_BYTES, ""))
                .filter(|value| !value.is_empty()),
        }
    }
}

fn bounded_audit_text(value: &str, max_bytes: usize, fallback: &str) -> String {
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for character in value.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if output.len() + character.len_utf8() > max_bytes {
            break;
        }
        output.push(character);
    }
    let trimmed = output.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn log_northbound_client_initialized(client: &Implementation) {
    let client = NorthboundClientAudit::from_implementation(client);
    tracing::info!(
        event = "v2_northbound_client_initialized",
        client_name = %client.name,
        client_version = %client.version,
        client_description = client.description.as_deref().unwrap_or("none"),
        identity_source = "mcp_client_info_untrusted",
        "northbound MCP client metadata recorded for audit correlation"
    );
}

fn log_northbound_operation_requested(
    operation_id: &str,
    device_id: &str,
    capability: DeviceCapability,
    client: Option<Implementation>,
) {
    let client = client
        .as_ref()
        .map(NorthboundClientAudit::from_implementation)
        .unwrap_or_else(|| NorthboundClientAudit {
            name: "unknown".into(),
            version: "unknown".into(),
            description: None,
        });
    tracing::info!(
        event = "v2_northbound_operation_requested",
        operation_id,
        device_id,
        capability = crate::v2_observability::capability_name(capability),
        client_name = %client.name,
        client_version = %client.version,
        client_description = client.description.as_deref().unwrap_or("none"),
        identity_source = "mcp_client_info_untrusted",
        outcome = "authorized",
        "authorized northbound operation correlated with caller-supplied MCP client metadata"
    );
}

// At most one compact inspection baseline per context; no raw UI labels,
// values, screenshots, provider tokens or persistent state in this cache.
const MAX_DELTA_BASELINES: usize = 128;
// Active contexts and unreclaimed obligations share this bound. Refuse
// new contexts rather than forget a failed cleanup.
const MAX_TRACKED_INTERACTION_CONTEXTS: usize = 128;
const CONTEXT_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(1);

enum ContextCleanupState {
    Pending,
    Submitted {
        generation: u64,
        receiver: crate::v2_m1_hub::BackendCleanupReceiver,
    },
    Unconfirmed {
        generation: u64,
    },
}

struct RetiredInteractionContext {
    cleanup: ContextCleanupState,
}

type WindowElementDigest = [u8; 32];

struct WindowDeltaElements {
    digests: Vec<WindowElementDigest>,
    parent_indices: Vec<Option<usize>>,
}

struct WindowDeltaBaseline {
    target: (u32, u64),
    bounds: (u32, u32),
    complete: bool,
    digests: Vec<WindowElementDigest>,
    snapshot_ref: String, // comparison identity only; never action authority
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowDeltaArgs {
    base_snapshot_ref: Option<String>,
}

struct WindowDeltaRequest {
    base_snapshot_ref: Option<String>,
    bounds: (u32, u32),
}

struct NorthboundInteractionState {
    contexts: InteractionContextManager,
    retired: std::collections::HashMap<InteractionContextId, RetiredInteractionContext>,
    maintenance_running: bool,
    refs: ScopedBackendRefRegistry,
    browser_refs: BrowserRefRegistry,
    delta_baselines: std::collections::HashMap<InteractionContextId, WindowDeltaBaseline>,
    // Metadata follows the existing context lifecycle.
    observation_epoch: u64,
    native_observations: std::collections::HashMap<InteractionContextId, String>,
    browser_bindings: std::collections::HashMap<InteractionContextId, String>,
    expanding_scope: HashSet<InteractionContextId>,
}

impl NorthboundInteractionState {
    fn new() -> Self {
        Self {
            contexts: InteractionContextManager::new(InteractionContextLimits::default())
                .expect("static interaction-context limits are valid"),
            retired: std::collections::HashMap::new(),
            maintenance_running: false,
            refs: ScopedBackendRefRegistry::new(DEFAULT_MAX_REFS_PER_CONTEXT)
                .expect("static scoped-ref limit is valid"),
            browser_refs: BrowserRefRegistry::new(DEFAULT_MAX_BROWSER_REFS_PER_CONTEXT)
                .expect("static browser-ref limit is valid"),
            delta_baselines: std::collections::HashMap::new(),
            observation_epoch: 0,
            native_observations: std::collections::HashMap::new(),
            browser_bindings: std::collections::HashMap::new(),
            expanding_scope: HashSet::new(),
        }
    }

    fn validate_expected_binding(
        &mut self,
        principal: &AuthenticatedClientPrincipal,
        expected: &InteractionContextBinding,
        device_id: &str,
        generation: u64,
        revision: u64,
        now_ms: u64,
    ) -> Result<InteractionContextBinding, McpError> {
        let live = self
            .contexts
            .validate_and_touch(
                &expected.id,
                principal,
                device_id,
                generation,
                revision,
                now_ms,
            )
            .map_err(|_| stale_context_error())?;
        if live.device_generation != expected.device_generation
            || live.capability_revision != expected.capability_revision
            || live.scope != expected.scope
            || self.expanding_scope.contains(&expected.id)
        {
            return Err(stale_context_error());
        }
        Ok(live)
    }

    fn validate_inbox_binding(
        &self,
        principal: &AuthenticatedClientPrincipal,
        expected: &InteractionContextBinding,
        now_ms: u64,
    ) -> Result<(), McpError> {
        let live = self
            .contexts
            .validate(
                &expected.id,
                principal,
                &expected.device_id,
                expected.device_generation,
                expected.capability_revision,
                now_ms,
            )
            .map_err(|_| stale_context_error())?;
        if live.scope != expected.scope || self.expanding_scope.contains(&expected.id) {
            return Err(stale_context_error());
        }
        Ok(())
    }

    fn check_native_ref(
        &self,
        binding: &InteractionContextBinding,
        proof: &NativeRefProof,
        resolved: &str,
    ) -> Result<(), McpError> {
        if self
            .refs
            .resolve_window(
                &proof.public_ref,
                binding,
                ScopedRefKind::Element,
                proof.target,
            )
            .ok()
            != Some(resolved)
        {
            return Err(stale_native_ref_error());
        }
        Ok(())
    }

    fn sync_observation_epoch(&mut self, epoch: u64) {
        if self.observation_epoch != epoch {
            self.retire_device_ui_observations();
            self.observation_epoch = epoch;
        }
    }

    fn retire_device_ui_observations(&mut self) {
        self.refs.retire_native_observations();
        self.browser_refs.retire_device_observations();
        self.native_observations.clear();
        self.browser_bindings.clear();
        // Delta baselines are comparison-only, not action authority.
        // Retaining their digests lets a subsequent full backend
        // observation still be compacted even after an intervening action.
    }

    fn record_native_inspection(&mut self, id: &InteractionContextId, operation_id: &str) {
        // Backend sessions may supersede earlier tokens even when an
        // inspection fails. Keep compact digests, not prior action authority.
        self.refs.invalidate_window_refs(id);
        self.native_observations
            .insert(id.clone(), operation_id.to_owned());
    }

    fn require_latest_native_inspection(
        &self,
        id: &InteractionContextId,
        operation_id: &str,
    ) -> Result<(), McpError> {
        if self.expanding_scope.contains(id)
            || self.native_observations.get(id).map(String::as_str) != Some(operation_id)
        {
            return Err(semantic_refusal_error(
                "Inspection was superseded; inspect again",
                "window_snapshot_superseded",
            ));
        }
        Ok(())
    }

    fn record_browser_inbox(&mut self, prepared: PreparedBrowserCall, operation_id: &str) {
        // Called only after the same guarded resolver and successful enqueue.
        self.refs.discard_resolved_refs(&prepared.upload_refs);
        match (&prepared.public_target_ref, &prepared.public_tab_ref) {
            (Some(target), Some(tab)) => {
                use crate::v2_browser_refs::BrowserTabInboxKind;
                let kind = match prepared.command {
                    BrowserBackendCommand::Inspect { .. } => {
                        BrowserTabInboxKind::DocumentObservation
                    }
                    BrowserBackendCommand::Dialog {
                        action: BrowserDialogAction::Inspect,
                        ..
                    } => BrowserTabInboxKind::DialogObservation,
                    _ => BrowserTabInboxKind::Mutation,
                };
                self.browser_refs
                    .record_tab_inbox(&prepared.binding, target, tab, operation_id, kind)
                    .expect("checked browser tab remains present under interaction guard");
            }
            (None, None) => {
                self.browser_refs
                    .invalidate_context(prepared.binding.id.as_str());
                self.browser_bindings
                    .insert(prepared.binding.id, operation_id.to_owned());
            }
            _ => unreachable!("browser resolver returns complete target/tab pair"),
        }
    }

    fn require_browser_publication(
        &self,
        prepared: &PreparedBrowserCall,
        result: &DeviceResult,
        operation_id: &str,
    ) -> Result<(), McpError> {
        match result {
            DeviceResult::Browser {
                result: BrowserBackendResult::Bound { .. },
            } => {
                if self
                    .browser_bindings
                    .get(&prepared.binding.id)
                    .map(String::as_str)
                    != Some(operation_id)
                {
                    return Err(browser_ref_error_to_mcp(BrowserRefError::UnknownRef));
                }
            }
            DeviceResult::Browser {
                result:
                    BrowserBackendResult::Snapshot { .. } | BrowserBackendResult::DialogObserved { .. },
            } => {
                self.browser_refs
                    .require_latest_tab_inbox(
                        &prepared.binding,
                        prepared
                            .public_target_ref
                            .as_deref()
                            .ok_or_else(browser_public_ref_internal_error)?,
                        prepared
                            .public_tab_ref
                            .as_deref()
                            .ok_or_else(browser_public_ref_internal_error)?,
                        operation_id,
                    )
                    .map_err(browser_ref_error_to_mcp)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn forget_context_metadata(&mut self, id: &InteractionContextId) {
        self.delta_baselines.remove(id);
        self.native_observations.remove(id);
        self.browser_bindings.remove(id);
        self.expanding_scope.remove(id);
    }

    fn retire_context(&mut self, id: &InteractionContextId) {
        self.refs.invalidate_context(id);
        self.browser_refs.invalidate_context(id.as_str());
        self.forget_context_metadata(id);
        self.retired
            .entry(id.clone())
            .or_insert(RetiredInteractionContext {
                cleanup: ContextCleanupState::Pending,
            });
    }

    fn has_context_capacity(&self) -> bool {
        self.contexts.len().saturating_add(self.retired.len()) < MAX_TRACKED_INTERACTION_CONTEXTS
    }

    // Retry only a proven pre-dispatch refusal or exact retired-context
    // cleanup on a newer authenticated generation. Backend lifecycle end
    // is idempotent by adapter contract; no semantic action is replayed.
    fn poll_cleanup(&mut self, hub: &HubHandle, coordinator: Option<&HandoffCoordinator>) {
        self.poll_cleanup_with(|id, after_generation| {
            if let Some(coordinator) = coordinator {
                coordinator.invalidate_context(id.as_str());
            }
            hub.try_end_backend_interaction_session(id.as_str().to_owned(), after_generation)
        });
    }

    fn poll_cleanup_with(
        &mut self,
        mut submit: impl FnMut(
            &InteractionContextId,
            Option<u64>,
        ) -> Result<
            (u64, crate::v2_m1_hub::BackendCleanupReceiver),
            HubCommandError,
        >,
    ) {
        self.retired.retain(|id, record| {
            match &mut record.cleanup {
                ContextCleanupState::Pending | ContextCleanupState::Unconfirmed { .. } => {
                    let after_generation = match &record.cleanup {
                        ContextCleanupState::Unconfirmed { generation } => Some(*generation),
                        _ => None,
                    };
                    if let Ok((generation, receiver)) = submit(id, after_generation) {
                        record.cleanup = ContextCleanupState::Submitted { generation, receiver };
                    }
                    true
                }
                ContextCleanupState::Submitted { generation, receiver } => {
                    let outcome = match &*receiver.borrow() {
                        Some(Ok(true)) => return false,
                        // Hub's bounded control queue rejected before sending.
                        Some(Err(HubCommandError::Busy)) => Some(ContextCleanupState::Pending),
                        Some(_) => Some(ContextCleanupState::Unconfirmed { generation: *generation }),
                        None if receiver.has_changed().is_err() => Some(ContextCleanupState::Unconfirmed { generation: *generation }),
                        None => None,
                    };
                    if let Some(outcome) = outcome {
                        if matches!(outcome, ContextCleanupState::Unconfirmed { .. }) {
                            tracing::warn!(event = "v2_backend_session_cleanup_unconfirmed",
                                "retaining an unconfirmed cleanup obligation without logging its identity");
                        }
                        record.cleanup = outcome;
                    }
                    true
                }
            }
        });
    }

    fn prune_expired(&mut self, now_ms: u64) -> Vec<InteractionContextId> {
        let expired = self.contexts.prune(now_ms);
        for context_id in &expired {
            self.retire_context(context_id);
        }
        expired
    }

    fn fence_live_binding(
        &mut self,
        device_id: &str,
        generation: u64,
        revision: u64,
    ) -> Vec<InteractionContextId> {
        let mut invalidated = self
            .contexts
            .invalidate_device_generation(device_id, generation);
        self.refs
            .invalidate_device_generation(device_id, generation);
        self.browser_refs
            .invalidate_device_generation(device_id, generation);
        invalidated.extend(
            self.contexts
                .invalidate_capability_revision(device_id, revision),
        );
        self.refs
            .invalidate_capability_revision(device_id, revision);
        self.browser_refs
            .invalidate_capability_revision(device_id, revision);
        for context_id in &invalidated {
            self.retire_context(context_id);
        }
        invalidated
    }
}

struct PreparedBrowserCall {
    binding: InteractionContextBinding,
    command: BrowserBackendCommand,
    public_target_ref: Option<String>,
    public_tab_ref: Option<String>,
    upload_refs: Vec<String>,
}

struct BrowserInboxProof {
    tool_name: String,
    arguments: Option<JsonObject>,
}

struct NorthboundOperationCall {
    operation_id: String,
    audit: OperationAuditMetadata,
}

/// The original public identity must survive early backend-token resolution
/// until the final inbox check. This proof never crosses the Agent wire.
struct NativeRefProof {
    public_ref: String,
    target: (u32, u64),
}

struct PreparedContextualCommand {
    command: DeviceCommand,
    binding: Option<InteractionContextBinding>,
    native_ref: Option<NativeRefProof>,
}

/// Private binding between the exact finalized CUMG command and its semantic
/// authorization decision. Dispatch never rebuilds constrained fields.
struct AuthorizedSemanticCommand {
    command: DeviceCommand,
    native_ref: Option<NativeRefProof>,
    browser_proof: Option<BrowserInboxProof>,
    recovery_target: Option<OperationRecoveryTarget>,
    semantic_constraint: Option<SemanticConstraintAdmissionEvidence>,
}

#[derive(Clone)]
pub struct V2NorthboundMcp {
    hub: HubHandle,
    authorizer: Arc<dyn DeviceCapabilityAuthorizer>,
    semantic_constraints: Option<Arc<SemanticConstraintPolicy>>,
    request_fingerprint_secret: Option<Arc<[u8]>>,
    handoff_coordinator: Option<Arc<HandoffCoordinator>>,
    status_provider: Option<Arc<dyn OperatorStatusProvider>>,
    interactions: Arc<TokioMutex<NorthboundInteractionState>>,
    // Immutable process-local key shared by clones, not by the mutable registry.
    delta_key: Arc<ring::hmac::Key>,
}

/// Replacement seam for delegated authorization and generic policy engines.
///
/// Implementations only decide the exact authenticated-principal/device/capability tuple.
/// They do not own CUMG operation identity, desktop ownership, grants, settlement, or
/// quarantine resolution.
pub trait DeviceCapabilityAuthorizer: Send + Sync {
    fn authorize_device_capability(
        &self,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
        capability: DeviceCapability,
    ) -> Result<(), TrustError>;
}

impl DeviceCapabilityAuthorizer for ClientAuthorizationPolicy {
    fn authorize_device_capability(
        &self,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
        capability: DeviceCapability,
    ) -> Result<(), TrustError> {
        ClientAuthorizationPolicy::authorize_device_capability(
            self, principal, device_id, capability,
        )
    }
}

impl V2NorthboundMcp {
    pub fn new(hub: HubHandle, policy: ClientAuthorizationPolicy) -> Self {
        Self::new_with_authorizer(hub, Arc::new(policy))
    }

    pub fn new_with_authorizer(
        hub: HubHandle,
        authorizer: Arc<dyn DeviceCapabilityAuthorizer>,
    ) -> Self {
        Self {
            hub,
            authorizer,
            semantic_constraints: None,
            request_fingerprint_secret: None,
            handoff_coordinator: None,
            status_provider: None,
            interactions: Arc::new(TokioMutex::new(NorthboundInteractionState::new())),
            delta_key: Arc::new(ring::hmac::Key::new(
                ring::hmac::HMAC_SHA256,
                &rand::random::<[u8; 32]>(),
            )),
        }
    }

    pub fn with_request_fingerprint_secret(mut self, secret: impl Into<Arc<[u8]>>) -> Self {
        self.request_fingerprint_secret = Some(secret.into());
        self
    }

    pub fn with_handoff_coordinator(mut self, coordinator: Arc<HandoffCoordinator>) -> Self {
        self.handoff_coordinator = Some(coordinator);
        self
    }

    pub fn with_status_provider(mut self, provider: Arc<dyn OperatorStatusProvider>) -> Self {
        self.status_provider = Some(provider);
        self
    }

    /// Installs one immutable operator-reviewed semantic constraint snapshot.
    /// A different revision requires a Hub restart; there is no Agent/caller hot-reload path.
    pub fn with_semantic_constraints(
        mut self,
        policy: SemanticConstraintPolicy,
    ) -> Result<Self, HubCommandError> {
        self.hub
            .install_semantic_constraint_snapshot(policy.revision(), policy.digest())?;
        self.semantic_constraints = Some(Arc::new(policy));
        Ok(self)
    }

    fn auth_context(
        context: &RequestContext<RoleServer>,
    ) -> Result<&NorthboundAuthContext, McpError> {
        let parts = context.extensions.get::<Parts>().ok_or_else(|| {
            McpError::invalid_request("Authenticated HTTP context required", None)
        })?;
        parts
            .extensions
            .get::<NorthboundAuthContext>()
            .ok_or_else(|| McpError::invalid_request("Authenticated principal required", None))
    }

    fn authorize(
        &self,
        principal: &AuthenticatedClientPrincipal,
        capability: DeviceCapability,
    ) -> Result<(), McpError> {
        self.authorizer
            .authorize_device_capability(principal, self.hub.device_id(), capability)
            .map_err(|_| {
                crate::v2_observability::auth_failure(
                    crate::v2_observability::AuthFailureReason::AuthorizationDenied,
                );
                warn!(
                    event = "v2_northbound_auth_denied",
                    capability = crate::v2_observability::capability_name(capability),
                    outcome = "denied",
                    error_code = "capability_not_authorized",
                    "northbound principal is not authorized for device capability"
                );
                capability_not_authorized_error()
            })
    }

    fn authorize_final_command(
        &self,
        principal: &AuthenticatedClientPrincipal,
        command: DeviceCommand,
        recovery_target_override: Option<OperationRecoveryTarget>,
    ) -> Result<AuthorizedSemanticCommand, McpError> {
        let capability = command.capability();
        // Repeat exact-capability authorization at the finalized-command seam.
        // Early discovery/request checks are advisory; this is the dispatch authority boundary.
        self.authorize(principal, capability)?;
        let semantic_constraint = match self.semantic_constraints.as_ref() {
            Some(policy) => match policy.evaluate(&command) {
                Ok(evidence) => evidence,
                Err(error) => {
                    let (reason, kind) = match error {
                        SemanticConstraintError::Denied => ("denied", "constraint_denied"),
                        SemanticConstraintError::UnsupportedSubject => {
                            ("unsupported_subject", "constraint_unsupported")
                        }
                        SemanticConstraintError::InvalidPolicy => {
                            ("invalid_policy", "constraint_unavailable")
                        }
                    };
                    tracing::warn!(
                        event = "v2_semantic_constraint_denied",
                        capability = crate::v2_observability::capability_name(capability),
                        constraint_revision = policy.revision(),
                        constraint_snapshot = policy.digest(),
                        outcome = "denied",
                        reason,
                        error_code = "semantic_constraint_denied",
                        "final semantic command was denied before provider dispatch"
                    );
                    return Err(McpError::invalid_request(
                        "Semantic authorization constraint denied the operation",
                        Some(json!({
                            "code": "semantic_constraint_denied",
                            "reason": kind,
                            "constraint_revision": policy.revision(),
                            "constraint_snapshot": policy.digest(),
                        })),
                    ));
                }
            },
            None => None,
        };
        let recovery_target =
            recovery_target_override.or_else(|| recovery_target_for_command(&command));
        if let Some(target) = recovery_target.as_ref() {
            target.validate(capability).map_err(|_| {
                McpError::invalid_params("Recovery target metadata is invalid", None)
            })?;
        }
        Ok(AuthorizedSemanticCommand {
            command,
            native_ref: None,
            browser_proof: None,
            recovery_target,
            semantic_constraint,
        })
    }

    fn context_access_allowed(
        &self,
        principal: &AuthenticatedClientPrincipal,
        capabilities: Option<&CapabilityAdvertisement>,
    ) -> bool {
        CONTEXT_ELIGIBLE_CAPABILITIES
            .iter()
            .copied()
            .any(|capability| {
                capability_is_live(capabilities, capability)
                    && self
                        .authorizer
                        .authorize_device_capability(principal, self.hub.device_id(), capability)
                        .is_ok()
            })
    }

    /// Serialize the live-session read with context state transitions. Never
    /// hold the interaction lock across backend cleanup or command execution.
    /// An older request cannot apply an earlier session observation after a
    /// newer request has fenced the registry.
    async fn with_live_interactions<T>(
        &self,
        update: impl FnOnce(
            &mut NorthboundInteractionState,
            u64,
            &CapabilityAdvertisement,
            u64,
        ) -> Result<T, McpError>,
    ) -> Result<T, McpError> {
        {
            let mut state = self.interactions.lock().await;
            let (generation, capabilities) = self
                .hub
                .current_session_binding()
                .await
                .ok_or_else(|| semantic_refusal_error("Agent is offline", "agent_offline"))?;
            let now_ms = unix_time_ms()
                .map_err(|_| McpError::internal_error("System clock unavailable", None))?;
            state.prune_expired(now_ms);
            state.fence_live_binding(self.hub.device_id(), generation, capabilities.revision);
            state.poll_cleanup(&self.hub, self.handoff_coordinator.as_deref());
            state.sync_observation_epoch(self.hub.observation_epoch());
            update(&mut state, generation, &capabilities, now_ms)
        }
    }

    /// One lazy maintenance task per shared registry, not per context or call.
    /// It never owns the registry across sleeps or awaits durable/backend I/O.
    /// When empty it stops under the same guard used to create a context.
    fn ensure_context_maintenance(&self, state: &mut NorthboundInteractionState) {
        if state.maintenance_running {
            return;
        }
        state.maintenance_running = true;
        let registry = Arc::downgrade(&self.interactions);
        let hub = self.hub.clone();
        let coordinator = self.handoff_coordinator.as_ref().map(Arc::downgrade);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(CONTEXT_MAINTENANCE_INTERVAL).await;
                let Some(registry) = registry.upgrade() else {
                    return;
                };
                let Ok(mut state) = registry.try_lock() else {
                    continue;
                };
                if let Ok(now_ms) = unix_time_ms() {
                    state.prune_expired(now_ms);
                }
                // The read and fence are ordered under the interaction guard,
                // just like foreground calls; never apply a stale sampled binding.
                if let Some((generation, capabilities)) = hub.try_current_session_binding() {
                    state.fence_live_binding(hub.device_id(), generation, capabilities.revision);
                }
                let coordinator = coordinator.as_ref().and_then(|weak| weak.upgrade());
                state.poll_cleanup(&hub, coordinator.as_deref());
                if state.contexts.is_empty() && state.retired.is_empty() {
                    state.maintenance_running = false;
                    return;
                }
            }
        });
    }

    async fn create_interaction_context(
        &self,
        principal: &AuthenticatedClientPrincipal,
    ) -> Result<InteractionContextBinding, McpError> {
        self.with_live_interactions(|state, generation, capabilities, now_ms| {
            if !self.context_access_allowed(principal, Some(capabilities)) {
                return Err(McpError::invalid_request(
                    "No authorized live Computer Use capability is available",
                    None,
                ));
            }
            if !state.has_context_capacity() {
                tracing::warn!(
                    event = "v2_interaction_context_capacity_exhausted",
                    active = state.contexts.len(),
                    retired = state.retired.len(),
                    "context capacity exhausted; close unused contexts or inspect unconfirmed cleanup",
                );
                return Err(semantic_refusal_error(
                    "Interaction context capacity exhausted; close unused contexts or contact the operator",
                    "interaction_context_unavailable",
                ));
            }
            let binding = state
                .contexts
                .open(
                    principal,
                    self.hub.device_id(),
                    generation,
                    capabilities.revision,
                    now_ms,
                )
                .map_err(|_| {
                    semantic_refusal_error(
                        "Interaction context could not be opened",
                        "interaction_context_unavailable",
                    )
                })?;
            if state.retired.contains_key(&binding.id) {
                let _ = state
                    .contexts
                    .close(&binding.id, principal, self.hub.device_id());
                return Err(semantic_refusal_error(
                    "Interaction context identifier unavailable",
                    "interaction_context_unavailable",
                ));
            }
            self.ensure_context_maintenance(state);
            Ok(binding)
        })
        .await
    }

    async fn open_interaction_context(
        &self,
        principal: &AuthenticatedClientPrincipal,
    ) -> Result<CallToolResponse, McpError> {
        let binding = self.create_interaction_context(principal).await?;
        let payload = json!({
            "context_id": binding.id.as_str(),
            "scope": "window_scoped",
            "device_generation": binding.device_generation,
            "capability_revision": binding.capability_revision,
        });
        Ok(CallToolResult::success(vec![ContentBlock::text(payload.to_string())]).into())
    }

    /// Open a fresh window-scoped context and perform exactly one read-only
    /// inspection. The ordinary authorization/dispatch path remains the only
    /// execution authority. A failed inspection must not expose usable refs.
    async fn inspect_with_new_context(
        &self,
        principal: &AuthenticatedClientPrincipal,
        mut args: InspectWindowArgs,
        operation: NorthboundOperationCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let created = self.create_interaction_context(principal).await?;
        let context_id = created.id.as_str().to_owned();
        let target = (args.process_id, args.window_id);
        let delta = args.take_delta_request();
        args.context_id = Some(context_id.clone());
        let mut execution_failed = false;
        let result = async {
            let PreparedContextualCommand {
                command,
                binding,
                native_ref,
            } = self
                .prepare_contextual_command(principal, args.into_command())
                .await?;
            let binding = binding.ok_or_else(|| {
                McpError::internal_error("New inspection lost its interaction binding", None)
            })?;
            let mut authorized = self.authorize_final_command(principal, command, None)?;
            authorized.native_ref = native_ref;
            let inspection_id = operation.operation_id.clone();
            let snapshot = self
                .execute_command(principal, authorized, Some(&binding), operation, context)
                .await
                .inspect_err(|_| {
                    execution_failed = true;
                })?;
            let (snapshot, live, compact) = self
                .publicize_window_snapshot(
                    principal,
                    &binding,
                    target,
                    snapshot,
                    delta,
                    &inspection_id,
                )
                .await?;
            if let Some(compact) = compact {
                return Ok(
                    CallToolResult::success(vec![ContentBlock::text(compact.to_string())]).into(),
                );
            }
            window_snapshot_response(snapshot, Some(&live))
        }
        .await;
        if result.is_err() {
            // Only close the context created by this call. Failure or a lost
            // transport response never triggers another inspection or action.
            // Any context left by an abruptly dropped request is bounded by
            // the existing owner quota and expiry, just like explicit open.
            let _ = self.close_interaction_context(principal, &context_id).await;
        }
        match result {
            Ok(response) => Ok(response),
            Err(error) if execution_failed => Ok(execution_error_response(error)),
            Err(error) => Err(error),
        }
    }

    async fn close_interaction_context(
        &self,
        principal: &AuthenticatedClientPrincipal,
        context_id: &str,
    ) -> Result<CallToolResponse, McpError> {
        let id = InteractionContextId::parse(context_id)
            .map_err(|_| McpError::invalid_params("Invalid interaction context id", None))?;
        {
            let mut state = self.interactions.lock().await;
            state
                .contexts
                .close(&id, principal, self.hub.device_id())
                .map_err(|_| {
                    McpError::invalid_request(
                        "Interaction context is not owned by this principal/device",
                        None,
                    )
                })?;
            state.retire_context(&id);
            state.poll_cleanup(&self.hub, self.handoff_coordinator.as_deref());
        }
        // Only the explicit close waits for confirmation. Its receiver
        // stays in the registry even if this HTTP request disappears.
        // A bounded wait never turns an unknown cleanup into success.
        let backend_session_ended = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let receiver = {
                    let mut state = self.interactions.lock().await;
                    state.poll_cleanup(&self.hub, self.handoff_coordinator.as_deref());
                    match state.retired.get(&id).map(|record| &record.cleanup) {
                        None => return true,
                        Some(ContextCleanupState::Unconfirmed { .. }) => return false,
                        Some(ContextCleanupState::Submitted { receiver, .. }) => {
                            Some(receiver.clone())
                        }
                        Some(ContextCleanupState::Pending) => None,
                    }
                };
                if let Some(mut receiver) = receiver {
                    // Wait without holding the registry lock; cancellation
                    // drops only this clone, not the authoritative receiver.
                    let _ = receiver.wait_for(|result| result.is_some()).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        })
        .await
        .unwrap_or(false);
        Ok(CallToolResult::success(vec![ContentBlock::text(
            json!({
                "closed": true,
                "backend_session_ended": backend_session_ended,
            })
            .to_string(),
        )])
        .into())
    }

    async fn validate_interaction_context(
        &self,
        principal: &AuthenticatedClientPrincipal,
        context_id: &str,
    ) -> Result<InteractionContextBinding, McpError> {
        let id = InteractionContextId::parse(context_id)
            .map_err(|_| McpError::invalid_params("Invalid interaction context id", None))?;
        self.with_live_interactions(|state, generation, capabilities, now_ms| {
            state
                .contexts
                .validate_and_touch(
                    &id,
                    principal,
                    self.hub.device_id(),
                    generation,
                    capabilities.revision,
                    now_ms,
                )
                .map_err(|_| stale_context_error())
        })
        .await
    }

    async fn validate_browser_interaction_context(
        &self,
        principal: &AuthenticatedClientPrincipal,
        context_id: &str,
    ) -> Result<InteractionContextBinding, McpError> {
        let binding = self
            .validate_interaction_context(principal, context_id)
            .await?;
        require_browser_window_scope(binding)
    }

    async fn prepare_contextual_command(
        &self,
        principal: &AuthenticatedClientPrincipal,
        mut command: DeviceCommand,
    ) -> Result<PreparedContextualCommand, McpError> {
        if matches!(
            command,
            DeviceCommand::Screenshot
                | DeviceCommand::PointerClick { .. }
                | DeviceCommand::PointerDrag { .. }
                | DeviceCommand::TypeText { .. }
        ) {
            return Err(semantic_refusal_params_error(
                "Desktop-scoped northbound input requires an interaction context",
                "interaction_context_required",
            ));
        }
        let context_id = command.interaction_context_id().map(ToOwned::to_owned);
        let Some(context_id) = context_id else {
            return Ok(PreparedContextualCommand {
                command,
                binding: None,
                native_ref: None,
            });
        };
        let binding = self
            .validate_interaction_context(principal, &context_id)
            .await?;
        if command_requires_desktop_scope(&command)
            && binding.scope != InteractionScope::DesktopScoped
        {
            return Err(semantic_refusal_error(
                "Interaction context has not been explicitly expanded to desktop scope",
                "interaction_scope_expansion_required",
            ));
        }
        if command_requires_window_scope(&command)
            && binding.scope != InteractionScope::WindowScoped
        {
            return Err(semantic_refusal_error(
                "Window-scoped interaction is unavailable after desktop scope expansion; close the context and open a fresh one",
                "window_scope_context_required",
            ));
        }
        let mut native_ref = None;
        if let Some((target, element_ref)) = command_scoped_ui_element_ref_mut(&mut command) {
            let proof = NativeRefProof {
                public_ref: element_ref.clone(),
                target,
            };
            let backend_ref = {
                let state = self.interactions.lock().await;
                state
                    .refs
                    .resolve_window(element_ref, &binding, ScopedRefKind::Element, target)
                    .map(str::to_owned)
                    .map_err(|_| {
                        semantic_refusal_error(
                            "UI element ref is stale or belongs to another context",
                            "ui_element_ref_stale",
                        )
                    })?
            };
            *element_ref = backend_ref;
            native_ref = Some(proof);
        }
        Ok(PreparedContextualCommand {
            command,
            binding: Some(binding),
            native_ref,
        })
    }

    async fn publicize_window_snapshot(
        &self,
        principal: &AuthenticatedClientPrincipal,
        expected: &InteractionContextBinding,
        target: (u32, u64),
        result: DeviceResult,
        delta: Option<WindowDeltaRequest>,
        inspection_id: &str,
    ) -> Result<(DeviceResult, InteractionContextBinding, Option<Value>), McpError> {
        let DeviceResult::WindowSnapshot {
            snapshot_ref,
            process_id,
            window_id,
            mut elements,
            elements_complete,
            screenshot,
        } = result
        else {
            return Err(semantic_refusal_error(
                "Inspection did not return a window snapshot",
                "window_snapshot_target_mismatch",
            ));
        };
        if (process_id, window_id) != target {
            return Err(semantic_refusal_error(
                "Inspection did not return the exact requested window",
                "window_snapshot_target_mismatch",
            ));
        }
        // Prepare CPU-heavy digests before taking the shared interaction lock.
        // The guarded publication below rechecks the latest live observation.
        // Check uniqueness before allocating public refs. Commit the
        // entire new batch or none; never restore retired authority.
        let mut remap = BTreeMap::new();
        for element in &elements {
            if remap
                .insert(element.element_ref.clone(), String::new())
                .is_some()
            {
                return Err(semantic_refusal_error(
                    "Window snapshot contains duplicate element references",
                    "window_snapshot_invalid",
                ));
            }
        }
        let WindowDeltaElements {
            digests,
            parent_indices,
        } = if delta.is_some() {
            if screenshot.is_some() || elements.len() > MAX_UI_ELEMENTS {
                return Err(semantic_refusal_error(
                    "Invalid compact snapshot",
                    "window_snapshot_invalid",
                ));
            }
            window_delta_digests(&self.delta_key, &elements)?
        } else {
            WindowDeltaElements {
                digests: Vec::new(),
                parent_indices: Vec::new(),
            }
        };
        let (binding, public_snapshot, public_refs, changed) = self
            .with_live_interactions(|state, generation, capabilities, now_ms| {
                let binding = state.validate_expected_binding(
                    principal,
                    expected,
                    self.hub.device_id(),
                    generation,
                    capabilities.revision,
                    now_ms,
                )?;
                state.require_latest_native_inspection(&binding.id, inspection_id)?;
                let previous = state.delta_baselines.get(&binding.id);
                if delta.is_some()
                    && previous.is_none()
                    && state.delta_baselines.len() >= MAX_DELTA_BASELINES
                {
                    return Err(semantic_refusal_error(
                        "Compact snapshot cache is full; use ordinary inspection",
                        "ui_ref_unavailable",
                    ));
                }
                let changed = delta.as_ref().and_then(|request| {
                    let base = previous?;
                    if request.base_snapshot_ref.as_deref() != Some(base.snapshot_ref.as_str())
                        || request.base_snapshot_ref.is_none()
                        || base.target != target
                        || base.bounds != request.bounds
                        || !base.complete
                        || !elements_complete
                        || base.digests.len() != digests.len()
                    {
                        return None;
                    }
                    Some(
                        base.digests
                            .iter()
                            .zip(&digests)
                            .enumerate()
                            .filter_map(|(index, (old, new))| (old != new).then_some(index))
                            .collect::<Vec<_>>(),
                    )
                });
                let raw_refs: Vec<_> =
                    std::iter::once((ScopedRefKind::Snapshot, snapshot_ref.as_str()))
                        .chain(
                            elements.iter().map(|element| {
                                (ScopedRefKind::Element, element.element_ref.as_str())
                            }),
                        )
                        .collect();
                let mut public_refs = state
                    .refs
                    .mint_window_batch(&binding, target, &raw_refs, &[])
                    .map_err(|_| {
                        semantic_refusal_error(
                            "Scoped snapshot references could not be allocated",
                            "ui_ref_unavailable",
                        )
                    })?
                    .into_iter();
                let public_snapshot = public_refs
                    .next()
                    .expect("snapshot batch always includes snapshot");
                if let Some(request) = delta.as_ref() {
                    state.delta_baselines.insert(
                        binding.id.clone(),
                        WindowDeltaBaseline {
                            target,
                            bounds: request.bounds,
                            complete: elements_complete,
                            digests,
                            snapshot_ref: public_snapshot.clone(),
                        },
                    );
                }
                Ok((binding, public_snapshot, public_refs, changed))
            })
            .await?;
        // Only the registry transaction and baseline comparison run under
        // the lock. Remapping, JSON allocation and exact size selection do not.
        // A concurrent retirement remains authoritative at the next admission.
        for (element, public) in elements.iter().zip(public_refs) {
            remap.insert(element.element_ref.clone(), public);
        }
        for element in &mut elements {
            element.element_ref = remap[&element.element_ref].clone();
            element.parent_ref = element
                .parent_ref
                .as_ref()
                .and_then(|parent| remap.get(parent).cloned());
        }
        let compact = delta.map(|request| {
            let mut full = json!({
                "type": "window_snapshot",
                "snapshot_ref": public_snapshot,
                "process_id": process_id, "window_id": window_id,
                "elements": elements, "elements_complete": elements_complete,
                "screenshot": null, "delta_status": "full",
                "context_id": binding.id.as_str(), "scope": "window_scoped",
                "device_generation": binding.device_generation,
                "capability_revision": binding.capability_revision,
                "previous_delta_refs_invalidated": true,
            });
            if let Some(changed) = changed {
                let patch = json!({
                    "type": "window_snapshot_delta",
                    "base_snapshot_ref": request.base_snapshot_ref,
                    "snapshot_ref": public_snapshot,
                    "process_id": process_id, "window_id": window_id,
                    "context_id": binding.id.as_str(),
                    "device_generation": binding.device_generation,
                    "capability_revision": binding.capability_revision,
                    "elements_complete": true,
                    "element_refs": elements.iter().map(|element| &element.element_ref).collect::<Vec<_>>(),
                    "parent_indices": parent_indices,
                    "changes": changed.iter().map(|&index| json!({"index":index, "element":elements[index]})).collect::<Vec<_>>(),
                    "previous_delta_refs_invalidated": true,
                });
                // The exact encoded JSON payload must be smaller; no
                // assertion about HTTP/TLS bytes or provider-side work.
                if patch.to_string().len() < full.to_string().len() {
                    full = patch;
                }
            }
            full
        });
        Ok((
            DeviceResult::WindowSnapshot {
                snapshot_ref: public_snapshot,
                process_id,
                window_id,
                elements,
                elements_complete,
                screenshot,
            },
            binding,
            compact,
        ))
    }

    async fn prepare_browser_call(
        &self,
        principal: &AuthenticatedClientPrincipal,
        tool_name: &str,
        arguments: Option<JsonObject>,
    ) -> Result<PreparedBrowserCall, McpError> {
        let context_id = arguments
            .as_ref()
            .and_then(|args| args.get("context_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| McpError::invalid_params("Missing browser context_id", None))?;
        let binding = self
            .validate_browser_interaction_context(principal, context_id)
            .await?;
        let state = self.interactions.lock().await;
        Self::resolve_browser_call(&state, binding, tool_name, arguments)
    }

    fn resolve_browser_call(
        state: &NorthboundInteractionState,
        binding: InteractionContextBinding,
        tool_name: &str,
        arguments: Option<JsonObject>,
    ) -> Result<PreparedBrowserCall, McpError> {
        if binding.scope != InteractionScope::WindowScoped
            || arguments
                .as_ref()
                .and_then(|args| args.get("context_id"))
                .and_then(Value::as_str)
                != Some(binding.id.as_str())
        {
            return Err(stale_context_error());
        }
        match tool_name {
            TOOL_BROWSER_PREPARE => {
                let request: BrowserPrepareRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Prepare {
                        context_id: request.context_id,
                        process_id: request.process_id,
                        window_id: request.window_id,
                        allow_launch: request.allow_launch,
                        profile_mode: request.profile_mode,
                        profile_name: request.profile_name,
                    },
                    public_target_ref: None,
                    public_tab_ref: None,
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_BIND => {
                let request: BrowserBindRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Bind {
                        context_id: request.context_id,
                        process_id: request.process_id,
                        window_id: request.window_id,
                    },
                    public_target_ref: None,
                    public_tab_ref: None,
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_INSPECT => {
                let request: BrowserInspectRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, backend_scope_ref, backend_continuation) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    let backend_scope_ref = request
                        .scope_ref
                        .as_deref()
                        .map(|scope_ref| {
                            state
                                .browser_refs
                                .resolve_scope_ref(
                                    &binding,
                                    &request.target_ref,
                                    &request.tab_ref,
                                    scope_ref,
                                )
                                .map(|resolved| resolved.backend_ref)
                                .map_err(browser_ref_error_to_mcp)
                        })
                        .transpose()?;
                    let backend_continuation = request
                        .continuation_ref
                        .as_deref()
                        .map(|continuation_ref| {
                            state
                                .browser_refs
                                .resolve_continuation(
                                    &binding,
                                    &request.target_ref,
                                    &request.tab_ref,
                                    continuation_ref,
                                )
                                .map_err(browser_ref_error_to_mcp)
                        })
                        .transpose()?;
                    (resolved, backend_scope_ref, backend_continuation)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Inspect {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        backend_scope_ref,
                        query: request.query,
                        backend_continuation,
                        include_screenshot: request.include_screenshot,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_NAVIGATE => {
                let request: BrowserNavigateRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let resolved = state
                    .browser_refs
                    .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                    .map_err(browser_ref_error_to_mcp)?;
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Navigate {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        url: request.url,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_CLICK => {
                let request: BrowserClickRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, target) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    let target = match &request.target {
                        BrowserClickTarget::Element { element_ref } => {
                            let element = state
                                .browser_refs
                                .resolve_action(
                                    &binding,
                                    &request.target_ref,
                                    &request.tab_ref,
                                    element_ref,
                                    BrowserAction::Click,
                                )
                                .map_err(browser_ref_error_to_mcp)?;
                            BrowserBackendClickTarget::Element {
                                backend_element_ref: element.backend_ref,
                            }
                        }
                        BrowserClickTarget::ViewportCss { x, y } => {
                            BrowserBackendClickTarget::ViewportCss { x: *x, y: *y }
                        }
                    };
                    (resolved, target)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Click {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        target,
                        input_route: request.input_route,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_TYPE => {
                let request: BrowserTypeRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, element) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    let element = state
                        .browser_refs
                        .resolve_action(
                            &binding,
                            &request.target_ref,
                            &request.tab_ref,
                            &request.element_ref,
                            BrowserAction::Type,
                        )
                        .map_err(browser_ref_error_to_mcp)?;
                    (resolved, element)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Type {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        backend_element_ref: element.backend_ref,
                        text: request.text,
                        mode: request.mode,
                        replace: request.replace,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_DIALOG => {
                let request: BrowserDialogRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, backend_dialog_id) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    let backend_dialog_id = request
                        .dialog_ref
                        .as_deref()
                        .map(|dialog_ref| {
                            state
                                .browser_refs
                                .resolve_dialog(
                                    &binding,
                                    &request.target_ref,
                                    &request.tab_ref,
                                    dialog_ref,
                                )
                                .map(|resolved| resolved.backend_ref)
                                .map_err(browser_ref_error_to_mcp)
                        })
                        .transpose()?;
                    (resolved, backend_dialog_id)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Dialog {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        backend_dialog_id,
                        action: request.action,
                        prompt_text: request.prompt_text,
                        delivery: request.delivery,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_POINTER => {
                let request: BrowserPointerRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, element, destination) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    let allowed: &[BrowserAction] =
                        if request.action == BrowserPointerAction::Scroll {
                            &[BrowserAction::Scroll, BrowserAction::Pointer]
                        } else {
                            &[BrowserAction::Pointer]
                        };
                    let element = state
                        .browser_refs
                        .resolve_any_action(
                            &binding,
                            &request.target_ref,
                            &request.tab_ref,
                            &request.element_ref,
                            allowed,
                        )
                        .map_err(browser_ref_error_to_mcp)?;
                    let destination = request
                        .destination_ref
                        .as_deref()
                        .map(|destination_ref| {
                            state
                                .browser_refs
                                .resolve_action(
                                    &binding,
                                    &request.target_ref,
                                    &request.tab_ref,
                                    destination_ref,
                                    BrowserAction::Pointer,
                                )
                                .map(|resolved| resolved.backend_ref)
                                .map_err(browser_ref_error_to_mcp)
                        })
                        .transpose()?;
                    (resolved, element, destination)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Pointer {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        backend_element_ref: element.backend_ref,
                        action: request.action,
                        backend_destination_ref: destination,
                        delta_x: request.delta_x,
                        delta_y: request.delta_y,
                        input_route: request.input_route,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            TOOL_BROWSER_UPLOAD_FILE => {
                let request: BrowserUploadRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, element, staged_files) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    let element = state
                        .browser_refs
                        .resolve_action(
                            &binding,
                            &request.target_ref,
                            &request.tab_ref,
                            &request.element_ref,
                            BrowserAction::Upload,
                        )
                        .map_err(browser_ref_error_to_mcp)?;
                    let handles = state
                        .refs
                        .resolve_many(&request.file_refs, &binding, ScopedRefKind::UploadFile)
                        .map_err(scoped_ref_error_to_mcp)?;
                    let files = handles
                        .into_iter()
                        .map(|backend_file_handle| BrowserStagedUploadFile {
                            backend_file_handle,
                        })
                        .collect();
                    (resolved, element, files)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Upload {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        backend_element_ref: element.backend_ref,
                        staged_files,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: request.file_refs,
                })
            }
            TOOL_BROWSER_DOWNLOAD => {
                let request: BrowserDownloadRequest = parse_arguments(arguments)?;
                request.validate().map_err(browser_contract_error_to_mcp)?;
                let (resolved, element) = {
                    let resolved = state
                        .browser_refs
                        .resolve_target_tab(&binding, &request.target_ref, &request.tab_ref)
                        .map_err(browser_ref_error_to_mcp)?;
                    // Cua's current download primitive activates an exact clickable ref and
                    // independently proves that a download begins/completes. It does not mint
                    // a separate semantic "download" action in snapshots.
                    let element = state
                        .browser_refs
                        .resolve_action(
                            &binding,
                            &request.target_ref,
                            &request.tab_ref,
                            &request.element_ref,
                            BrowserAction::Click,
                        )
                        .map_err(browser_ref_error_to_mcp)?;
                    (resolved, element)
                };
                Ok(PreparedBrowserCall {
                    binding,
                    command: BrowserBackendCommand::Download {
                        context_id: request.context_id,
                        backend_target_id: resolved.backend_target,
                        backend_tab_id: resolved.backend_tab,
                        backend_element_ref: element.backend_ref,
                        destination_name: request.destination_name,
                        max_bytes: request.max_bytes,
                        overwrite: request.overwrite,
                    },
                    public_target_ref: Some(request.target_ref),
                    public_tab_ref: Some(request.tab_ref),
                    upload_refs: Vec::new(),
                })
            }
            _ => Err(McpError::invalid_params("Unknown V2 browser tool", None)),
        }
    }

    async fn call_browser_stage_upload(
        &self,
        principal: &AuthenticatedClientPrincipal,
        arguments: Option<JsonObject>,
        operation: NorthboundOperationCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let request: BrowserStageUploadRequest = match parse_arguments(arguments) {
            Ok(request) => request,
            Err(error) => return Err(error),
        };
        let expected_bytes = match request.validate() {
            Ok(bytes) => bytes,
            Err(error) => return Err(browser_contract_error_to_mcp(error)),
        };
        let binding = match self
            .validate_browser_interaction_context(principal, &request.context_id)
            .await
        {
            Ok(binding) => binding,
            Err(error) => return Err(error),
        };
        let public_operation_id = operation.operation_id.clone();
        let command = DeviceCommand::StageBrowserUploadFile {
            context_id: request.context_id,
            file_name: request.file_name,
            data_base64: BrowserUploadPayload::after_contract_validation(request.data_base64),
            expected_bytes: expected_bytes as u64,
        };
        let authorized = self.authorize_final_command(principal, command, None)?;
        let execution = self
            .execute_command(principal, authorized, Some(&binding), operation, context)
            .await;
        let result = match execution {
            Ok(result) => result,
            Err(error) => {
                return Ok(execution_error_response(mcp_error_with_operation_id(
                    error,
                    &public_operation_id,
                )));
            }
        };
        let DeviceResult::BrowserUploadStaged {
            backend_file_handle,
            bytes,
        } = result
        else {
            return Err(McpError::internal_error(
                "Browser upload staging result mismatch",
                None,
            ));
        };
        if bytes != expected_bytes as u64 {
            return Err(McpError::internal_error(
                "Browser upload staging byte count mismatch",
                None,
            ));
        }
        let file_ref = self
            .with_live_interactions(|state, generation, capabilities, now_ms| {
                let live = state.validate_expected_binding(
                    principal,
                    &binding,
                    self.hub.device_id(),
                    generation,
                    capabilities.revision,
                    now_ms,
                )?;
                state
                    .refs
                    .mint(&live, ScopedRefKind::UploadFile, &backend_file_handle)
                    .map_err(scoped_ref_mint_error_to_mcp)
            })
            .await
            .map_err(|error| mcp_error_with_operation_id(error, &public_operation_id))?;
        browser_json_response(
            serde_json::to_value(BrowserStagedUploadResult { file_ref, bytes }).map_err(|_| {
                McpError::internal_error("Browser upload staging response failed", None)
            })?,
        )
    }

    async fn call_browser_tool(
        &self,
        principal: &AuthenticatedClientPrincipal,
        tool_name: &str,
        arguments: Option<JsonObject>,
        operation: NorthboundOperationCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let prepared = match self
            .prepare_browser_call(principal, tool_name, arguments.clone())
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => return Err(error),
        };
        let command = DeviceCommand::Browser {
            command: prepared.command.clone(),
        };
        let mut authorized = self.authorize_final_command(principal, command, None)?;
        authorized.browser_proof = Some(BrowserInboxProof {
            tool_name: tool_name.to_owned(),
            arguments,
        });
        let public_operation_id = operation.operation_id.clone();
        let result = match self
            .execute_command(
                principal,
                authorized,
                Some(&prepared.binding),
                operation,
                context,
            )
            .await
        {
            Ok(result) => result,
            Err(error) => {
                return Ok(execution_error_response(mcp_error_with_operation_id(
                    error,
                    &public_operation_id,
                )));
            }
        };
        // Only reference-bearing observations need a current context to
        // publish refs. Completed mutations retain their evidence even if a
        // concurrent close invalidated their context before the response.
        let publishes_refs = matches!(
            &result,
            DeviceResult::Browser {
                result: BrowserBackendResult::Bound { .. }
                    | BrowserBackendResult::Snapshot { .. }
                    | BrowserBackendResult::DialogObserved { .. }
                    | BrowserBackendResult::DownloadCompleted { .. },
            }
        );
        let response = if publishes_refs {
            self.with_live_interactions(|state, generation, capabilities, now_ms| {
                state.validate_expected_binding(
                    principal,
                    &prepared.binding,
                    self.hub.device_id(),
                    generation,
                    capabilities.revision,
                    now_ms,
                )?;
                state.require_browser_publication(&prepared, &result, &public_operation_id)?;
                Self::publicize_browser_result(state, prepared, result)
            })
            .await
        } else {
            let mut state = self.interactions.lock().await;
            Self::publicize_browser_result(&mut state, prepared, result)
        };
        response.map_err(|error| mcp_error_with_operation_id(error, &public_operation_id))
    }

    fn publicize_browser_result(
        state: &mut NorthboundInteractionState,
        prepared: PreparedBrowserCall,
        result: DeviceResult,
    ) -> Result<CallToolResponse, McpError> {
        let DeviceResult::Browser { result } = result else {
            return Err(McpError::internal_error(
                "Browser result did not match the requested semantic",
                None,
            ));
        };
        if !result.matches_command(&prepared.command) {
            return Err(McpError::internal_error(
                "Browser result did not match the requested semantic",
                None,
            ));
        }
        match (result, &prepared.command) {
            (
                BrowserBackendResult::Prepared {
                    prepared,
                    prepared_process_id,
                    side_effect_count,
                },
                BrowserBackendCommand::Prepare { .. },
            ) => browser_json_response(json!({
                "type": "browser_prepared",
                "prepared": prepared,
                "prepared_process_id": prepared_process_id,
                "side_effect_count": side_effect_count,
            })),
            (
                BrowserBackendResult::Bound {
                    backend_target_id,
                    process_id,
                    window_id,
                    tabs,
                },
                BrowserBackendCommand::Bind {
                    process_id: expected_pid,
                    window_id: expected_window,
                    ..
                },
            ) => {
                let mut unique_tabs = HashSet::with_capacity(tabs.len());
                if process_id != *expected_pid
                    || window_id != *expected_window
                    || tabs
                        .iter()
                        .any(|tab| !unique_tabs.insert(tab.backend_tab_id.as_str()))
                {
                    return Err(McpError::internal_error(
                        "Browser binding result violated exact target contract",
                        None,
                    ));
                }
                let mut minted = Vec::with_capacity(tabs.len() + 1);
                let target_ref = match state
                    .browser_refs
                    .mint_target(&prepared.binding, &backend_target_id)
                {
                    Ok(reference) => {
                        minted.push(reference.clone());
                        reference
                    }
                    Err(error) => return Err(browser_ref_mint_error_to_mcp(error)),
                };
                let mut public_tabs = Vec::with_capacity(tabs.len());
                for tab in tabs {
                    match state.browser_refs.mint_tab(
                        &prepared.binding,
                        &target_ref,
                        &tab.backend_tab_id,
                    ) {
                        Ok(tab_ref) => {
                            minted.push(tab_ref.clone());
                            public_tabs.push(BrowserTabSummary {
                                tab_ref,
                                title: tab.title,
                                url: tab.url,
                                active: tab.active,
                            });
                        }
                        Err(error) => {
                            state.browser_refs.discard_refs(&minted);
                            return Err(browser_ref_mint_error_to_mcp(error));
                        }
                    }
                }
                browser_json_response(
                    serde_json::to_value(BrowserBindingResult {
                        target_ref,
                        process_id,
                        window_id,
                        exact: true,
                        mutation_allowed: true,
                        tabs: public_tabs,
                    })
                    .map_err(|_| {
                        McpError::internal_error("Browser binding serialization failed", None)
                    })?,
                )
            }
            (
                BrowserBackendResult::Snapshot {
                    backend_snapshot_id,
                    outline,
                    action_refs,
                    content_refs,
                    complete,
                    omitted,
                    backend_continuation,
                    screenshot,
                },
                BrowserBackendCommand::Inspect { .. },
            ) => {
                let target_ref = prepared
                    .public_target_ref
                    .as_deref()
                    .ok_or_else(browser_public_ref_internal_error)?;
                let tab_ref = prepared
                    .public_tab_ref
                    .as_deref()
                    .ok_or_else(browser_public_ref_internal_error)?;
                let mut minted = Vec::with_capacity(action_refs.len() + content_refs.len() + 2);
                let snapshot_ref = state
                    .browser_refs
                    .begin_snapshot(&prepared.binding, target_ref, tab_ref, &backend_snapshot_id)
                    .map_err(browser_ref_mint_error_to_mcp)?;
                minted.push(snapshot_ref.clone());
                let mut public_actions = Vec::with_capacity(action_refs.len());
                for reference in action_refs {
                    let public_ref = match state.browser_refs.mint_action_element(
                        &prepared.binding,
                        target_ref,
                        tab_ref,
                        &snapshot_ref,
                        &reference.backend_ref,
                        &reference.actions,
                    ) {
                        Ok(reference) => reference,
                        Err(error) => {
                            state.browser_refs.discard_refs(&minted);
                            return Err(browser_ref_mint_error_to_mcp(error));
                        }
                    };
                    minted.push(public_ref.clone());
                    public_actions.push(publicize_browser_semantic_ref(reference, public_ref));
                }
                let mut public_content = Vec::with_capacity(content_refs.len());
                for reference in content_refs {
                    let public_ref = match state.browser_refs.mint_content_element(
                        &prepared.binding,
                        target_ref,
                        tab_ref,
                        &snapshot_ref,
                        &reference.backend_ref,
                    ) {
                        Ok(reference) => reference,
                        Err(error) => {
                            state.browser_refs.discard_refs(&minted);
                            return Err(browser_ref_mint_error_to_mcp(error));
                        }
                    };
                    minted.push(public_ref.clone());
                    public_content.push(publicize_browser_semantic_ref(reference, public_ref));
                }
                let continuation_ref = if let Some(backend_continuation) = backend_continuation {
                    match state.browser_refs.mint_continuation(
                        &prepared.binding,
                        target_ref,
                        tab_ref,
                        &snapshot_ref,
                        &backend_continuation,
                    ) {
                        Ok(reference) => {
                            minted.push(reference.clone());
                            Some(reference)
                        }
                        Err(error) => {
                            state.browser_refs.discard_refs(&minted);
                            return Err(browser_ref_mint_error_to_mcp(error));
                        }
                    }
                } else {
                    None
                };
                let snapshot = BrowserSnapshotResult {
                    snapshot_ref,
                    outline,
                    action_refs: public_actions,
                    content_refs: public_content,
                    complete,
                    omitted,
                    continuation_ref,
                    // The image is emitted as an MCP image block below; the
                    // metadata field has always been null on this path.
                    screenshot_base64: None,
                    screenshot_width: screenshot.as_ref().map(|image| image.width_pixels),
                    screenshot_height: screenshot.as_ref().map(|image| image.height_pixels),
                    viewport_css_width: screenshot.as_ref().map(|image| image.viewport_css_width),
                    viewport_css_height: screenshot.as_ref().map(|image| image.viewport_css_height),
                };
                let value = serde_json::to_value(snapshot).map_err(|_| {
                    McpError::internal_error("Browser snapshot serialization failed", None)
                })?;
                if let Some(image) = screenshot {
                    let mut metadata = value;
                    if let Some(object) = metadata.as_object_mut() {
                        object.insert("screenshot_mime_type".into(), json!(image.mime_type));
                        object.insert(
                            "pixel_to_css_scale_x_millionths".into(),
                            json!(image.pixel_to_css_scale_x_millionths),
                        );
                        object.insert(
                            "pixel_to_css_scale_y_millionths".into(),
                            json!(image.pixel_to_css_scale_y_millionths),
                        );
                    }
                    Ok(CallToolResult::success(vec![
                        ContentBlock::image(image.data_base64, "image/png"),
                        ContentBlock::text(metadata.to_string()),
                    ])
                    .into())
                } else {
                    browser_json_response(value)
                }
            }
            (BrowserBackendResult::NavigationCompleted, BrowserBackendCommand::Navigate { .. }) => {
                browser_json_response(json!({
                    "type": "browser_navigation_completed",
                    "completed": true,
                    "fresh_snapshot_required": true,
                }))
            }
            (
                BrowserBackendResult::ClickCompleted { effect },
                BrowserBackendCommand::Click { .. },
            ) => browser_json_response(json!({
                "type": "browser_click_completed",
                "completed": true,
                "effect": effect,
                "verification_required": true,
            })),
            (BrowserBackendResult::TypeCompleted, BrowserBackendCommand::Type { .. }) => {
                browser_json_response(json!({
                    "type": "browser_type_completed",
                    "completed": true,
                    "verification_required": true,
                }))
            }
            (
                BrowserBackendResult::DialogObserved {
                    present,
                    backend_dialog_id,
                    kind,
                },
                BrowserBackendCommand::Dialog {
                    action: BrowserDialogAction::Inspect,
                    ..
                },
            ) => {
                let target_ref = prepared
                    .public_target_ref
                    .as_deref()
                    .ok_or_else(browser_public_ref_internal_error)?;
                let tab_ref = prepared
                    .public_tab_ref
                    .as_deref()
                    .ok_or_else(browser_public_ref_internal_error)?;
                let dialog_ref = if present {
                    let backend_dialog_id = backend_dialog_id.as_deref().ok_or_else(|| {
                        McpError::internal_error("Browser dialog identity was missing", None)
                    })?;
                    Some(
                        state
                            .browser_refs
                            .mint_dialog(&prepared.binding, target_ref, tab_ref, backend_dialog_id)
                            .map_err(browser_ref_mint_error_to_mcp)?,
                    )
                } else {
                    None
                };
                browser_json_response(
                    serde_json::to_value(BrowserDialogResult {
                        present,
                        dialog_ref,
                        kind,
                    })
                    .map_err(|_| {
                        McpError::internal_error("Browser dialog serialization failed", None)
                    })?,
                )
            }
            (
                BrowserBackendResult::DialogCompleted,
                BrowserBackendCommand::Dialog {
                    action: BrowserDialogAction::Accept | BrowserDialogAction::Dismiss,
                    ..
                },
            ) => browser_json_response(json!({
                "type": "browser_dialog_completed",
                "completed": true,
            })),
            (BrowserBackendResult::PointerCompleted, BrowserBackendCommand::Pointer { .. }) => {
                browser_json_response(json!({
                    "type": "browser_pointer_completed",
                    "completed": true,
                    "verification_required": true,
                }))
            }
            (
                BrowserBackendResult::UploadAssigned { file_count },
                BrowserBackendCommand::Upload { .. },
            ) => browser_json_response(json!({
                "type": "browser_upload_completed",
                "completed": true,
                "file_count": file_count,
                "verification_required": true,
            })),
            (
                BrowserBackendResult::DownloadCompleted {
                    backend_download_handle,
                    destination_name,
                    bytes_written,
                    data_base64,
                },
                BrowserBackendCommand::Download {
                    destination_name: requested_name,
                    max_bytes,
                    ..
                },
            ) => {
                // Reject out-of-contract metadata and oversized encoded
                // data before allocating a decoded copy.
                let invalid_download = || {
                    McpError::internal_error(
                        "Browser download result violated the bounded contract",
                        None,
                    )
                };
                if destination_name != *requested_name
                    || bytes_written > *max_bytes
                    || bytes_written > MAX_BROWSER_DOWNLOAD_BYTES
                    || data_base64.len() > MAX_BROWSER_DOWNLOAD_BASE64_BYTES
                {
                    return Err(invalid_download());
                }
                let decoded_bytes = STANDARD
                    .decode(data_base64.as_bytes())
                    .map_err(|_| invalid_download())?;
                if u64::try_from(decoded_bytes.len()).ok() != Some(bytes_written) {
                    return Err(invalid_download());
                }
                drop(decoded_bytes);
                let download_ref = state
                    .refs
                    .mint(
                        &prepared.binding,
                        ScopedRefKind::DownloadFile,
                        &backend_download_handle,
                    )
                    .map_err(scoped_ref_mint_error_to_mcp)?;
                browser_json_response(
                    serde_json::to_value(BrowserDownloadResult {
                        download_ref,
                        destination_name,
                        bytes_written,
                        data_base64,
                    })
                    .map_err(|_| {
                        McpError::internal_error("Browser download serialization failed", None)
                    })?,
                )
            }
            _ => Err(McpError::internal_error(
                "Browser result did not match the requested semantic",
                None,
            )),
        }
    }

    async fn tools_for(&self, principal: &AuthenticatedClientPrincipal) -> Vec<Tool> {
        let capabilities = self.hub.current_capabilities().await;
        let context_access = self.context_access_allowed(principal, capabilities.as_ref());
        all_tools()
            .into_iter()
            .filter(|tool| match tool.name.as_ref() {
                TOOL_OPEN_INTERACTION_CONTEXT | TOOL_CLOSE_INTERACTION_CONTEXT => context_access,
                TOOL_GET_OPERATION => self.recovery_access_allowed(principal),
                TOOL_CUMG_STATUS => {
                    self.status_provider.is_some() && self.status_access_allowed(principal)
                }
                name => tool_capability(name).is_some_and(|capability| {
                    self.authorizer
                        .authorize_device_capability(principal, self.hub.device_id(), capability)
                        .is_ok()
                        && capability_is_live(capabilities.as_ref(), capability)
                }),
            })
            .collect()
    }

    fn recovery_access_allowed(&self, principal: &AuthenticatedClientPrincipal) -> bool {
        all_tools()
            .into_iter()
            .filter_map(|tool| tool_capability(tool.name.as_ref()))
            .filter(|capability| capability_supports_operation_recovery(*capability))
            .any(|capability| {
                self.authorizer
                    .authorize_device_capability(principal, self.hub.device_id(), capability)
                    .is_ok()
            })
    }

    fn status_access_allowed(&self, principal: &AuthenticatedClientPrincipal) -> bool {
        all_tools()
            .into_iter()
            .filter_map(|tool| tool_capability(tool.name.as_ref()))
            .any(|capability| {
                self.authorizer
                    .authorize_device_capability(principal, self.hub.device_id(), capability)
                    .is_ok()
            })
    }

    async fn cumg_status(
        &self,
        principal: &AuthenticatedClientPrincipal,
    ) -> Result<CallToolResponse, McpError> {
        if !self.status_access_allowed(principal) {
            return Err(capability_not_authorized_error());
        }
        let provider = self.status_provider.as_ref().ok_or_else(|| {
            McpError::invalid_request(
                "CUMG status is unavailable",
                Some(json!({"code": "status_unavailable"})),
            )
        })?;
        let mut report = provider.status().await.map_err(|_| {
            McpError::internal_error(
                "CUMG status collection failed",
                Some(json!({"code": "status_unavailable"})),
            )
        })?;
        let capabilities = self.hub.current_capabilities().await;
        let live = GatewayLiveStatus {
            agent_connected: self.hub.is_online().await,
            capabilities: capabilities.map(|advertisement| advertisement.supported),
            quarantine_present: self.hub.desktop_quarantine().await.is_some(),
        };
        apply_gateway_live_status(&mut report, &live);
        report.runtime.audit_key_live = crate::v2_operator_status::AuditKeyLiveStatus::from_secret(
            self.request_fingerprint_secret.as_deref(),
        );
        let payload = serde_json::to_value(report)
            .map_err(|_| McpError::internal_error("CUMG status serialization failed", None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(payload.to_string())]).into())
    }

    async fn get_operation(
        &self,
        principal: &AuthenticatedClientPrincipal,
        operation_id: &str,
    ) -> Result<CallToolResponse, McpError> {
        validate_operation_id(operation_id)?;
        let recovery = self
            .hub
            .operation_recovery_as(OperationOwner::from_principal(principal), operation_id)
            .await
            .map_err(operation_lookup_error_to_mcp)?;
        if !capability_supports_operation_recovery(recovery.capability) {
            return Err(operation_not_found_error());
        }
        self.authorize(principal, recovery.capability)?;

        let state = public_recovery_state(recovery.state, recovery.result.as_ref());
        let confirmed_not_executed = recovery.receipt.as_ref().is_some_and(|receipt| {
            matches!(
                receipt.evidence,
                ExecutionEvidence::HubEncodeFailedBeforeEnqueue
                    | ExecutionEvidence::HubOutboundClosedBeforeEnqueue
            )
        });
        let public_operation_id = recovery.operation.operation_id.clone();
        let mut payload = json!({
            "type": "operation_status",
            "operation_id": public_operation_id,
            "state": state,
            "capability": crate::v2_observability::capability_name(recovery.capability),
            "original_retry_safe": false,
        });
        if let Some(reason) = recovery.indeterminate_reason {
            payload["indeterminate_reason"] =
                json!(crate::v2_observability::indeterminate_reason_name(reason));
        }
        if state == "indeterminate" {
            add_indeterminate_guidance(&mut payload, "reconcile_indeterminate");
        } else if confirmed_not_executed {
            payload["resolution"] = json!("confirmed_not_executed");
            add_confirmed_not_executed_guidance(&mut payload);
        }
        if let Some(receipt) = recovery.receipt {
            payload["finalized_at_ms"] = json!(receipt.finalized_at_ms);
        }
        if let Some(result) = recovery.result {
            payload["result"] = recoverable_result_json(result);
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(payload.to_string())]).into())
    }

    fn request_fingerprint_for_command(
        &self,
        command: &DeviceCommand,
    ) -> Result<Option<OperationRequestFingerprint>, McpError> {
        let Some(secret) = self.request_fingerprint_secret.as_deref() else {
            return Ok(None);
        };
        if secret.len() < 32 {
            return Err(McpError::internal_error(
                "Request fingerprint secret is invalid",
                None,
            ));
        }
        let fingerprint = match command {
            DeviceCommand::ExecuteProcess { request } => {
                fingerprint_process_request(secret, request)
            }
            DeviceCommand::Shell { request } => fingerprint_shell_request(secret, request),
            DeviceCommand::PointerClick { .. } | DeviceCommand::PointerClickAdvanced { .. } => {
                fingerprint_pointer_click_request(secret, command)
            }
            _ => return Ok(None),
        }
        .map_err(|_| McpError::internal_error("Request fingerprinting failed", None))?;
        Ok(Some(fingerprint))
    }

    fn evidence_envelope_for_command(
        &self,
        command: &DeviceCommand,
    ) -> Result<Option<OperationEvidenceEnvelope>, McpError> {
        let secret = self.request_fingerprint_secret.as_deref();
        if secret.is_some_and(|secret| secret.len() < 32) {
            return Err(McpError::internal_error(
                "Request fingerprint secret is invalid",
                None,
            ));
        }
        text_input_evidence_envelope(secret, command)
            .map_err(|_| McpError::internal_error("Operation evidence construction failed", None))
    }

    async fn handoff_admission(
        &self,
        principal: &AuthenticatedClientPrincipal,
        command: &DeviceCommand,
        interaction_binding: Option<&InteractionContextBinding>,
    ) -> Result<Option<HandoffAdmission>, McpError> {
        let Some(coordinator) = self.handoff_coordinator.as_ref() else {
            return Ok(None);
        };
        if !coordinator.protects_agent_command(command) {
            return Ok(None);
        }
        let prepared = if let Some(binding) = interaction_binding {
            self.with_live_interactions(|state, generation, capabilities, now_ms| {
                if generation != binding.device_generation
                    || capabilities.revision != binding.capability_revision
                {
                    return Err(stale_context_error());
                }
                state.validate_inbox_binding(principal, binding, now_ms)?;
                Ok(coordinator.prepare_admission(
                    principal,
                    self.hub.device_id(),
                    generation,
                    capabilities.revision,
                    command,
                    handoff_context_valid_for(binding),
                ))
            })
            .await?
        } else {
            let (generation, capabilities) = self
                .hub
                .current_session_binding()
                .await
                .ok_or_else(|| McpError::invalid_request("Agent is offline", None))?;
            coordinator.prepare_admission(
                principal,
                self.hub.device_id(),
                generation,
                capabilities.revision,
                command,
                None,
            )
        };
        let Some(prepared) = prepared else {
            return Ok(None);
        };
        let admission =
            coordinator
                .resolve_admission(prepared)
                .await
                .map_err(|error| match error {
                    HandoffCoordinatorError::AuthoritySuspended => McpError::invalid_request(
                        "Agent authority is suspended by an active operator handoff",
                        None,
                    ),
                    _ => {
                        McpError::invalid_request("Operator handoff coordinator unavailable", None)
                    }
                })?;
        if let Some(binding) = interaction_binding {
            // The asynchronous provider decision cannot recreate an observed
            // or admitted selection after close, expiry, or generation change.
            self.with_live_interactions(|state, generation, capabilities, now_ms| {
                if generation != binding.device_generation
                    || capabilities.revision != binding.capability_revision
                {
                    return Err(stale_context_error());
                }
                state.validate_inbox_binding(principal, binding, now_ms)?;
                coordinator
                    .publish_admitted_selection(&admission, handoff_context_valid_for(binding));
                Ok(())
            })
            .await?;
        } else {
            // No contextual window exists on this path.
            debug_assert!(admission.binding.surface.is_none());
        }
        Ok(Some(admission))
    }

    /// Opt-in, bounded one-action/one-observation composition. No exclusive
    /// workflow lane, implicit focus, generic batching, or automatic replay.
    async fn action_with_post_verification(
        &self,
        principal: &AuthenticatedClientPrincipal,
        action: AuthorizedSemanticCommand,
        binding: Option<&InteractionContextBinding>,
        post: PostVerifyArgs,
        operation: NorthboundOperationCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let binding = binding
            .filter(|binding| binding.scope == InteractionScope::WindowScoped)
            .ok_or_else(|| {
                semantic_refusal_params_error(
                    "post_verify requires a window-scoped interaction context",
                    "window_scope_context_required",
                )
            })?;
        let verify = post.into_command(&action.command)?;
        // Preflight both permissions and semantic constraints before any
        // mutation. Recheck the live binding and capability at each phase.
        self.authorize_final_command(principal, verify.clone(), None)?;
        self.validate_post_verify_binding(principal, binding)
            .await?;
        let action_id = operation.operation_id.clone();
        let action_result = match self
            .execute_command(principal, action, Some(binding), operation, context)
            .await
        {
            Ok(
                result @ (DeviceResult::PointerClickCompleted | DeviceResult::TypeTextCompleted),
            ) => result,
            Ok(_) => {
                return Err(mcp_error_with_operation_id(
                    McpError::internal_error("Action result mismatch", None),
                    &action_id,
                ));
            }
            Err(error) => {
                return Ok(execution_error_response(mcp_error_with_operation_id(
                    error, &action_id,
                )));
            }
        };

        // A completed action stays completed even if observation is denied,
        // interrupted, unsatisfied or unavailable. Never repeat the action.
        let mut response = json!({
            "type": "action_with_post_verification",
            "operation_id": action_id,
            "action": action_result,
            "action_completed": true,
            "verified": false,
            "retry_safe": false,
        });
        let mut verification_id = None;
        let observed = async {
            if context.ct.is_cancelled() {
                return Err(operation_cancelled_error());
            }
            let live = self
                .validate_post_verify_binding(principal, binding)
                .await?;
            let authorized = self.authorize_final_command(principal, verify.clone(), None)?;
            let id = self.hub.new_operation_id();
            verification_id = Some(id.clone());
            log_northbound_operation_requested(
                &id,
                self.hub.device_id(),
                DeviceCapability::VerifyUiState,
                context.client_info(),
            );
            let result = self
                .execute_command(
                    principal,
                    authorized,
                    Some(&live),
                    NorthboundOperationCall {
                        operation_id: id,
                        audit: OperationAuditMetadata::empty(),
                    },
                    context,
                )
                .await?;
            self.validate_post_verify_binding(principal, &live).await?;
            Ok::<_, McpError>(result)
        }
        .await;
        response["verification_operation_id"] = json!(verification_id);
        response["verification_attempted"] = json!(verification_id.is_some());
        match observed {
            Ok(result) => {
                let (verified, verification) = post_verification_result(&verify, result);
                response["verified"] = json!(verified);
                response["verification"] = verification;
            }
            Err(error) => {
                response["verification"] = json!({
                    "status": "unavailable",
                    "error": execution_error_payload(error),
                });
            }
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(response.to_string())]).into())
    }

    async fn validate_post_verify_binding(
        &self,
        principal: &AuthenticatedClientPrincipal,
        expected: &InteractionContextBinding,
    ) -> Result<InteractionContextBinding, McpError> {
        self.with_live_interactions(|state, generation, capabilities, now_ms| {
            if !capabilities.supports(DeviceCapability::VerifyUiState) {
                return Err(semantic_refusal_error(
                    "UI verification capability is unavailable",
                    "capability_unavailable",
                ));
            }
            state.validate_expected_binding(
                principal,
                expected,
                self.hub.device_id(),
                generation,
                capabilities.revision,
                now_ms,
            )
        })
        .await
    }

    async fn execute_command(
        &self,
        principal: &AuthenticatedClientPrincipal,
        authorized: AuthorizedSemanticCommand,
        interaction_binding: Option<&InteractionContextBinding>,
        operation: NorthboundOperationCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<DeviceResult, McpError> {
        let _latency = crate::v2_observability::StageTimer::start(
            crate::v2_observability::LatencyStage::NorthboundExecution,
        );
        let AuthorizedSemanticCommand {
            mut command,
            native_ref,
            browser_proof,
            recovery_target,
            semantic_constraint,
        } = authorized;
        let verification_contract = command.ui_verification_contract();
        let handoff = self
            .handoff_admission(principal, &command, interaction_binding)
            .await?;
        let request_fingerprint = self.request_fingerprint_for_command(&command)?;
        let evidence_envelope = self.evidence_envelope_for_command(&command)?;
        let NorthboundOperationCall {
            operation_id,
            audit,
        } = operation;
        let owner = OperationOwner::from_principal(principal);
        let metadata = OperationAdmissionMetadata {
            audit,
            request_fingerprint,
            evidence_envelope,
            recovery_target,
            semantic_constraint,
        };
        if let (Some(binding), Some(admission)) = (interaction_binding, handoff.as_ref())
            && (binding.device_generation != admission.binding.generation
                || binding.capability_revision != admission.binding.capability_revision)
        {
            return Err(semantic_refusal_error(
                "Interaction context changed before dispatch",
                "interaction_context_stale",
            ));
        }
        if context.ct.is_cancelled() {
            return Err(operation_cancelled_error());
        }
        let retire_ui = command.retires_device_ui_observations();
        let pending = if interaction_binding.is_some() || retire_ui {
            let mut state = self.interactions.lock().await;
            state.sync_observation_epoch(self.hub.observation_epoch());
            if let Some(binding) = interaction_binding {
                let now_ms = unix_time_ms()
                    .map_err(|_| McpError::internal_error("System clock unavailable", None))?;
                state.validate_inbox_binding(principal, binding, now_ms)?;
                match (
                    native_ref.as_ref(),
                    command_scoped_ui_element_ref_mut(&mut command),
                ) {
                    (Some(proof), Some((target, resolved))) if target == proof.target => {
                        state.check_native_ref(binding, proof, resolved)?;
                    }
                    (None, None) => {}
                    _ => return Err(stale_native_ref_error()),
                }
            } else if native_ref.is_some()
                || browser_proof.is_some()
                || command.interaction_context_id().is_some()
            {
                return Err(stale_context_error());
            }
            let browser = match (browser_proof, &command) {
                (Some(proof), DeviceCommand::Browser { command: finalized }) => {
                    let prepared = Self::resolve_browser_call(
                        &state,
                        interaction_binding.ok_or_else(stale_context_error)?.clone(),
                        &proof.tool_name,
                        proof.arguments,
                    )?;
                    if &prepared.command != finalized {
                        return Err(browser_ref_error_to_mcp(BrowserRefError::UnknownRef));
                    }
                    Some(prepared)
                }
                (None, DeviceCommand::Browser { .. }) | (Some(_), _) => {
                    return Err(browser_public_ref_internal_error());
                }
                (None, _) => None,
            };
            if context.ct.is_cancelled() {
                return Err(operation_cancelled_error());
            }
            let inspection = matches!(command, DeviceCommand::InspectWindowContextual { .. });
            let expansion = matches!(command, DeviceCommand::ExpandInteractionScope { .. });
            // Invalidate before the expansion can enter the Hub inbox.
            // A rejected expansion conservatively requires a fresh selection.
            if expansion
                && let (Some(binding), Some(coordinator)) =
                    (interaction_binding, self.handoff_coordinator.as_ref())
            {
                coordinator.invalidate_context(binding.id.as_str());
            }
            let remote_handoff = handoff
                .as_ref()
                .filter(|admission| admission.verification_local_to_agent)
                .map(|admission| admission.binding.remote_authority());
            let expected_session = interaction_binding
                .map(|binding| (binding.device_generation, binding.capability_revision))
                .or_else(|| {
                    handoff.as_ref().map(|admission| {
                        (
                            admission.binding.generation,
                            admission.binding.capability_revision,
                        )
                    })
                });
            let pending = self
                .hub
                .try_start_guarded_command(
                    owner.clone(),
                    operation_id.clone(),
                    command,
                    metadata,
                    crate::v2_m1_hub::GuardedCommandFence {
                        session: expected_session,
                        observation_epoch: state.observation_epoch,
                        handoff: remote_handoff,
                    },
                )
                .await;
            if let Ok(accepted) = &pending {
                // Use the epoch captured at insertion, not a later load
                // which could hide another producer's intervening mutation.
                state.sync_observation_epoch(accepted.observation_epoch);
                if let Some(prepared) = browser {
                    state.record_browser_inbox(prepared, &operation_id);
                }
                if let Some(binding) = interaction_binding {
                    if inspection {
                        state.record_native_inspection(&binding.id, &operation_id);
                    }
                    if expansion {
                        // Lost response cannot reopen the old scope. Explicit
                        // close/reopen is required if expansion cannot settle.
                        state.expanding_scope.insert(binding.id.clone());
                        state.refs.invalidate_window_refs(&binding.id);
                        state.native_observations.remove(&binding.id);
                        state.browser_bindings.remove(&binding.id);
                        state.browser_refs.invalidate_context(binding.id.as_str());
                        state.delta_baselines.remove(&binding.id);
                    }
                }
            }
            pending
        } else if let Some(admission) = handoff.as_ref() {
            if admission.verification_local_to_agent {
                self.hub
                    .start_command_as_with_id_and_metadata_for_handoff(
                        owner.clone(),
                        operation_id.clone(),
                        command,
                        metadata,
                        admission.binding.remote_authority(),
                    )
                    .await
            } else {
                self.hub
                    .start_command_as_with_id_and_metadata_for_session(
                        owner.clone(),
                        operation_id.clone(),
                        command,
                        metadata,
                        (
                            admission.binding.generation,
                            admission.binding.capability_revision,
                        ),
                    )
                    .await
            }
        } else {
            self.hub
                .start_command_as_with_id_and_metadata(
                    owner.clone(),
                    operation_id.clone(),
                    command,
                    metadata,
                )
                .await
        }
        .map_err(hub_error_to_mcp)?;
        let mut wait = Box::pin(pending.wait());
        let mut result = tokio::select! {
            result = &mut wait => result.map(|result| result.result).map_err(hub_error_to_mcp),
            _ = context.ct.cancelled() => {
                let cancellation = self.hub.cancel_as(owner, operation_id).await;
                if let Err(error) = cancellation {
                    warn!(
                        event = "v2_northbound_cancel_failed",
                        outcome = "original_call_cancelled",
                        error_code = error.safe_error_code(),
                        "CUMG cancellation request failed; execution safety state remains authoritative"
                    );
                }
                Err(operation_cancelled_error())
            }
        }?;

        // A mixed-version Agent may return an older aggregate-only status.
        // Apply the same contract before Hub-side reporting or public projection.
        if let Some(contract) = verification_contract
            && !matches!(result, DeviceResult::Error { .. })
            && !contract.normalize(&mut result)
        {
            return Err(McpError::internal_error(
                "Verification result violates command contract",
                None,
            ));
        }

        if let Some(admission) = handoff
            && admission.verification.is_some()
            && !admission.verification_local_to_agent
        {
            self.handoff_coordinator
                .as_ref()
                .ok_or_else(|| McpError::internal_error("Handoff coordinator disappeared", None))?
                .report_verification(admission, &result, verification_contract)
                .await
                .map_err(|_| {
                    McpError::invalid_request(
                        "Operator handoff verification state unavailable",
                        None,
                    )
                })?;
        }
        Ok(result)
    }
}

impl ServerHandler for V2NorthboundMcp {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Owned(vec![ProtocolVersion::V_2026_07_28])
    }

    fn get_info(&self) -> ServerInfo {
        let mut info = ServerInfo::default();
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.instructions = Some(
            "Authenticated single-device V2 Hub. Device capabilities are authorized independently from OAuth scopes. Prefer storage_capacity (no arguments) for state/temp capacity checks when authorized; it is an observation, never historical proof. For effectful tools, provide optional operation_purpose from the advertised enum, e.g. repository_inspection, build_validation, test_execution or deployment_change. Never put secrets or command text in audit labels. Purpose is caller intent only, not authorization, execution proof or safe retry."
                .into(),
        );
        info
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        log_northbound_client_initialized(&request.client_info);
        context.peer.set_peer_info(request.clone());
        let mut info = self.get_info();
        if self
            .supported_protocol_versions()
            .contains(&request.protocol_version)
        {
            info.protocol_version = request.protocol_version;
        } else {
            tracing::warn!(
                client_requested = %request.protocol_version,
                server_fallback = %info.protocol_version,
                "client requested unsupported protocol version; falling back to server default"
            );
        }
        Ok(info)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let auth = Self::auth_context(&context)?;
        Ok(ListToolsResult {
            tools: self.tools_for(&auth.principal).await,
            ..Default::default()
        })
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        all_tools()
            .into_iter()
            .find(|tool| tool.name.as_ref() == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let _latency = crate::v2_observability::StageTimer::start(
            crate::v2_observability::LatencyStage::NorthboundHandler,
        );
        let auth = Self::auth_context(&context)?;
        let mut arguments = request.arguments;
        if request.name.as_ref() == TOOL_OPEN_INTERACTION_CONTEXT {
            let _: EmptyArgs = parse_arguments(arguments)?;
            return self.open_interaction_context(&auth.principal).await;
        }
        if request.name.as_ref() == TOOL_CLOSE_INTERACTION_CONTEXT {
            let args: ContextIdArgs = parse_arguments(arguments)?;
            return self
                .close_interaction_context(&auth.principal, &args.context_id)
                .await;
        }
        if request.name.as_ref() == TOOL_GET_OPERATION {
            let args: OperationIdArgs = parse_arguments(arguments)?;
            return self
                .get_operation(&auth.principal, &args.operation_id)
                .await;
        }
        if request.name.as_ref() == TOOL_CUMG_STATUS {
            let _: EmptyArgs = parse_arguments(arguments)?;
            return self.cumg_status(&auth.principal).await;
        }
        let capability = tool_capability(request.name.as_ref())
            .ok_or_else(|| McpError::invalid_params("Unknown V2 Hub tool", None))?;
        let audit = if capability_accepts_audit(capability) {
            extract_audit_metadata(&mut arguments)?
        } else {
            OperationAuditMetadata::empty()
        };
        let recoverable_effectful_call = capability_supports_operation_recovery(capability);
        let operation_id = requested_operation_id(request.name.as_ref(), &mut arguments)?
            .unwrap_or_else(|| self.hub.new_operation_id());
        self.authorize(&auth.principal, capability)?;
        log_northbound_operation_requested(
            &operation_id,
            self.hub.device_id(),
            capability,
            context.client_info(),
        );

        if request.name.as_ref() == TOOL_INSPECT_WINDOW
            && arguments.as_ref().and_then(|args| args.get("open_context"))
                == Some(&Value::Bool(true))
        {
            let args: InspectWindowArgs = parse_arguments(arguments)?;
            args.validate()?;
            return self
                .inspect_with_new_context(
                    &auth.principal,
                    args,
                    NorthboundOperationCall {
                        operation_id,
                        audit,
                    },
                    &context,
                )
                .await;
        }

        if matches!(
            request.name.as_ref(),
            TOOL_MANAGED_JOB_START
                | TOOL_MANAGED_JOB_STATUS
                | TOOL_MANAGED_JOB_OUTPUT
                | TOOL_MANAGED_JOB_RENEW
                | TOOL_MANAGED_JOB_STOP
        ) {
            let owner = OperationOwner::from_principal(&auth.principal);
            let metadata = OperationAdmissionMetadata {
                audit,
                ..OperationAdmissionMetadata::empty()
            };
            let effectful = matches!(
                request.name.as_ref(),
                TOOL_MANAGED_JOB_START | TOOL_MANAGED_JOB_RENEW | TOOL_MANAGED_JOB_STOP
            );
            let response: Result<Value, McpError> = match request.name.as_ref() {
                TOOL_MANAGED_JOB_START => {
                    let args: ManagedJobStartArgs = parse_arguments(arguments)?;
                    if args.hard_lifetime_ms == 0
                        || args.hard_lifetime_ms > MAX_MANAGED_JOB_LIFETIME_MS
                    {
                        return Err(McpError::invalid_params(
                            "hard_lifetime_ms exceeds the managed-job lifetime limit",
                            None,
                        ));
                    }
                    let request = ProcessRequest {
                        program: args.program,
                        args: args.args,
                        cwd: args.cwd,
                        env: env_map(args.env),
                        timeout_ms: args.hard_lifetime_ms,
                    };
                    self.hub
                        .managed_job_start_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            request,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "managed_job_started",
                                "operation_id": result.operation_id,
                                "job_ref": result.job_ref,
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_MANAGED_JOB_STATUS => {
                    let args: ManagedJobRefArgs = parse_arguments(arguments)?;
                    if args.job_ref.is_empty() || args.job_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid job_ref", None));
                    }
                    self.hub
                        .managed_job_status_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.job_ref,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "managed_job_status",
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_MANAGED_JOB_OUTPUT => {
                    let args: ManagedJobOutputArgs = parse_arguments(arguments)?;
                    if args.job_ref.is_empty() || args.job_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid job_ref", None));
                    }
                    let max_bytes = args.max_bytes.unwrap_or(
                        u64::try_from(MAX_MANAGED_JOB_OUTPUT_READ_BYTES).map_err(|_| {
                            McpError::internal_error("Managed-job output limit unavailable", None)
                        })?,
                    );
                    if max_bytes == 0
                        || max_bytes
                            > u64::try_from(MAX_MANAGED_JOB_OUTPUT_READ_BYTES).map_err(|_| {
                                McpError::internal_error(
                                    "Managed-job output limit unavailable",
                                    None,
                                )
                            })?
                    {
                        return Err(McpError::invalid_params(
                            "max_bytes exceeds the managed-job output range limit",
                            None,
                        ));
                    }
                    let stream = parse_managed_job_stream(&args.stream)?;
                    self.hub
                        .managed_job_output_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.job_ref,
                            HubManagedJobOutputRead {
                                stream,
                                offset: args.offset,
                                max_bytes,
                            },
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "managed_job_output",
                                "stream": result.stream,
                                "bytes_base64": STANDARD.encode(&result.range.bytes),
                                "requested_offset": result.range.requested_offset,
                                "earliest_available_offset": result.range.earliest_available_offset,
                                "next_offset": result.range.next_offset,
                                "total_bytes": result.range.total_bytes,
                                "eof": result.range.eof,
                                "gap_before_range": result.range.gap_before_range,
                                "history_truncated": result.range.history_truncated,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_MANAGED_JOB_RENEW => {
                    let args: ManagedJobRenewArgs = parse_arguments(arguments)?;
                    if args.job_ref.is_empty() || args.job_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid job_ref", None));
                    }
                    if args.lease_ms == 0 || args.lease_ms > MAX_MANAGED_JOB_LEASE_MS {
                        return Err(McpError::invalid_params(
                            "lease_ms exceeds the managed-job lease limit",
                            None,
                        ));
                    }
                    self.hub
                        .managed_job_renew_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.job_ref,
                            args.lease_ms,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "managed_job_renewed",
                                "operation_id": result.operation_id,
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_MANAGED_JOB_STOP => {
                    let args: ManagedJobRefArgs = parse_arguments(arguments)?;
                    if args.job_ref.is_empty() || args.job_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid job_ref", None));
                    }
                    self.hub
                        .managed_job_stop_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.job_ref,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "managed_job_stopped",
                                "operation_id": result.operation_id,
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                _ => unreachable!(),
            };
            return match response {
                Ok(payload) => Ok(CallToolResult::success(vec![ContentBlock::text(
                    payload.to_string(),
                )])
                .into()),
                Err(error) => {
                    let error = if effectful {
                        mcp_error_with_operation_id(error, &operation_id)
                    } else {
                        error
                    };
                    Ok(execution_error_response(error))
                }
            };
        }

        if matches!(
            request.name.as_ref(),
            TOOL_PLAYWRIGHT_TEST_START
                | TOOL_PLAYWRIGHT_TEST_STATUS
                | TOOL_PLAYWRIGHT_TEST_OUTPUT
                | TOOL_PLAYWRIGHT_TEST_STOP
        ) {
            let owner = OperationOwner::from_principal(&auth.principal);
            let metadata = OperationAdmissionMetadata {
                audit,
                ..OperationAdmissionMetadata::empty()
            };
            let effectful = matches!(
                request.name.as_ref(),
                TOOL_PLAYWRIGHT_TEST_START | TOOL_PLAYWRIGHT_TEST_STOP
            );
            let response: Result<Value, McpError> = match request.name.as_ref() {
                TOOL_PLAYWRIGHT_TEST_START => {
                    let args: PlaywrightTestStartArgs = parse_arguments(arguments)?;
                    if args.hard_lifetime_ms == 0
                        || args.hard_lifetime_ms > MAX_PLAYWRIGHT_TEST_LIFETIME_MS
                    {
                        return Err(McpError::invalid_params(
                            "hard_lifetime_ms exceeds the Playwright sandbox lifetime limit",
                            None,
                        ));
                    }
                    if args.test_paths.is_empty()
                        || args.test_paths.len() > MAX_PLAYWRIGHT_TEST_PATHS
                    {
                        return Err(McpError::invalid_params(
                            "test_paths count is outside the Playwright sandbox limit",
                            None,
                        ));
                    }
                    if args
                        .workers
                        .is_some_and(|workers| workers == 0 || workers > MAX_PLAYWRIGHT_WORKERS)
                    {
                        return Err(McpError::invalid_params(
                            "workers exceeds the Playwright sandbox limit",
                            None,
                        ));
                    }
                    let request = PlaywrightTestRequest {
                        workspace: args.workspace,
                        test_paths: args.test_paths,
                        project: args.project,
                        grep: args.grep,
                        workers: args.workers,
                        hard_lifetime_ms: args.hard_lifetime_ms,
                    };
                    self.hub
                        .playwright_test_start_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            request,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "playwright_test_started",
                                "operation_id": result.operation_id,
                                "test_ref": result.test_ref,
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_PLAYWRIGHT_TEST_STATUS => {
                    let args: PlaywrightTestRefArgs = parse_arguments(arguments)?;
                    if args.test_ref.is_empty() || args.test_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid test_ref", None));
                    }
                    self.hub
                        .playwright_test_status_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.test_ref,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "playwright_test_status",
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_PLAYWRIGHT_TEST_OUTPUT => {
                    let args: PlaywrightTestOutputArgs = parse_arguments(arguments)?;
                    if args.test_ref.is_empty() || args.test_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid test_ref", None));
                    }
                    let max_bytes = args.max_bytes.unwrap_or(
                        u64::try_from(MAX_PLAYWRIGHT_OUTPUT_READ_BYTES).map_err(|_| {
                            McpError::internal_error("Playwright output limit unavailable", None)
                        })?,
                    );
                    if max_bytes == 0
                        || max_bytes
                            > u64::try_from(MAX_PLAYWRIGHT_OUTPUT_READ_BYTES).map_err(|_| {
                                McpError::internal_error(
                                    "Playwright output limit unavailable",
                                    None,
                                )
                            })?
                    {
                        return Err(McpError::invalid_params(
                            "max_bytes exceeds the Playwright output range limit",
                            None,
                        ));
                    }
                    let stream = parse_managed_job_stream(&args.stream)?;
                    self.hub
                        .playwright_test_output_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.test_ref,
                            HubPlaywrightTestOutputRead {
                                stream,
                                offset: args.offset,
                                max_bytes,
                            },
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "playwright_test_output",
                                "stream": result.stream,
                                "bytes_base64": STANDARD.encode(&result.range.bytes),
                                "requested_offset": result.range.requested_offset,
                                "earliest_available_offset": result.range.earliest_available_offset,
                                "next_offset": result.range.next_offset,
                                "total_bytes": result.range.total_bytes,
                                "eof": result.range.eof,
                                "gap_before_range": result.range.gap_before_range,
                                "history_truncated": result.range.history_truncated,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                TOOL_PLAYWRIGHT_TEST_STOP => {
                    let args: PlaywrightTestRefArgs = parse_arguments(arguments)?;
                    if args.test_ref.is_empty() || args.test_ref.len() > 128 {
                        return Err(McpError::invalid_params("Invalid test_ref", None));
                    }
                    self.hub
                        .playwright_test_stop_as_with_id_and_metadata(
                            owner,
                            operation_id.clone(),
                            &args.test_ref,
                            metadata,
                        )
                        .await
                        .map(|result| {
                            json!({
                                "type": "playwright_test_stopped",
                                "operation_id": result.operation_id,
                                "status": result.status,
                            })
                        })
                        .map_err(hub_error_to_mcp)
                }
                _ => unreachable!(),
            };
            return match response {
                Ok(payload) => Ok(CallToolResult::success(vec![ContentBlock::text(
                    payload.to_string(),
                )])
                .into()),
                Err(error) => {
                    let error = if effectful {
                        mcp_error_with_operation_id(error, &operation_id)
                    } else {
                        error
                    };
                    Ok(execution_error_response(error))
                }
            };
        }

        if request.name.as_ref() == TOOL_READ_PROCESS_OUTPUT {
            let args: ReadProcessOutputArgs = parse_arguments(arguments)?;
            let max_bytes = args.max_bytes.unwrap_or(8 * 1024);
            if max_bytes == 0
                || max_bytes
                    > u64::try_from(DEFAULT_MAX_AGENT_EPHEMERAL_READ_BYTES).map_err(|_| {
                        McpError::internal_error("Process output range bound unavailable", None)
                    })?
            {
                return Err(McpError::invalid_params(
                    "max_bytes exceeds the bounded process-output range limit",
                    None,
                ));
            }
            return match self
                .hub
                .read_process_output_ref_as(
                    OperationOwner::from_principal(&auth.principal),
                    &args.output_ref,
                    args.offset,
                    Some(max_bytes),
                )
                .await
            {
                Ok(range) => {
                    let payload = json!({
                        "type": "process_output_range",
                        "bytes_base64": STANDARD.encode(&range.bytes),
                        "stream": range.stream,
                        "source_operation_id": range.source_operation_id,
                        "offset": range.offset,
                        "next_offset": range.next_offset,
                        "total_bytes": range.total_bytes,
                        "eof": range.eof,
                    });
                    Ok(
                        CallToolResult::success(vec![ContentBlock::text(payload.to_string())])
                            .into(),
                    )
                }
                Err(error) => Ok(execution_error_response(hub_error_to_mcp(error))),
            };
        }

        if request.name.as_ref() == TOOL_BROWSER_STAGE_UPLOAD_FILE {
            return self
                .call_browser_stage_upload(
                    &auth.principal,
                    arguments,
                    NorthboundOperationCall {
                        operation_id,
                        audit,
                    },
                    &context,
                )
                .await;
        }

        if is_browser_tool(request.name.as_ref()) {
            return self
                .call_browser_tool(
                    &auth.principal,
                    request.name.as_ref(),
                    arguments,
                    NorthboundOperationCall {
                        operation_id,
                        audit,
                    },
                    &context,
                )
                .await;
        }

        let post_verify = if matches!(request.name.as_ref(), TOOL_CLICK | TOOL_TYPE_TEXT) {
            arguments
                .as_mut()
                .and_then(|args| args.remove("post_verify"))
                .map(|value| {
                    serde_json::from_value::<PostVerifyArgs>(value).map_err(|_| {
                        McpError::invalid_params("Invalid post_verify arguments", None)
                    })
                })
                .transpose()?
        } else {
            None
        };
        let mut delta_request = None;
        let mut recovery_target_override: Option<OperationRecoveryTarget> = None;
        let command_result: Result<DeviceCommand, McpError> = (|| match request.name.as_ref() {
            TOOL_LIST_APPS => Ok(DeviceCommand::ListApplications),
            TOOL_GET_SCREEN_SIZE => Ok(DeviceCommand::ScreenGeometry),
            TOOL_SCREENSHOT => {
                let args: ScreenshotArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::ScreenshotContextual {
                    context_id: args.context_id,
                })
            }
            TOOL_CLICK => {
                let args: ClickArgs = parse_arguments(arguments)?;
                let button = parse_pointer_button(args.button.as_deref())?;
                let action = args
                    .action
                    .as_deref()
                    .map(parse_ui_element_action)
                    .transpose()?;
                let advanced = args.context_id.is_some()
                    || args.coordinate_space.is_some()
                    || args.process_id.is_some()
                    || args.window_id.is_some()
                    || args.element_ref.is_some()
                    || action.is_some()
                    || args.click_count.unwrap_or(1) != 1
                    || !args.modifiers.is_empty()
                    || args.delivery.is_some();
                if !advanced {
                    let (x, y) = require_coordinate_pair(args.x, args.y)?;
                    return Ok(DeviceCommand::PointerClick { x, y, button });
                }
                let target = parse_click_target(
                    args.context_id.as_deref(),
                    args.coordinate_space.as_deref(),
                    args.process_id,
                    args.window_id,
                    args.x,
                    args.y,
                    args.element_ref,
                )?;
                validate_element_click_options(
                    &target,
                    button,
                    args.click_count.unwrap_or(1),
                    action,
                    &args.modifiers,
                )?;
                Ok(DeviceCommand::PointerClickAdvanced {
                    context_id: args.context_id,
                    target,
                    button,
                    click_count: args.click_count.unwrap_or(1),
                    action,
                    modifiers: parse_keyboard_modifiers(&args.modifiers)?,
                    delivery: parse_delivery_mode(args.delivery.as_deref())?,
                })
            }
            TOOL_DRAG => {
                let args: DragArgs = parse_arguments(arguments)?;
                if args.duration_ms > 10_000 {
                    return Err(McpError::invalid_params(
                        "duration_ms must be within 0..=10000",
                        None,
                    ));
                }
                let advanced = args.context_id.is_some()
                    || args.coordinate_space.is_some()
                    || args.process_id.is_some()
                    || args.window_id.is_some()
                    || args.button.is_some()
                    || !args.modifiers.is_empty()
                    || args.delivery.is_some()
                    || args.steps.is_some();
                if !advanced {
                    if args.duration_ms == 0 {
                        return Err(McpError::invalid_params(
                            "legacy duration_ms must be within 1..=10000",
                            None,
                        ));
                    }
                    return Ok(DeviceCommand::PointerDrag {
                        from_x: args.from_x,
                        from_y: args.from_y,
                        to_x: args.to_x,
                        to_y: args.to_y,
                        duration_ms: args.duration_ms,
                    });
                }
                let from = parse_pointer_target(
                    args.coordinate_space.as_deref(),
                    args.process_id,
                    args.window_id,
                    args.from_x,
                    args.from_y,
                )?;
                let to = parse_pointer_target(
                    args.coordinate_space.as_deref(),
                    args.process_id,
                    args.window_id,
                    args.to_x,
                    args.to_y,
                )?;
                Ok(DeviceCommand::PointerDragAdvanced {
                    context_id: args.context_id,
                    from,
                    to,
                    button: parse_pointer_button(args.button.as_deref())?,
                    modifiers: parse_keyboard_modifiers(&args.modifiers)?,
                    delivery: parse_delivery_mode(args.delivery.as_deref())?,
                    duration_ms: args.duration_ms,
                    steps: args.steps.unwrap_or(20),
                })
            }
            TOOL_TYPE_TEXT => {
                let args: TypeTextArgs = parse_arguments(arguments)?;
                if args.text.is_empty() || args.text.len() > MAX_TYPE_TEXT_BYTES {
                    return Err(McpError::invalid_params(
                        "text must be within 1..=32768 UTF-8 bytes",
                        None,
                    ));
                }
                let advanced = args.context_id.is_some()
                    || args.target_kind.is_some()
                    || args.process_id.is_some()
                    || args.window_id.is_some()
                    || args.x.is_some()
                    || args.y.is_some()
                    || args.element_ref.is_some()
                    || args.delivery.is_some()
                    || args.delay_ms.is_some();
                if !advanced {
                    return Ok(DeviceCommand::TypeText { text: args.text });
                }
                if args.element_ref.is_some() && args.context_id.is_none() {
                    return Err(McpError::invalid_params(
                        "element_ref input requires context_id",
                        None,
                    ));
                }
                Ok(DeviceCommand::TypeTextAdvanced {
                    context_id: args.context_id,
                    text: args.text,
                    target: parse_input_target(
                        args.target_kind.as_deref(),
                        args.process_id,
                        args.window_id,
                        args.x,
                        args.y,
                        args.element_ref,
                    )?,
                    delivery: parse_delivery_mode(args.delivery.as_deref())?,
                    delay_ms: args.delay_ms.unwrap_or(30),
                })
            }
            TOOL_EXECUTE_PROCESS => {
                let args: ExecuteProcessArgs = parse_arguments(arguments)?;
                if let Some(operation_id) = args.operation_id.as_deref() {
                    validate_operation_id(operation_id)?;
                }
                Ok(DeviceCommand::ExecuteProcess {
                    request: ProcessRequest {
                        program: args.program,
                        args: args.args,
                        cwd: args.cwd,
                        env: env_map(args.env),
                        timeout_ms: args.timeout_ms,
                    },
                })
            }
            TOOL_SHELL => {
                let args: ShellArgs = parse_arguments(arguments)?;
                if let Some(operation_id) = args.operation_id.as_deref() {
                    validate_operation_id(operation_id)?;
                }
                Ok(DeviceCommand::Shell {
                    request: ShellRequest {
                        command: args.command,
                        cwd: args.cwd,
                        env: env_map(args.env),
                        timeout_ms: args.timeout_ms,
                    },
                })
            }
            TOOL_READ_FILE => {
                let args: ReadFileArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::ReadFile {
                    path: args.path,
                    offset: args.offset,
                    max_bytes: args.max_bytes,
                })
            }
            TOOL_STORAGE_CAPACITY => {
                if arguments.as_ref().is_some_and(|args| !args.is_empty()) {
                    return Err(McpError::invalid_params(
                        "storage_capacity takes no arguments",
                        None,
                    ));
                }
                Ok(DeviceCommand::StorageCapacity)
            }
            TOOL_LIST_DIRECTORY => {
                let args: ListDirectoryArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::ListDirectory {
                    path: args.path,
                    after: args.after,
                })
            }
            TOOL_WRITE_WORKSPACE_FILE => {
                let args: WriteWorkspaceFileArgs = parse_arguments(arguments)?;
                if args.path.is_empty() || args.path.len() > DEFAULT_MAX_WORKSPACE_PATH_BYTES {
                    return Err(McpError::invalid_params(
                        "workspace path exceeds the 4096-byte bound",
                        None,
                    ));
                }
                let bytes = STANDARD.decode(&args.data_base64).map_err(|_| {
                    McpError::invalid_params("data_base64 must be valid base64", None)
                })?;
                if bytes.len() > DEFAULT_MAX_WORKSPACE_WRITE_BYTES {
                    return Err(McpError::invalid_params(
                        "workspace write payload exceeds the 32 KiB bound",
                        None,
                    ));
                }
                let precondition = match (args.expected_absent, args.expected_sha256) {
                    (true, None) => WorkspaceWritePrecondition::ExpectedAbsent,
                    (false, Some(sha256)) if valid_sha256_hex(&sha256) => {
                        WorkspaceWritePrecondition::ExpectedSha256 { sha256 }
                    }
                    _ => {
                        return Err(McpError::invalid_params(
                            "exactly one write precondition is required: expected_absent=true or expected_sha256",
                            None,
                        ));
                    }
                };
                let expected_bytes = u64::try_from(bytes.len()).map_err(|_| {
                    McpError::invalid_params("workspace write payload length is invalid", None)
                })?;
                Ok(DeviceCommand::WriteWorkspaceFile {
                    path: WorkspaceWritePath::after_contract_validation(args.path),
                    data_base64: WorkspaceWritePayload::after_contract_validation(args.data_base64),
                    expected_bytes,
                    content_sha256: sha256_hex(&bytes),
                    precondition,
                })
            }
            TOOL_LIST_WINDOWS => {
                let args: ListWindowsArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::ListWindows {
                    process_id: args.process_id,
                    on_screen_only: args.on_screen_only,
                })
            }
            TOOL_LAUNCH_APPLICATION => {
                let args: LaunchApplicationArgs = parse_arguments(arguments)?;
                validate_launch_args(&args)?;
                Ok(DeviceCommand::LaunchApplication {
                    identifier: args.identifier,
                    name: args.name,
                    targets: args.targets,
                    new_instance: args.new_instance,
                })
            }
            TOOL_INSPECT_WINDOW => {
                let mut args: InspectWindowArgs = parse_arguments(arguments)?;
                args.validate()?;
                delta_request = args.take_delta_request();
                Ok(args.into_command())
            }
            TOOL_VERIFY_UI_STATE => {
                let args: VerifyUiStateArgs = parse_arguments(arguments)?;
                validate_window_args(args.process_id, args.window_id)?;
                validate_ui_verification_bounds(
                    &args.expect,
                    args.timeout_ms,
                    args.stable_samples,
                )?;
                if let Some(context_id) = args.context_id {
                    Ok(DeviceCommand::VerifyUiStateContextual {
                        context_id,
                        process_id: args.process_id,
                        window_id: args.window_id,
                        predicates: args.expect,
                        timeout_ms: args.timeout_ms,
                        stable_samples: args.stable_samples,
                        include_screenshot: args.include_screenshot,
                    })
                } else {
                    Ok(DeviceCommand::VerifyUiState {
                        process_id: args.process_id,
                        window_id: args.window_id,
                        predicates: args.expect,
                        timeout_ms: args.timeout_ms,
                        stable_samples: args.stable_samples,
                        include_screenshot: args.include_screenshot,
                    })
                }
            }
            TOOL_TERMINATE_APPLICATION => {
                let args: TerminateApplicationArgs = parse_arguments(arguments)?;
                require_positive_process_id(args.process_id)?;
                if args.application.trim().is_empty()
                    || args.application.len() > MAX_RECOVERY_TARGET_TEXT_BYTES
                {
                    return Err(McpError::invalid_params(
                        "application must contain 1..=512 UTF-8 bytes",
                        None,
                    ));
                }
                recovery_target_override = Some(OperationRecoveryTarget::ApplicationProcess {
                    process_id: args.process_id,
                    application: args.application,
                });
                Ok(DeviceCommand::TerminateApplication {
                    process_id: args.process_id,
                })
            }
            TOOL_ACTIVATE_WINDOW => {
                let args: ActivateWindowArgs = parse_arguments(arguments)?;
                require_positive_process_id(args.process_id)?;
                if args.window_id == Some(0) {
                    return Err(McpError::invalid_params("window_id must be positive", None));
                }
                Ok(DeviceCommand::ActivateWindow {
                    process_id: args.process_id,
                    window_id: args.window_id,
                })
            }
            TOOL_SET_WINDOW_FRAME => {
                let args: SetWindowFrameArgs = parse_arguments(arguments)?;
                validate_window_args(args.process_id, args.window_id)?;
                if args.width == 0 || args.height == 0 {
                    return Err(McpError::invalid_params(
                        "window frame width and height must be positive",
                        None,
                    ));
                }
                Ok(DeviceCommand::SetWindowFrame {
                    context_id: args.context_id,
                    process_id: args.process_id,
                    window_id: args.window_id,
                    bounds: UiRect {
                        x: args.x,
                        y: args.y,
                        width: args.width,
                        height: args.height,
                    },
                })
            }
            TOOL_INVOKE_MENU => {
                let args: InvokeMenuArgs = parse_arguments(arguments)?;
                validate_window_args(args.process_id, args.window_id)?;
                validate_menu_path(&args.path)?;
                Ok(DeviceCommand::InvokeMenu {
                    context_id: args.context_id,
                    process_id: args.process_id,
                    window_id: args.window_id,
                    path: args.path,
                })
            }
            TOOL_KEYBOARD_INPUT => {
                let args: KeyboardInputArgs = parse_arguments(arguments)?;
                validate_keyboard_key_input(&args.key)?;
                if args.element_ref.is_some() && args.context_id.is_none() {
                    return Err(McpError::invalid_params(
                        "element_ref input requires context_id",
                        None,
                    ));
                }
                Ok(DeviceCommand::KeyboardInput {
                    context_id: args.context_id,
                    key: args.key,
                    modifiers: parse_keyboard_modifiers(&args.modifiers)?,
                    target: parse_input_target(
                        args.target_kind.as_deref(),
                        args.process_id,
                        args.window_id,
                        args.x,
                        args.y,
                        args.element_ref,
                    )?,
                    delivery: parse_delivery_mode(args.delivery.as_deref())?,
                })
            }
            TOOL_SCROLL => {
                let args: ScrollArgs = parse_arguments(arguments)?;
                if !(1..=50).contains(&args.amount) {
                    return Err(McpError::invalid_params(
                        "amount must be within 1..=50",
                        None,
                    ));
                }
                Ok(DeviceCommand::Scroll {
                    context_id: args.context_id,
                    direction: parse_scroll_direction(&args.direction)?,
                    granularity: parse_scroll_granularity(args.granularity.as_deref())?,
                    amount: args.amount,
                    target: parse_scroll_target(
                        args.target_kind.as_deref(),
                        args.process_id,
                        args.window_id,
                        args.x,
                        args.y,
                    )?,
                    delivery: parse_delivery_mode(args.delivery.as_deref())?,
                })
            }
            TOOL_CLIPBOARD_READ => {
                let args: ClipboardReadArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::ClipboardRead {
                    context_id: args.context_id,
                    include_text: args.include_text,
                })
            }
            TOOL_CLIPBOARD_WRITE => {
                let args: ClipboardWriteArgs = parse_arguments(arguments)?;
                if args.text.len() > MAX_CLIPBOARD_TEXT_BYTES {
                    return Err(McpError::invalid_params(
                        "clipboard text exceeds the 1 MiB bound",
                        None,
                    ));
                }
                Ok(DeviceCommand::ClipboardWrite {
                    context_id: args.context_id,
                    text: args.text,
                })
            }
            TOOL_GET_POINTER_POSITION => {
                let args: PointerPositionArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::PointerPosition {
                    context_id: Some(args.context_id),
                })
            }
            TOOL_MOVE_POINTER => {
                let args: MovePointerArgs = parse_arguments(arguments)?;
                Ok(DeviceCommand::MovePointer {
                    context_id: args.context_id,
                    x: args.x,
                    y: args.y,
                })
            }
            TOOL_SET_UI_VALUE => {
                let args: SetUiValueArgs = parse_arguments(arguments)?;
                validate_window_args(args.process_id, args.window_id)?;
                if args.element_ref.len() > 128 || args.value.len() > MAX_TYPE_TEXT_BYTES {
                    return Err(McpError::invalid_params("Invalid UI value arguments", None));
                }
                Ok(DeviceCommand::SetUiValue {
                    context_id: args.context_id,
                    process_id: args.process_id,
                    window_id: args.window_id,
                    element_ref: args.element_ref,
                    value: args.value,
                })
            }
            TOOL_CAPTURE_REGION => {
                let args: CaptureRegionArgs = parse_arguments(arguments)?;
                validate_window_args(args.process_id, args.window_id)?;
                if args.width == 0 || args.height == 0 {
                    return Err(McpError::invalid_params(
                        "Capture region must be positive",
                        None,
                    ));
                }
                Ok(DeviceCommand::CaptureRegion {
                    context_id: args.context_id,
                    process_id: args.process_id,
                    window_id: args.window_id,
                    bounds: UiRect {
                        x: args.x,
                        y: args.y,
                        width: args.width,
                        height: args.height,
                    },
                })
            }
            TOOL_EXPAND_INTERACTION_SCOPE => {
                let args: ExpandInteractionScopeArgs = parse_arguments(arguments)?;
                if args.reason.trim().is_empty() || args.reason.len() > 200 {
                    return Err(McpError::invalid_params(
                        "reason must contain 1..=200 UTF-8 bytes",
                        None,
                    ));
                }
                Ok(DeviceCommand::ExpandInteractionScope {
                    context_id: args.context_id,
                    reason: args.reason,
                })
            }
            _ => Err(McpError::invalid_params("Unknown V2 Hub tool", None)),
        })();
        let command = command_result?;
        let PreparedContextualCommand {
            command,
            binding: interaction_binding,
            native_ref,
        } = self
            .prepare_contextual_command(&auth.principal, command)
            .await?;
        let snapshot_target = match &command {
            DeviceCommand::InspectWindowContextual {
                process_id,
                window_id,
                ..
            } => Some((*process_id, *window_id)),
            _ => None,
        };
        let expand_context_id = match &command {
            DeviceCommand::ExpandInteractionScope { context_id, .. } => Some(context_id.clone()),
            _ => None,
        };

        let mut authorized =
            self.authorize_final_command(&auth.principal, command, recovery_target_override)?;
        authorized.native_ref = native_ref;
        if let Some(post_verify) = post_verify {
            return self
                .action_with_post_verification(
                    &auth.principal,
                    authorized,
                    interaction_binding.as_ref(),
                    post_verify,
                    NorthboundOperationCall {
                        operation_id,
                        audit,
                    },
                    &context,
                )
                .await;
        }
        let inspection_id = snapshot_target.map(|_| operation_id.clone());
        let public_operation_id = recoverable_effectful_call.then(|| operation_id.clone());
        let mut result = match self
            .execute_command(
                &auth.principal,
                authorized,
                interaction_binding.as_ref(),
                NorthboundOperationCall {
                    operation_id,
                    audit,
                },
                &context,
            )
            .await
        {
            Ok(result) => result,
            Err(error) => {
                let error = if let Some(operation_id) = public_operation_id.as_deref() {
                    mcp_error_with_operation_id(error, operation_id)
                } else {
                    error
                };
                return Ok(execution_error_response(error));
            }
        };
        if let Some(target) = snapshot_target {
            let binding = interaction_binding.as_ref().ok_or_else(|| {
                McpError::internal_error("Contextual snapshot lost its interaction binding", None)
            })?;
            let (snapshot, _, compact) = self
                .publicize_window_snapshot(
                    &auth.principal,
                    binding,
                    target,
                    result,
                    delta_request,
                    inspection_id.as_deref().expect("contextual inspection id"),
                )
                .await?;
            if let Some(compact) = compact {
                return Ok(
                    CallToolResult::success(vec![ContentBlock::text(compact.to_string())]).into(),
                );
            }
            result = snapshot;
        }
        if let Some(context_id) = expand_context_id
            && matches!(result, DeviceResult::InteractionScopeExpanded)
        {
            let binding = interaction_binding.as_ref().ok_or_else(|| {
                McpError::internal_error("Scope expansion lost its interaction binding", None)
            })?;
            let id = InteractionContextId::parse(&context_id).map_err(|_| {
                McpError::invalid_request("Interaction context became invalid", None)
            })?;
            self.with_live_interactions(|state, generation, capabilities, now_ms| {
                if generation != binding.device_generation
                    || capabilities.revision != binding.capability_revision
                    || !state.expanding_scope.contains(&id)
                    || state
                        .contexts
                        .validate(
                            &id,
                            &auth.principal,
                            self.hub.device_id(),
                            generation,
                            capabilities.revision,
                            now_ms,
                        )
                        .map_err(|_| stale_context_error())?
                        .scope
                        != binding.scope
                {
                    return Err(stale_context_error());
                }
                state
                    .contexts
                    .expand_to_desktop_after_authorization(
                        &id,
                        &auth.principal,
                        self.hub.device_id(),
                        generation,
                        capabilities.revision,
                        now_ms,
                    )
                    .map_err(|_| stale_context_error())?;
                state.forget_context_metadata(&id);
                state.refs.invalidate_window_refs(&id);
                Ok(())
            })
            .await
            .map_err(|error| {
                if let Some(operation_id) = public_operation_id.as_deref() {
                    mcp_error_with_operation_id(error, operation_id)
                } else {
                    error
                }
            })?;
        }
        match result {
            DeviceResult::Screenshot {
                data_base64,
                mime_type,
                width_pixels,
                height_pixels,
            } => {
                let metadata = json!({
                    "width_pixels": width_pixels,
                    "height_pixels": height_pixels,
                    "mime_type": mime_type,
                });
                Ok(CallToolResult::success(vec![
                    ContentBlock::image(data_base64, "image/png"),
                    ContentBlock::text(metadata.to_string()),
                ])
                .into())
            }
            DeviceResult::RegionCaptured { image } => {
                let metadata = json!({
                    "mime_type": image.mime_type,
                    "width_pixels": image.width_pixels,
                    "height_pixels": image.height_pixels,
                });
                Ok(CallToolResult::success(vec![
                    ContentBlock::image(image.data_base64, "image/jpeg"),
                    ContentBlock::text(metadata.to_string()),
                ])
                .into())
            }
            snapshot @ DeviceResult::WindowSnapshot { .. } => {
                window_snapshot_response(snapshot, None)
            }
            DeviceResult::UiStateVerification {
                status,
                stable,
                samples,
                predicates,
                screenshot,
            } => {
                let screenshot_metadata = screenshot.as_ref().map(|image| {
                    json!({
                        "mime_type": image.mime_type,
                        "width_pixels": image.width_pixels,
                        "height_pixels": image.height_pixels,
                    })
                });
                let metadata = json!({
                    "type": "ui_state_verification",
                    "status": status,
                    "stable": stable,
                    "samples": samples,
                    "predicates": predicates,
                    "screenshot": screenshot_metadata,
                });
                let mut content = Vec::new();
                if let Some(image) = screenshot {
                    content.push(ContentBlock::image(image.data_base64, image.mime_type));
                }
                content.push(ContentBlock::text(metadata.to_string()));
                Ok(CallToolResult::success(content).into())
            }
            other => {
                let mut value = serde_json::to_value(&other).map_err(|_| {
                    McpError::internal_error("Failed to serialize device result", None)
                })?;
                if let Some(operation_id) = public_operation_id
                    && let Value::Object(object) = &mut value
                {
                    object.insert("operation_id".into(), json!(operation_id));
                }
                Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into())
            }
        }
    }
}

/// Only normalized, already-authorized snapshots enter this projection.
/// The opt-in contextual form adds metadata; the legacy result is unchanged.
fn window_delta_digests(
    key: &ring::hmac::Key,
    elements: &[crate::v2_m0::UiElement],
) -> Result<WindowDeltaElements, McpError> {
    let positions: BTreeMap<_, _> = elements
        .iter()
        .enumerate()
        .map(|(index, element)| (element.element_ref.as_str(), index))
        .collect();
    let mut digests = Vec::with_capacity(elements.len());
    let mut parents = Vec::with_capacity(elements.len());
    for element in elements {
        let parent = element
            .parent_ref
            .as_deref()
            .and_then(|raw| positions.get(raw).copied());
        let mut canonical = element.clone();
        canonical.element_ref.clear();
        canonical.parent_ref = None;
        let bytes = serde_json::to_vec(&(canonical, parent))
            .map_err(|_| McpError::internal_error("Compact snapshot serialization failed", None))?;
        let digest: [u8; 32] = ring::hmac::sign(key, &bytes)
            .as_ref()
            .try_into()
            .expect("SHA256 HMAC has fixed 32-byte length");
        digests.push(digest);
        parents.push(parent);
    }
    Ok(WindowDeltaElements {
        digests,
        parent_indices: parents,
    })
}

fn window_snapshot_response(
    result: DeviceResult,
    new_context: Option<&InteractionContextBinding>,
) -> Result<CallToolResponse, McpError> {
    let DeviceResult::WindowSnapshot {
        snapshot_ref,
        process_id,
        window_id,
        elements,
        elements_complete,
        screenshot,
    } = result
    else {
        return Err(McpError::internal_error("Expected a window snapshot", None));
    };
    let screenshot_metadata = screenshot.as_ref().map(|image| {
        json!({
            "mime_type": image.mime_type,
            "width_pixels": image.width_pixels,
            "height_pixels": image.height_pixels,
        })
    });
    let mut metadata = json!({
        "type": "window_snapshot",
        "snapshot_ref": snapshot_ref,
        "process_id": process_id,
        "window_id": window_id,
        "elements": elements,
        "elements_complete": elements_complete,
        "screenshot": screenshot_metadata,
    });
    if let Some(binding) = new_context {
        metadata["context_id"] = json!(binding.id.as_str());
        metadata["scope"] = json!("window_scoped");
        metadata["device_generation"] = json!(binding.device_generation);
        metadata["capability_revision"] = json!(binding.capability_revision);
    }
    let mut content = Vec::new();
    if let Some(image) = screenshot {
        content.push(ContentBlock::image(image.data_base64, image.mime_type));
    }
    content.push(ContentBlock::text(metadata.to_string()));
    Ok(CallToolResult::success(content).into())
}

fn capability_is_live(
    advertisement: Option<&CapabilityAdvertisement>,
    capability: DeviceCapability,
) -> bool {
    advertisement.is_some_and(|advertisement| advertisement.supports(capability))
}

fn command_scoped_ui_element_ref_mut(
    command: &mut DeviceCommand,
) -> Option<((u32, u64), &mut String)> {
    match command {
        DeviceCommand::PointerClickAdvanced {
            target:
                PointerTarget::Element {
                    process_id,
                    window_id,
                    element_ref,
                },
            ..
        }
        | DeviceCommand::TypeTextAdvanced {
            target:
                InputTarget::Element {
                    process_id,
                    window_id,
                    element_ref,
                },
            ..
        }
        | DeviceCommand::KeyboardInput {
            target:
                InputTarget::Element {
                    process_id,
                    window_id,
                    element_ref,
                },
            ..
        }
        | DeviceCommand::SetUiValue {
            process_id,
            window_id,
            element_ref,
            ..
        } => Some(((*process_id, *window_id), element_ref)),
        _ => None,
    }
}

fn command_requires_desktop_scope(command: &DeviceCommand) -> bool {
    match command {
        DeviceCommand::ScreenshotContextual { .. }
        | DeviceCommand::MovePointer { .. }
        | DeviceCommand::PointerPosition {
            context_id: Some(_),
        } => true,
        DeviceCommand::PointerClickAdvanced { target, .. } => {
            matches!(target, PointerTarget::DesktopPhysical { .. })
        }
        DeviceCommand::PointerDragAdvanced { from, to, .. } => {
            matches!(from, PointerTarget::DesktopPhysical { .. })
                || matches!(to, PointerTarget::DesktopPhysical { .. })
        }
        DeviceCommand::TypeTextAdvanced { target, .. }
        | DeviceCommand::KeyboardInput { target, .. } => matches!(target, InputTarget::Desktop),
        DeviceCommand::Scroll { target, .. } => {
            matches!(target, ScrollTarget::DesktopPoint { .. })
        }
        _ => false,
    }
}

fn command_requires_window_scope(command: &DeviceCommand) -> bool {
    match command {
        DeviceCommand::InspectWindowContextual { .. }
        | DeviceCommand::VerifyUiStateContextual { .. }
        | DeviceCommand::SetUiValue { .. }
        | DeviceCommand::CaptureRegion {
            context_id: Some(_),
            ..
        } => true,
        DeviceCommand::PointerClickAdvanced {
            context_id: Some(_),
            target: PointerTarget::WindowPhysical { .. } | PointerTarget::Element { .. },
            ..
        } => true,
        DeviceCommand::PointerDragAdvanced {
            context_id: Some(_),
            from,
            to,
            ..
        } => {
            matches!(from, PointerTarget::WindowPhysical { .. })
                && matches!(to, PointerTarget::WindowPhysical { .. })
        }
        DeviceCommand::TypeTextAdvanced {
            context_id: Some(_),
            target,
            ..
        }
        | DeviceCommand::KeyboardInput {
            context_id: Some(_),
            target,
            ..
        } => !matches!(target, InputTarget::Desktop),
        DeviceCommand::SetWindowFrame {
            context_id: Some(_),
            ..
        }
        | DeviceCommand::InvokeMenu {
            context_id: Some(_),
            ..
        } => true,
        DeviceCommand::Scroll {
            context_id: Some(_),
            target,
            ..
        } => !matches!(target, ScrollTarget::DesktopPoint { .. }),
        _ => false,
    }
}

fn require_browser_window_scope(
    binding: InteractionContextBinding,
) -> Result<InteractionContextBinding, McpError> {
    if binding.scope != InteractionScope::WindowScoped {
        return Err(semantic_refusal_error(
            "Browser interaction is unavailable after desktop scope expansion; close the context and open a fresh one",
            "window_scope_context_required",
        ));
    }
    Ok(binding)
}

fn is_browser_tool(name: &str) -> bool {
    matches!(
        name,
        TOOL_BROWSER_PREPARE
            | TOOL_BROWSER_BIND
            | TOOL_BROWSER_INSPECT
            | TOOL_BROWSER_NAVIGATE
            | TOOL_BROWSER_CLICK
            | TOOL_BROWSER_TYPE
            | TOOL_BROWSER_DIALOG
            | TOOL_BROWSER_POINTER
            | TOOL_BROWSER_UPLOAD_FILE
            | TOOL_BROWSER_DOWNLOAD
    )
}

fn browser_contract_error_to_mcp(_: BrowserContractError) -> McpError {
    McpError::invalid_params("Invalid browser arguments", None)
}

fn browser_ref_error_to_mcp(_: BrowserRefError) -> McpError {
    semantic_refusal_error(
        "Browser ref is stale, invalid, or unavailable for this action",
        "browser_ref_stale",
    )
}

fn scoped_ref_error_to_mcp(_: ScopedRefError) -> McpError {
    semantic_refusal_error(
        "Scoped ref is stale, invalid, or unavailable for this action",
        "scoped_ref_stale",
    )
}

fn scoped_ref_mint_error_to_mcp(_: ScopedRefError) -> McpError {
    McpError::internal_error("Scoped ref registry unavailable", None)
}

fn browser_ref_mint_error_to_mcp(_: BrowserRefError) -> McpError {
    McpError::internal_error("Browser ref registry unavailable", None)
}

fn browser_public_ref_internal_error() -> McpError {
    McpError::internal_error("Browser public ref binding unavailable", None)
}

fn browser_json_response(value: Value) -> Result<CallToolResponse, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into())
}

fn publicize_browser_semantic_ref(
    backend: BrowserBackendSemanticRef,
    element_ref: String,
) -> BrowserSemanticRef {
    BrowserSemanticRef {
        element_ref,
        role: backend.role,
        name: backend.name,
        value: backend.value,
        states: backend.states,
        actions: backend.actions,
        frame: backend.frame,
        visibility: backend.visibility,
    }
}

fn requested_operation_id(
    tool_name: &str,
    arguments: &mut Option<JsonObject>,
) -> Result<Option<String>, McpError> {
    let Some(capability) = tool_capability(tool_name) else {
        return Ok(None);
    };
    if !capability_supports_operation_recovery(capability) {
        return Ok(None);
    }
    let Some(value) = arguments
        .as_mut()
        .and_then(|arguments| arguments.remove("operation_id"))
    else {
        return Ok(None);
    };
    let operation_id = value
        .as_str()
        .ok_or_else(|| McpError::invalid_params("operation_id must be a string", None))?;
    validate_operation_id(operation_id)?;
    Ok(Some(operation_id.to_owned()))
}

fn validate_operation_id(operation_id: &str) -> Result<(), McpError> {
    let suffix = operation_id
        .strip_prefix("op_")
        .ok_or_else(|| McpError::invalid_params("Invalid operation_id", None))?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(McpError::invalid_params("Invalid operation_id", None));
    }
    Ok(())
}

fn operation_not_found_error() -> McpError {
    McpError::invalid_request(
        "Operation is unknown or not available to this principal",
        Some(json!({"code": "operation_not_found"})),
    )
}

fn operation_lookup_error_to_mcp(error: HubCommandError) -> McpError {
    match error {
        HubCommandError::UnknownOperation | HubCommandError::Rejected => {
            operation_not_found_error()
        }
        other => hub_error_to_mcp(other),
    }
}

fn public_recovery_state(
    state: HubOperationState,
    result: Option<&RecoverableOperationResult>,
) -> &'static str {
    match state {
        HubOperationState::Queued
        | HubOperationState::ActiveNotDispatched
        | HubOperationState::Dispatched
        | HubOperationState::CancelRequested => "running",
        HubOperationState::Completed => "succeeded",
        HubOperationState::Cancelled => "cancelled",
        HubOperationState::Indeterminate => "indeterminate",
        HubOperationState::Failed
            if matches!(
                result,
                Some(RecoverableOperationResult::Process { output }
                    | RecoverableOperationResult::Shell { output }) if output.timed_out
            ) =>
        {
            "timed_out"
        }
        HubOperationState::Failed => "failed",
    }
}

fn recoverable_result_json(result: RecoverableOperationResult) -> Value {
    match result {
        RecoverableOperationResult::Process { output } => {
            json!({"type": "process", "output": output})
        }
        RecoverableOperationResult::Shell { output } => {
            json!({"type": "shell", "output": output})
        }
        RecoverableOperationResult::Error { code } => {
            json!({"type": "error", "code": code.safe_code()})
        }
        RecoverableOperationResult::EffectfulStatus => {
            json!({"type": "effectful_status", "payload_retained": false})
        }
    }
}

fn mcp_error_with_operation_id(mut error: McpError, operation_id: &str) -> McpError {
    let mut data = error.data.take().unwrap_or_else(|| json!({}));
    if let Value::Object(object) = &mut data {
        object.insert("operation_id".into(), json!(operation_id));
    } else {
        data = json!({"operation_id": operation_id});
    }
    error.data = Some(data);
    error
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RefusalRemediation {
    required_actor: &'static str,
    next_action: &'static str,
    fresh_call_required: bool,
}

fn refusal_remediation(code: &str) -> Option<RefusalRemediation> {
    let caller = |next_action, fresh_call_required| RefusalRemediation {
        required_actor: "caller",
        next_action,
        fresh_call_required,
    };
    let local_user = |next_action, fresh_call_required| RefusalRemediation {
        required_actor: "local_user",
        next_action,
        fresh_call_required,
    };
    let operator = |next_action, fresh_call_required| RefusalRemediation {
        required_actor: "operator",
        next_action,
        fresh_call_required,
    };

    Some(match code {
        "agent_offline" => operator("inspect_status_or_reconnect_agent", true),
        "busy" => caller("inspect_status_then_retry_new_call", true),
        "session_superseded" | "session_closed" => caller("open_fresh_interaction_context", true),
        "semantic_constraint_snapshot_stale" => {
            caller("refresh_semantic_authorization_snapshot", true)
        }
        "capability_not_authorized" => operator("inspect_capability_or_policy", true),
        "operation_replay" => caller("use_new_operation_id_if_new_work_is_intended", true),
        "interaction_context_required" => caller("open_interaction_context", true),
        "interaction_context_stale" => caller("open_fresh_interaction_context", true),
        "interaction_scope_expansion_required" => {
            caller("expand_interaction_scope_explicitly", true)
        }
        "window_scope_context_required" => caller("open_fresh_window_scoped_context", true),
        "ui_element_ref_stale" | "scoped_ref_stale" => {
            caller("refresh_window_snapshot_and_ref", true)
        }
        "browser_route_unavailable" | "browser_requires_setup" => caller("browser_prepare", true),
        "browser_binding_ambiguous"
        | "browser_binding_stale"
        | "browser_wrong_target_refused"
        | "browser_endpoint_owner_mismatch" => caller("refresh_browser_binding", true),
        "browser_tab_required" | "browser_tab_not_found" => {
            caller("inspect_or_bind_browser_tab", true)
        }
        "browser_ref_stale" => caller("refresh_browser_snapshot_and_ref", true),
        "browser_input_trust_unavailable" => caller("inspect_trusted_input_route", true),
        "browser_consent_required" | "browser_consent_revoked" => {
            local_user("obtain_browser_consent", true)
        }
        "browser_reconnect_exhausted" => operator("inspect_browser_runtime", true),
        "browser_input_incomplete" | "browser_action_unavailable" => {
            caller("refresh_browser_snapshot_and_action", true)
        }
        "browser_origin_outside_scope" => caller("open_allowed_origin_context", true),
        "browser_refused" => operator("inspect_browser_refusal", true),
        "mutation_resume_required" => local_user("local_user_resume_mutations", true),
        _ => return None,
    })
}

fn add_refusal_remediation(payload: &mut Value, code: &str) {
    let Some(remediation) = refusal_remediation(code) else {
        return;
    };
    payload["remediation_available"] = json!(true);
    payload["required_actor"] = json!(remediation.required_actor);
    payload["same_operation_replay_safe"] = json!(false);
    payload["remediation_is_authority"] = json!(false);
    if payload.get("next_action").is_none() {
        payload["next_action"] = json!(remediation.next_action);
    }
    if remediation.fresh_call_required {
        payload["fresh_call_required"] = json!(true);
    }
}

fn refusal_data(code: &'static str) -> Value {
    let mut data = json!({"code": code});
    add_refusal_remediation(&mut data, code);
    data
}

fn stale_native_ref_error() -> McpError {
    semantic_refusal_error(
        "UI element ref is stale or belongs to another context/window",
        "ui_element_ref_stale",
    )
}

fn stale_context_error() -> McpError {
    semantic_refusal_error(
        "Interaction context is invalid, stale, or expired",
        "interaction_context_stale",
    )
}

fn semantic_refusal_error(message: &'static str, code: &'static str) -> McpError {
    McpError::invalid_request(message, Some(refusal_data(code)))
}

fn semantic_refusal_params_error(message: &'static str, code: &'static str) -> McpError {
    McpError::invalid_params(message, Some(refusal_data(code)))
}

fn add_mutation_resume_guidance(payload: &mut Value) {
    payload["historical_outcome"] = json!("indeterminate");
    payload["blind_replay_safe"] = json!(false);
    payload["effectful_execution_fenced"] = json!(true);
    payload["next_action"] = json!("local_user_resume_mutations");
    add_refusal_remediation(payload, "mutation_resume_required");
}

fn add_indeterminate_guidance(payload: &mut Value, next_action: &'static str) {
    payload["execution_may_have_occurred"] = json!(true);
    payload["blind_replay_safe"] = json!(false);
    payload["next_action"] = json!(next_action);
    payload["follow_up_effectful_operation"] = json!("new_operation_id_required");
}

fn add_confirmed_not_executed_guidance(payload: &mut Value) {
    payload["execution_may_have_occurred"] = json!(false);
    payload["blind_replay_safe"] = json!(false);
    payload["next_action"] = json!("retry_with_new_operation_id_if_still_needed");
    payload["follow_up_effectful_operation"] = json!("new_operation_id_required");
}

fn hub_error_to_mcp(error: HubCommandError) -> McpError {
    let (message, code, blocking_operation_id) = match error {
        HubCommandError::AgentOffline => ("Agent is offline", "agent_offline", None),
        HubCommandError::Busy => ("Device is busy", "busy", None),
        HubCommandError::DeviceIndeterminate { operation_id } => (
            "Operation outcome is indeterminate; execution may already have occurred",
            "device_indeterminate",
            Some(operation_id),
        ),
        HubCommandError::MutationResumeRequired { operation_id } => (
            "Local-user mutation resume is required before effectful work can continue",
            "mutation_resume_required",
            Some(operation_id),
        ),
        HubCommandError::Indeterminate => (
            "Operation outcome is indeterminate; execution may already have occurred",
            "device_indeterminate",
            None,
        ),
        HubCommandError::CancelledBeforeDispatch => (
            "Operation was cancelled before dispatch",
            "cancelled_before_dispatch",
            None,
        ),
        HubCommandError::ConfirmedNotExecuted => (
            "Hub proved the operation was not delivered to the Agent",
            "confirmed_not_executed",
            None,
        ),
        HubCommandError::SemanticConstraintSnapshotStale => (
            "Semantic authorization snapshot changed before dispatch",
            "semantic_constraint_snapshot_stale",
            None,
        ),
        HubCommandError::EphemeralRef(error) => {
            return McpError::invalid_request(
                "Process output reference is stale or unavailable",
                Some(json!({"code": error.safe_error_code()})),
            );
        }
        HubCommandError::GrantSigningUnavailable => {
            return McpError::internal_error(
                "Grant signing is temporarily unavailable",
                Some(json!({"code": "grant_signing_unavailable"})),
            );
        }
        HubCommandError::Remote(code) => {
            let message = match code {
                crate::v2_m0::DeviceErrorCode::WorkingDirectoryDenied => {
                    "Working directory is outside the allowed roots"
                }
                crate::v2_m0::DeviceErrorCode::WorkingDirectoryInvalid => {
                    "Working directory is invalid"
                }
                crate::v2_m0::DeviceErrorCode::InvalidTimeout => {
                    "Timeout is outside the allowed range"
                }
                crate::v2_m0::DeviceErrorCode::InvalidProgram => "Program is invalid",
                crate::v2_m0::DeviceErrorCode::ProgramDenied => "Program is not allowed",
                crate::v2_m0::DeviceErrorCode::TooManyArguments => {
                    "Process argument limit was exceeded"
                }
                crate::v2_m0::DeviceErrorCode::EnvironmentKeyDenied => {
                    "Environment variable is not allowed"
                }
                crate::v2_m0::DeviceErrorCode::InvalidEnvironment => "Environment is invalid",
                crate::v2_m0::DeviceErrorCode::TooManyEnvironmentEntries => {
                    "Environment entry limit was exceeded"
                }
                crate::v2_m0::DeviceErrorCode::ProcessSpawnFailed => "Process could not be started",
                crate::v2_m0::DeviceErrorCode::ExecutionBudgetExceeded => {
                    "Requested operation cannot fit the configured backend execution budget"
                }
                code if code.is_browser_refusal() => "Browser operation was refused",
                _ => "Device operation was rejected or could not be completed",
            };
            let safe_code = code.safe_code();
            return McpError::invalid_request(message, Some(refusal_data(safe_code)));
        }
        HubCommandError::SessionSuperseded => {
            ("Device session was superseded", "session_superseded", None)
        }
        HubCommandError::SessionClosed => ("Device session closed", "session_closed", None),
        HubCommandError::OperationReplay => {
            ("Operation replay was rejected", "operation_replay", None)
        }
        HubCommandError::UnknownOperation => ("Operation is unknown", "unknown_operation", None),
        HubCommandError::Rejected => (
            "Device operation was rejected or could not be completed",
            "rejected",
            None,
        ),
        HubCommandError::UnexpectedResult => (
            "Device operation returned an unexpected result",
            "unexpected_result",
            None,
        ),
    };
    let mut data = json!({"code": code});
    if let Some(operation_id) = blocking_operation_id.as_deref() {
        data["blocking_operation_id"] = json!(operation_id);
    }
    if code == "device_indeterminate" {
        add_indeterminate_guidance(
            &mut data,
            if blocking_operation_id.is_some() {
                "get_operation_then_reconcile"
            } else {
                "inspect_reconciliation_status"
            },
        );
    } else if code == "mutation_resume_required" {
        add_mutation_resume_guidance(&mut data);
    } else if code == "confirmed_not_executed" {
        add_confirmed_not_executed_guidance(&mut data);
    }
    add_refusal_remediation(&mut data, code);
    McpError::invalid_request(message, Some(data))
}

fn capability_not_authorized_error() -> McpError {
    semantic_refusal_error(
        "Device capability is not authorized",
        "capability_not_authorized",
    )
}

fn operation_cancelled_error() -> McpError {
    McpError::invalid_request(
        "Tool call was cancelled",
        Some(json!({"code": "operation_cancelled"})),
    )
}

fn execution_error_response(error: McpError) -> CallToolResponse {
    CallToolResult::error(vec![ContentBlock::text(
        execution_error_payload(error).to_string(),
    )])
    .into()
}

fn execution_error_payload(error: McpError) -> Value {
    let code = error
        .data
        .as_ref()
        .and_then(|value| value.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("internal_failure");
    let mut payload = json!({
        "type": "tool_error",
        "code": code,
        "message": error.message,
        "retry_safe": false,
    });
    if let Some(operation_id) = error
        .data
        .as_ref()
        .and_then(|value| value.get("operation_id"))
        .and_then(Value::as_str)
    {
        payload["operation_id"] = json!(operation_id);
    }
    let blocking_operation_id = error
        .data
        .as_ref()
        .and_then(|value| value.get("blocking_operation_id"))
        .and_then(Value::as_str);
    if let Some(operation_id) = blocking_operation_id {
        payload["blocking_operation_id"] = json!(operation_id);
    }
    if code == "device_indeterminate" {
        add_indeterminate_guidance(
            &mut payload,
            if blocking_operation_id.is_some() {
                "get_operation_then_reconcile"
            } else {
                "inspect_reconciliation_status"
            },
        );
    } else if code == "mutation_resume_required" {
        add_mutation_resume_guidance(&mut payload);
    } else if code == "confirmed_not_executed" {
        add_confirmed_not_executed_guidance(&mut payload);
    }
    add_refusal_remediation(&mut payload, code);
    payload
}

fn tool_capability(name: &str) -> Option<DeviceCapability> {
    match name {
        TOOL_LIST_APPS => Some(DeviceCapability::ListApplications),
        TOOL_GET_SCREEN_SIZE => Some(DeviceCapability::ScreenGeometry),
        TOOL_SCREENSHOT => Some(DeviceCapability::Screenshot),
        TOOL_CLICK => Some(DeviceCapability::PointerClick),
        TOOL_DRAG => Some(DeviceCapability::PointerDrag),
        TOOL_TYPE_TEXT => Some(DeviceCapability::TypeText),
        TOOL_EXECUTE_PROCESS => Some(DeviceCapability::ExecuteProcess),
        TOOL_SHELL => Some(DeviceCapability::Shell),
        TOOL_READ_PROCESS_OUTPUT => Some(DeviceCapability::ReadProcessOutput),
        TOOL_MANAGED_JOB_START | TOOL_MANAGED_JOB_RENEW | TOOL_MANAGED_JOB_STOP => {
            Some(DeviceCapability::ManagedJobControl)
        }
        TOOL_MANAGED_JOB_STATUS | TOOL_MANAGED_JOB_OUTPUT => {
            Some(DeviceCapability::ManagedJobObserve)
        }
        TOOL_PLAYWRIGHT_TEST_START | TOOL_PLAYWRIGHT_TEST_STOP => {
            Some(DeviceCapability::PlaywrightTestControl)
        }
        TOOL_PLAYWRIGHT_TEST_STATUS | TOOL_PLAYWRIGHT_TEST_OUTPUT => {
            Some(DeviceCapability::PlaywrightTestObserve)
        }
        TOOL_READ_FILE => Some(DeviceCapability::ReadFile),
        TOOL_LIST_DIRECTORY => Some(DeviceCapability::ListDirectory),
        TOOL_STORAGE_CAPACITY => Some(DeviceCapability::StorageCapacity),
        TOOL_WRITE_WORKSPACE_FILE => Some(DeviceCapability::WriteWorkspaceFile),
        TOOL_LIST_WINDOWS => Some(DeviceCapability::ListWindows),
        TOOL_LAUNCH_APPLICATION => Some(DeviceCapability::LaunchApplication),
        TOOL_INSPECT_WINDOW => Some(DeviceCapability::InspectWindow),
        TOOL_VERIFY_UI_STATE => Some(DeviceCapability::VerifyUiState),
        TOOL_TERMINATE_APPLICATION => Some(DeviceCapability::TerminateApplication),
        TOOL_ACTIVATE_WINDOW => Some(DeviceCapability::ActivateWindow),
        TOOL_SET_WINDOW_FRAME => Some(DeviceCapability::SetWindowFrame),
        TOOL_INVOKE_MENU => Some(DeviceCapability::InvokeMenu),
        TOOL_KEYBOARD_INPUT => Some(DeviceCapability::KeyboardInput),
        TOOL_SCROLL => Some(DeviceCapability::Scroll),
        TOOL_CLIPBOARD_READ => Some(DeviceCapability::ClipboardRead),
        TOOL_CLIPBOARD_WRITE => Some(DeviceCapability::ClipboardWrite),
        TOOL_GET_POINTER_POSITION => Some(DeviceCapability::PointerPosition),
        TOOL_MOVE_POINTER => Some(DeviceCapability::MovePointer),
        TOOL_SET_UI_VALUE => Some(DeviceCapability::SetUiValue),
        TOOL_CAPTURE_REGION => Some(DeviceCapability::CaptureRegion),
        TOOL_EXPAND_INTERACTION_SCOPE => Some(DeviceCapability::DesktopScope),
        TOOL_BROWSER_PREPARE => Some(DeviceCapability::BrowserPrepare),
        TOOL_BROWSER_BIND | TOOL_BROWSER_INSPECT => Some(DeviceCapability::BrowserInspect),
        TOOL_BROWSER_NAVIGATE => Some(DeviceCapability::BrowserNavigate),
        TOOL_BROWSER_CLICK => Some(DeviceCapability::BrowserClick),
        TOOL_BROWSER_TYPE => Some(DeviceCapability::BrowserType),
        TOOL_BROWSER_DIALOG => Some(DeviceCapability::BrowserDialog),
        TOOL_BROWSER_POINTER => Some(DeviceCapability::BrowserPointer),
        TOOL_BROWSER_STAGE_UPLOAD_FILE | TOOL_BROWSER_UPLOAD_FILE => {
            Some(DeviceCapability::BrowserUploadFile)
        }
        TOOL_BROWSER_DOWNLOAD => Some(DeviceCapability::BrowserDownload),
        _ => None,
    }
}

fn all_tools() -> Vec<Tool> {
    let mut tools = vec![
        Tool::new(
            TOOL_OPEN_INTERACTION_CONTEXT,
            "Open bounded CUMG workflow state for stateful Computer Use. The opaque context id is not authorization.",
            object_schema(vec![], &[]),
        )
        .with_annotations(ToolAnnotations::new().read_only(false).idempotent(false)),
        Tool::new(
            TOOL_CLOSE_INTERACTION_CONTEXT,
            "Invalidate one interaction context and all CUMG-scoped refs owned by the authenticated principal/device.",
            object_schema(vec![("context_id", interaction_context_id_schema())], &["context_id"]),
        )
        .with_annotations(ToolAnnotations::new().destructive(false).idempotent(true)),
        Tool::new(
            TOOL_BROWSER_PREPARE,
            "Explicitly prepare a browser route inside the current InteractionContext. Existing-profile setup remains backend/operator-authorized; CUMG accepts no approval artifact.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("allow_launch", boolean_schema()),
                    ("profile_mode", browser_profile_mode_schema()),
                    ("profile_name", browser_profile_name_schema()),
                ],
                &["context_id", "process_id", "allow_launch", "profile_mode"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_BIND,
            "Bind one exact native browser window and mint CUMG target/tab refs. Heuristic bindings are refused and raw backend ids are never returned.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                ],
                &["context_id", "process_id", "window_id"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_BROWSER_INSPECT,
            "Read a fresh semantic snapshot for one exact CUMG browser tab. Fresh snapshots invalidate older page refs; continuation refs are single-use.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("scope_ref", scoped_ref_schema()),
                    ("query", browser_query_schema()),
                    ("continuation_ref", scoped_ref_schema()),
                    ("include_screenshot", boolean_schema()),
                ],
                &["context_id", "target_ref", "tab_ref", "include_screenshot"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_BROWSER_NAVIGATE,
            "Navigate one exact CUMG browser tab to an http(s) URL. Successful navigation invalidates page/dialog refs and requires a fresh snapshot.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("url", browser_url_schema()),
                ],
                &["context_id", "target_ref", "tab_ref", "url"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_CLICK,
            "Click through an exact browser tab using either a current typed element ref or explicit trusted viewport coordinates. No automatic input-route or foreground fallback is performed.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("target", browser_click_target_schema()),
                    ("input_route", browser_input_route_schema()),
                ],
                &["context_id", "target_ref", "tab_ref", "target", "input_route"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_TYPE,
            "Type bounded text through a current typed browser element ref. Trusted-input refusal is returned as a semantic refusal and never causes an automatic route switch.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("text", browser_text_or_empty_schema()),
                    ("mode", browser_type_mode_schema()),
                    ("replace", boolean_schema()),
                ],
                &["context_id", "target_ref", "tab_ref", "element_ref", "text", "mode", "replace"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_DIALOG,
            "Inspect or explicitly resolve a page-owned JavaScript dialog on one exact browser tab. Inspect mints an opaque CUMG dialog ref; background refusal never triggers automatic foreground retry.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("dialog_ref", scoped_ref_schema()),
                    ("action", browser_dialog_action_schema()),
                    ("prompt_text", browser_prompt_text_schema()),
                    ("delivery", browser_dialog_delivery_schema()),
                ],
                &["context_id", "target_ref", "tab_ref", "action", "delivery"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_POINTER,
            "Perform a typed pointer action through a current semantic browser ref. Scroll accepts only refs with scroll/pointer authority; no desktop escalation or route fallback is performed.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("action", browser_pointer_action_schema()),
                    ("destination_ref", scoped_ref_schema()),
                    ("delta_x", browser_scroll_delta_schema()),
                    ("delta_y", browser_scroll_delta_schema()),
                    ("input_route", browser_input_route_schema()),
                ],
                &["context_id", "target_ref", "tab_ref", "element_ref", "action", "delta_x", "delta_y", "input_route"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_STAGE_UPLOAD_FILE,
            "Stage one bounded browser-upload payload on the Agent and return an opaque CUMG file ref. No local filesystem path is accepted or returned.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("file_name", json!({"type":"string","minLength":1,"maxLength":MAX_BROWSER_UPLOAD_NAME_BYTES})),
                    ("data_base64", json!({"type":"string","minLength":1,"maxLength":MAX_BROWSER_UPLOAD_BASE64_BYTES})),
                ],
                &["context_id", "file_name", "data_base64"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_UPLOAD_FILE,
            "Assign previously staged opaque CUMG file refs to an exact current file-input semantic ref. No backend ids or local paths are accepted.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("file_refs", bounded_array_schema(scoped_ref_schema(), 1, MAX_BROWSER_UPLOAD_FILES as u64)),
                ],
                &["context_id", "target_ref", "tab_ref", "element_ref", "file_refs"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_BROWSER_DOWNLOAD,
            "Trigger one exact browser download into Agent-private staging and return a bounded opaque CUMG result ref plus bytes. No host destination path is accepted or returned.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("target_ref", scoped_ref_schema()),
                    ("tab_ref", scoped_ref_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("destination_name", json!({"type":"string","minLength":1,"maxLength":MAX_BROWSER_DOWNLOAD_NAME_BYTES})),
                    ("max_bytes", json!({"type":"integer","minimum":1,"maximum":MAX_BROWSER_DOWNLOAD_BYTES})),
                    ("overwrite", json!({"type":"boolean"})),
                ],
                &["context_id", "target_ref", "tab_ref", "element_ref", "destination_name", "max_bytes", "overwrite"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_LIST_APPS,
            "List applications through the enrolled computer-use backend.",
            object_schema(vec![], &[]),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_GET_SCREEN_SIZE,
            "Read desktop screen geometry through the enrolled computer-use backend.",
            object_schema(vec![], &[]),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_SCREENSHOT,
            "Capture the enrolled device desktop as a bounded PNG image. Requires an explicitly desktop-scoped interaction context.",
            object_schema(
                vec![("context_id", interaction_context_id_schema())],
                &["context_id"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_CLICK,
            "Click through the enrolled computer-use backend. Optional post_verify checks bounded predicates on the same exact contextual window after a completed click; separate authorization and operation evidence, no automatic retry.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("post_verify", post_verify_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("action", ui_element_action_schema()),
                    ("button", pointer_button_schema()),
                    ("coordinate_space", pointer_coordinate_space_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("click_count", bounded_positive_integer_schema(3)),
                    ("modifiers", keyboard_modifiers_schema()),
                    ("delivery", delivery_mode_schema()),
                ],
                &[],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_DRAG,
            "Drag the desktop pointer through the enrolled computer-use backend.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("from_x", signed_integer_schema()),
                    ("from_y", signed_integer_schema()),
                    ("to_x", signed_integer_schema()),
                    ("to_y", signed_integer_schema()),
                    ("duration_ms", bounded_nonnegative_integer_schema(10_000)),
                    ("coordinate_space", pointer_coordinate_space_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("button", pointer_button_schema()),
                    ("modifiers", keyboard_modifiers_schema()),
                    ("delivery", delivery_mode_schema()),
                    ("steps", bounded_positive_integer_schema(200)),
                ],
                &["from_x", "from_y", "to_x", "to_y", "duration_ms"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_TYPE_TEXT,
            "Type text through the enrolled computer-use backend. Optional post_verify checks bounded predicates on the same exact contextual window after completed input; separate authorization and operation evidence, no automatic retry.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("post_verify", post_verify_schema()),
                    ("text", bounded_text_schema()),
                    ("target_kind", input_target_kind_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("delivery", delivery_mode_schema()),
                    ("delay_ms", bounded_nonnegative_integer_schema(200)),
                ],
                &["text"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_GET_OPERATION,
            "Read durable owner-scoped status for a prior effectful operation without replaying it. Process/shell may include bounded output; desktop/browser recovery is status-only and retains no raw GUI/browser payload.",
            object_schema(vec![("operation_id", operation_id_schema())], &["operation_id"]),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_CUMG_STATUS,
            "Return the unified privacy-bounded CUMG runtime status. Strictly read-only: it never grants authority, clears quarantine, resumes Handoff, starts recovery, or replays work.",
            object_schema(vec![], &[]),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).idempotent(true)),
        Tool::new(
            TOOL_READ_PROCESS_OUTPUT,
            "Read a bounded stable byte range from short-lived process/shell output previously omitted by the 16 KiB inline result. The opaque output_ref is owner/device/operation scoped, expires, and does not survive Agent restart.",
            object_schema(
                vec![
                    (
                        "output_ref",
                        json!({"type":"string","minLength":1,"maxLength":512}),
                    ),
                    ("offset", json!({"type":"integer","minimum":0})),
                    (
                        "max_bytes",
                        bounded_positive_integer_schema(
                            DEFAULT_MAX_AGENT_EPHEMERAL_READ_BYTES as u64,
                        ),
                    ),
                ],
                &["output_ref"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_MANAGED_JOB_START,
            "Start an explicitly managed long-running developer process from structured argv only. This is separate Dangerous authority from execute_process/shell, has a hard lifetime plus renewable lease, and never accepts free-form shell text. Supply operation_id so lost responses can be inspected without replay.",
            object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    ("program", string_schema()),
                    ("args", array_schema(string_schema())),
                    ("cwd", string_schema()),
                    ("env", string_map_schema()),
                    (
                        "hard_lifetime_ms",
                        bounded_positive_integer_schema(MAX_MANAGED_JOB_LIFETIME_MS),
                    ),
                ],
                &["program", "cwd", "hard_lifetime_ms"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_MANAGED_JOB_STATUS,
            "Read owner-scoped status for one opaque managed-job reference. The reference is bound to the authenticated principal and exact Agent session fence.",
            object_schema(
                vec![(
                    "job_ref",
                    json!({"type":"string","minLength":1,"maxLength":128}),
                )],
                &["job_ref"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_MANAGED_JOB_OUTPUT,
            "Read a bounded stdout/stderr range from one owner-scoped managed job. Output is returned inline as base64 with explicit absolute offsets and truncation/gap metadata.",
            object_schema(
                vec![
                    (
                        "job_ref",
                        json!({"type":"string","minLength":1,"maxLength":128}),
                    ),
                    (
                        "stream",
                        json!({"type":"string","enum":["stdout","stderr"]}),
                    ),
                    ("offset", json!({"type":"integer","minimum":0})),
                    (
                        "max_bytes",
                        bounded_positive_integer_schema(
                            MAX_MANAGED_JOB_OUTPUT_READ_BYTES as u64,
                        ),
                    ),
                ],
                &["job_ref", "stream"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_MANAGED_JOB_RENEW,
            "Renew the short-lived control lease for an existing managed job after a fresh exact Dangerous-capability authorization. Renewal never extends the job beyond its original hard lifetime.",
            object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    (
                        "job_ref",
                        json!({"type":"string","minLength":1,"maxLength":128}),
                    ),
                    (
                        "lease_ms",
                        bounded_positive_integer_schema(MAX_MANAGED_JOB_LEASE_MS),
                    ),
                ],
                &["job_ref", "lease_ms"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_MANAGED_JOB_STOP,
            "Request termination of one owner-scoped managed job. Success is returned only after the Agent proves the supervised process domain is terminal; ambiguous termination follows the existing Indeterminate/no-replay path.",
            object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    (
                        "job_ref",
                        json!({"type":"string","minLength":1,"maxLength":128}),
                    ),
                ],
                &["job_ref"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_PLAYWRIGHT_TEST_START,
            "Start a sandboxed Playwright test run through a separately authorized container-runtime provider. The sandbox uses network none, an ephemeral browser/home context, a read-only approved workspace, a private artifact mount, fixed Playwright argv, and no inherited Agent environment. No shell/runtime argument passthrough is accepted.",
            object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    ("workspace", string_schema()),
                    (
                        "test_paths",
                        json!({
                            "type":"array",
                            "minItems":1,
                            "maxItems":MAX_PLAYWRIGHT_TEST_PATHS,
                            "items":{
                                "type":"string",
                                "minLength":1,
                                "maxLength":MAX_PLAYWRIGHT_TEST_PATH_BYTES
                            }
                        }),
                    ),
                    (
                        "project",
                        json!({"type":"string","minLength":1,"maxLength":MAX_PLAYWRIGHT_PROJECT_BYTES}),
                    ),
                    (
                        "grep",
                        json!({"type":"string","minLength":1,"maxLength":MAX_PLAYWRIGHT_GREP_BYTES}),
                    ),
                    (
                        "workers",
                        bounded_positive_integer_schema(u64::from(MAX_PLAYWRIGHT_WORKERS)),
                    ),
                    (
                        "hard_lifetime_ms",
                        bounded_positive_integer_schema(MAX_PLAYWRIGHT_TEST_LIFETIME_MS),
                    ),
                ],
                &["workspace", "test_paths", "hard_lifetime_ms"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_PLAYWRIGHT_TEST_STATUS,
            "Read owner-scoped status and bounded artifact metadata for one opaque sandboxed Playwright test reference.",
            object_schema(
                vec![(
                    "test_ref",
                    json!({"type":"string","minLength":1,"maxLength":128}),
                )],
                &["test_ref"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_PLAYWRIGHT_TEST_OUTPUT,
            "Read a bounded stdout/stderr range from one sandboxed Playwright test. The host artifact path and private Agent locator are never exposed.",
            object_schema(
                vec![
                    (
                        "test_ref",
                        json!({"type":"string","minLength":1,"maxLength":128}),
                    ),
                    (
                        "stream",
                        json!({"type":"string","enum":["stdout","stderr"]}),
                    ),
                    ("offset", json!({"type":"integer","minimum":0})),
                    (
                        "max_bytes",
                        bounded_positive_integer_schema(
                            MAX_PLAYWRIGHT_OUTPUT_READ_BYTES as u64,
                        ),
                    ),
                ],
                &["test_ref", "stream"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_PLAYWRIGHT_TEST_STOP,
            "Request termination of one sandboxed Playwright test. Success is returned only after the supervised container-runtime process is proven terminal; ambiguous termination follows the existing Indeterminate/no-replay safety path.",
            object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    (
                        "test_ref",
                        json!({"type":"string","minLength":1,"maxLength":128}),
                    ),
                ],
                &["test_ref"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_EXECUTE_PROCESS,
            "Execute a bounded structured local process. The child environment is cleared, then only the Agent service's allowlisted environment is inherited; PATH can therefore differ from an interactive/login shell and caller env cannot override PATH. Use an absolute executable path when a program is outside the Agent service PATH. Ordinary descendants remaining in the supervised process group/Job Object are cleaned when the operation ends; this is not a persistent service launcher. Supply operation_id before long-running or mutating work so a lost response can be recovered with get_operation; lookup never replays the process.",
            execution_environment_object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    ("program", string_schema()),
                    ("args", array_schema(string_schema())),
                    ("cwd", string_schema()),
                    ("env", string_map_schema()),
                    ("timeout_ms", positive_integer_schema()),
                ],
                &["program", "cwd", "timeout_ms"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_SHELL,
            "Execute a bounded free-form shell command. On Windows the dialect is exactly cmd.exe /D /S /C (use %NAME% for available environment variables; do not wrap the entire command in an extra quote pair); on Unix it is /bin/sh -c. The child environment is cleared, then only the Agent service's allowlisted environment is inherited; no login/interactive profile is sourced, PATH can differ from a terminal session, and caller env cannot override PATH. Use an absolute executable path when a command is outside the Agent service PATH. Ordinary descendants remaining in the supervised process group/Job Object are cleaned when the operation ends; nohup/backgrounding is not a supported persistence mechanism. Supply operation_id before long-running or mutating work so a lost response can be recovered with get_operation; lookup never replays the shell command.",
            execution_environment_object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    ("command", string_schema()),
                    ("cwd", string_schema()),
                    ("env", string_map_schema()),
                    ("timeout_ms", positive_integer_schema()),
                ],
                &["command", "cwd", "timeout_ms"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_READ_FILE,
            "Read a bounded stateless byte range from a file under an Agent-approved filesystem root. offset defaults to 0; max_bytes defaults to the 8 KiB carrier-safe limit. Each call is an independent observation, not a snapshot continuation.",
            object_schema(
                vec![
                    ("path", string_schema()),
                    ("offset", json!({"type":"integer","minimum":0})),
                    (
                        "max_bytes",
                        bounded_positive_integer_schema(DEFAULT_MAX_FILE_BYTES as u64),
                    ),
                ],
                &["path"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_STORAGE_CAPACITY,
            "Read available bytes on the Agent state and temporary filesystems. No paths or writes; null means unavailable. Current observation only, not historical execution evidence.",
            object_schema(vec![], &[]),
        ).with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_LIST_DIRECTORY,
            "List a deterministic bounded page from a directory under an Agent-approved filesystem root. Pass the prior next_cursor as after to continue. Pagination is stateless and assumes directory contents remain stable between calls; oversized scans fail closed.",
            object_schema(
                vec![("path", string_schema()), ("after", string_schema())],
                &["path"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_WRITE_WORKSPACE_FILE,
            "Atomically create or replace one regular file under an operator-approved writable workspace root without shell authority. Creation requires expected_absent=true. Replacement requires expected_sha256 for compare-and-swap. Payload is base64 and capped at 32 KiB raw. Supply operation_id for durable recovery; never blindly replay an unknown outcome.",
            object_schema(
                vec![
                    ("operation_id", operation_id_schema()),
                    (
                        "path",
                        json!({
                            "type": "string",
                            "minLength": 1,
                            "maxLength": DEFAULT_MAX_WORKSPACE_PATH_BYTES
                        }),
                    ),
                    (
                        "data_base64",
                        json!({
                            "type": "string",
                            "minLength": 0,
                            "maxLength": DEFAULT_MAX_WORKSPACE_WRITE_BYTES.div_ceil(3) * 4
                        }),
                    ),
                    ("expected_absent", boolean_schema()),
                    (
                        "expected_sha256",
                        json!({
                            "type": "string",
                            "minLength": 64,
                            "maxLength": 64,
                            "pattern": "^[0-9a-f]{64}$"
                        }),
                    ),
                ],
                &["path", "data_base64"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_LIST_WINDOWS,
            "List top-level windows through the enrolled computer-use backend using a backend-neutral window model.",
            object_schema(
                vec![
                    ("process_id", positive_integer_schema()),
                    ("on_screen_only", boolean_schema()),
                ],
                &[],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_LAUNCH_APPLICATION,
            "Launch an application through the enrolled computer-use backend using an opaque application identifier or display name.",
            object_schema(
                vec![
                    ("identifier", string_schema()),
                    ("name", string_schema()),
                    ("targets", array_schema(string_schema())),
                    ("new_instance", boolean_schema()),
                ],
                &[],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_INSPECT_WINDOW,
            "Inspect one exact top-level window as a bounded backend-neutral UI element snapshot. Set open_context=true to create a fresh window-scoped context and return its ID with usable scoped refs (omit context_id). Set include_screenshot=false for text-only inspection. Optional delta object: {} starts a compact baseline, base_snapshot_ref requests a smaller positional patch with entirely fresh refs or a full resync. No query or screenshot in delta mode.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("open_context", boolean_schema()),
                    ("delta", json!({"type":"object","properties":{"base_snapshot_ref":scoped_ref_schema()},"additionalProperties":false})),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("query", bounded_ui_query_schema()),
                    ("max_elements", bounded_positive_integer_schema(MAX_UI_ELEMENTS as u64)),
                    ("max_depth", bounded_positive_integer_schema(64)),
                    ("include_screenshot", boolean_schema()),
                ],
                &["process_id", "window_id"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_VERIFY_UI_STATE,
            "Verify bounded predicates against one exact window. Unknown never implies success.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("expect", bounded_array_schema(ui_predicate_schema(), 1, MAX_UI_PREDICATES as u64)),
                    ("timeout_ms", bounded_nonnegative_integer_schema(10_000)),
                    ("stable_samples", bounded_positive_integer_schema(5)),
                    ("include_screenshot", boolean_schema()),
                ],
                &["process_id", "window_id", "expect"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_TERMINATE_APPLICATION,
            "Force-terminate one exact process. Unsaved application state may be lost.",
            object_schema(
                vec![
                    ("process_id", positive_integer_schema()),
                    (
                        "application",
                        json!({
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RECOVERY_TARGET_TEXT_BYTES
                        }),
                    ),
                ],
                &["process_id", "application"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_ACTIVATE_WINDOW,
            "Persistently bring an application or exact window to the foreground. This intentionally steals foreground.",
            object_schema(
                vec![
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                ],
                &["process_id"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_SET_WINDOW_FRAME,
            "Set and verify an exact top-level window frame in desktop logical coordinates.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                    ("width", positive_integer_schema()),
                    ("height", positive_integer_schema()),
                ],
                &["process_id", "window_id", "x", "y", "width", "height"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_INVOKE_MENU,
            "Resolve and invoke an exact bounded application-menu path without pixel fallback.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("path", bounded_array_schema(bounded_menu_segment_schema(), 1, MAX_MENU_PATH_SEGMENTS as u64)),
                ],
                &["process_id", "window_id", "path"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_KEYBOARD_INPUT,
            "Send one bounded semantic key with optional modifiers using explicit background or foreground delivery.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("key", keyboard_key_schema()),
                    ("modifiers", keyboard_modifiers_schema()),
                    ("target_kind", input_target_kind_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("delivery", delivery_mode_schema()),
                ],
                &["key"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_SCROLL,
            "Scroll a focused window region, exact window point, or desktop point with explicit coordinate targeting.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("direction", scroll_direction_schema()),
                    ("granularity", scroll_granularity_schema()),
                    ("amount", bounded_positive_integer_schema(50)),
                    ("target_kind", scroll_target_kind_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                    ("delivery", delivery_mode_schema()),
                ],
                &["direction"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_CLIPBOARD_READ,
            "Read bounded clipboard type metadata and optionally privacy-sensitive plain text. Clipboard content is never telemetry.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("include_text", boolean_schema()),
                ],
                &[],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_CLIPBOARD_WRITE,
            "Replace the clipboard with bounded plain text. File/image clipboard writes require a future CUMG-issued file ref.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("text", clipboard_text_schema()),
                ],
                &["text"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_GET_POINTER_POSITION,
            "Read the current real pointer position. Requires an explicitly desktop-scoped interaction context.",
            object_schema(
                vec![("context_id", interaction_context_id_schema())],
                &["context_id"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_MOVE_POINTER,
            "Move the real OS pointer in desktop physical screenshot pixels.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                ],
                &["context_id", "x", "y"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_SET_UI_VALUE,
            "Set a bounded value on a UI element ref minted by inspect_window in the same interaction context.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("element_ref", scoped_ref_schema()),
                    ("value", bounded_text_or_empty_schema()),
                ],
                &["context_id", "process_id", "window_id", "element_ref", "value"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
        Tool::new(
            TOOL_CAPTURE_REGION,
            "Capture a bounded window-local region without hidden zoom-coordinate state.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("process_id", positive_integer_schema()),
                    ("window_id", positive_integer_schema()),
                    ("x", signed_integer_schema()),
                    ("y", signed_integer_schema()),
                    ("width", positive_integer_schema()),
                    ("height", positive_integer_schema()),
                ],
                &["process_id", "window_id", "x", "y", "width", "height"],
            ),
        )
        .with_annotations(ToolAnnotations::new().read_only(true)),
        Tool::new(
            TOOL_EXPAND_INTERACTION_SCOPE,
            "Explicitly and monotonically expand one authorized interaction context from window-scoped to desktop-scoped execution.",
            object_schema(
                vec![
                    ("context_id", interaction_context_id_schema()),
                    ("reason", bounded_reason_schema()),
                ],
                &["context_id", "reason"],
            ),
        )
        .with_annotations(ToolAnnotations::new().destructive(true).idempotent(true)),
    ];
    for tool in &mut tools {
        let capability = tool_capability(tool.name.as_ref());
        if capability.is_some_and(capability_supports_operation_recovery) {
            let schema = Arc::make_mut(&mut tool.input_schema);
            if let Some(Value::Object(properties)) = schema.get_mut("properties") {
                properties.insert("operation_id".into(), operation_id_schema());
            }
        }
        if capability.is_some_and(capability_accepts_audit) {
            let schema = Arc::make_mut(&mut tool.input_schema);
            if let Some(Value::Object(properties)) = schema.get_mut("properties") {
                properties.insert("operation_purpose".into(), json!({
                    "type": "string",
                    "enum": OperationPurposeV1::VALUES,
                    "description": "Optional v1 caller intent, not proof of execution, read-only status, or recovery authority. Never include command text or secrets."
                }));
                properties.insert("workflow_id".into(), audit_correlation_id_schema());
                properties.insert("workflow_step_id".into(), audit_correlation_id_schema());
                properties.insert(
                    "client_correlation_id".into(),
                    audit_correlation_id_schema(),
                );
            }
        }
    }
    tools
}

fn object_schema(properties: Vec<(&str, Value)>, required: &[&str]) -> Arc<JsonObject> {
    let properties: JsonObject = properties
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    let mut schema = JsonObject::new();
    schema.insert("type".into(), Value::String("object".into()));
    schema.insert("properties".into(), Value::Object(properties));
    schema.insert(
        "required".into(),
        Value::Array(
            required
                .iter()
                .map(|name| Value::String((*name).to_owned()))
                .collect(),
        ),
    );
    schema.insert("additionalProperties".into(), Value::Bool(false));
    Arc::new(schema)
}

fn audit_correlation_id_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": crate::v2_execution_safety::MAX_AUDIT_CORRELATION_ID_BYTES,
        "pattern": "^[A-Za-z0-9_.:-]+$"
    })
}

fn operation_id_schema() -> Value {
    json!({
        "type": "string",
        "pattern": "^op_[0-9a-f]{32}$",
        "description": "Optional caller-retained recovery ID. For each new effectful execution, generate a fresh cryptographically secure random 128-bit value before the call, encode it as op_ plus 32 lowercase hexadecimal characters, and retain it for get_operation if the response is lost. Never hand-author, use patterned/counter values, or reuse an earlier operation_id."
    })
}

fn interaction_context_id_schema() -> Value {
    json!({
        "type": "string",
        "pattern": "^ctx_[0-9a-f]{32}$"
    })
}

fn scoped_ref_schema() -> Value {
    json!({
        "type": "string",
        "pattern": "^ref_[0-9a-f]{32}$"
    })
}

fn browser_profile_mode_schema() -> Value {
    enum_string_schema(&["isolated_new", "isolated_named", "existing_profile"])
}

fn browser_profile_name_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_BROWSER_PROFILE_NAME_BYTES })
}

fn browser_query_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_BROWSER_QUERY_BYTES })
}

fn browser_url_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_BROWSER_URL_BYTES })
}

fn browser_text_or_empty_schema() -> Value {
    json!({ "type": "string", "maxLength": MAX_BROWSER_TEXT_BYTES })
}

fn browser_prompt_text_schema() -> Value {
    json!({ "type": "string", "maxLength": MAX_BROWSER_PROMPT_TEXT_BYTES })
}

fn browser_input_route_schema() -> Value {
    enum_string_schema(&["trusted", "dom_event"])
}

fn browser_type_mode_schema() -> Value {
    enum_string_schema(&["insert_text", "keystrokes"])
}

fn browser_dialog_action_schema() -> Value {
    enum_string_schema(&["inspect", "accept", "dismiss"])
}

fn browser_dialog_delivery_schema() -> Value {
    enum_string_schema(&["background", "foreground"])
}

fn browser_pointer_action_schema() -> Value {
    enum_string_schema(&["hover", "right_click", "double_click", "scroll", "drag"])
}

fn browser_scroll_delta_schema() -> Value {
    json!({
        "type": "integer",
        "minimum": -(MAX_BROWSER_SCROLL_DELTA_CSS_PX as i64),
        "maximum": MAX_BROWSER_SCROLL_DELTA_CSS_PX
    })
}

fn browser_click_target_schema() -> Value {
    json!({
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "kind": {"const": "element"},
                    "element_ref": scoped_ref_schema()
                },
                "required": ["kind", "element_ref"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {
                    "kind": {"const": "viewport_css"},
                    "x": {"type": "integer"},
                    "y": {"type": "integer"}
                },
                "required": ["kind", "x", "y"],
                "additionalProperties": false
            }
        ]
    })
}

fn bounded_reason_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": 200 })
}

fn bounded_text_or_empty_schema() -> Value {
    json!({ "type": "string", "maxLength": MAX_TYPE_TEXT_BYTES })
}

fn string_schema() -> Value {
    json!({ "type": "string", "minLength": 1 })
}

fn enum_string_schema(values: &[&str]) -> Value {
    json!({ "type": "string", "enum": values })
}

fn pointer_button_schema() -> Value {
    enum_string_schema(&["left", "right", "middle"])
}

fn pointer_coordinate_space_schema() -> Value {
    enum_string_schema(&["desktop_physical", "window_physical"])
}

fn ui_element_action_schema() -> Value {
    enum_string_schema(&["press", "open", "show_menu", "pick", "confirm", "cancel"])
}

fn delivery_mode_schema() -> Value {
    enum_string_schema(&["background", "foreground"])
}

fn input_target_kind_schema() -> Value {
    enum_string_schema(&["desktop", "window", "window_point", "element"])
}

fn scroll_target_kind_schema() -> Value {
    enum_string_schema(&["window", "window_point", "desktop_point"])
}

fn keyboard_modifier_schema() -> Value {
    enum_string_schema(&["meta", "shift", "alt", "control", "function"])
}

fn keyboard_modifiers_schema() -> Value {
    bounded_array_schema(keyboard_modifier_schema(), 0, MAX_KEYBOARD_MODIFIERS as u64)
}

fn scroll_direction_schema() -> Value {
    enum_string_schema(&["up", "down", "left", "right"])
}

fn scroll_granularity_schema() -> Value {
    enum_string_schema(&["line", "page"])
}

fn keyboard_key_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": 16 })
}

fn bounded_menu_segment_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_MENU_SEGMENT_BYTES })
}

fn clipboard_text_schema() -> Value {
    json!({ "type": "string", "maxLength": MAX_CLIPBOARD_TEXT_BYTES })
}

fn array_schema(items: Value) -> Value {
    json!({ "type": "array", "items": items })
}

fn execution_environment_contract_schema() -> Value {
    json!({
        "profile": "constrained",
        "child_environment_reset": true,
        "environment_inheritance": "allowlisted_agent_service_environment",
        "path_inheritance": "agent_service_environment_if_present",
        "caller_path_override": false,
        "login_profile_loading": false,
        "missing_executable_next_action": "use_absolute_executable_path",
        "authority": "non_authoritative"
    })
}

fn execution_environment_object_schema(
    properties: Vec<(&str, Value)>,
    required: &[&str],
) -> Arc<JsonObject> {
    let schema = object_schema(properties, required);
    let mut schema = (*schema).clone();
    schema.insert(
        "x-cumg-execution-environment".into(),
        execution_environment_contract_schema(),
    );
    Arc::new(schema)
}

fn string_map_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": { "type": "string" },
        "description": "Caller-supplied environment is allowlisted. PATH is inherited only from the Agent service environment and cannot be overridden through this map."
    })
}

fn bounded_text_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_TYPE_TEXT_BYTES })
}

fn signed_integer_schema() -> Value {
    json!({ "type": "integer" })
}

fn positive_integer_schema() -> Value {
    json!({ "type": "integer", "minimum": 1 })
}

fn bounded_positive_integer_schema(maximum: u64) -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": maximum })
}

fn bounded_nonnegative_integer_schema(maximum: u64) -> Value {
    json!({ "type": "integer", "minimum": 0, "maximum": maximum })
}

fn boolean_schema() -> Value {
    json!({ "type": "boolean" })
}

fn bounded_ui_query_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_UI_QUERY_BYTES })
}

fn bounded_array_schema(items: Value, minimum: u64, maximum: u64) -> Value {
    json!({ "type": "array", "items": items, "minItems": minimum, "maxItems": maximum })
}

fn ui_role_schema() -> Value {
    json!({
        "type": "string",
        "enum": [
            "window", "button", "text", "text_field", "checkbox", "radio_button",
            "link", "menu", "menu_item", "toolbar", "tab", "list", "list_item",
            "table", "row", "cell", "group", "image", "slider"
        ]
    })
}

fn ui_selector_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "role": ui_role_schema(),
            "label_contains": bounded_ui_query_schema()
        },
        "additionalProperties": false
    })
}

fn ui_rect_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "x": {"type":"integer"},
            "y": {"type":"integer"},
            "width": {"type":"integer","minimum":1},
            "height": {"type":"integer","minimum":1}
        },
        "required": ["x","y","width","height"],
        "additionalProperties": false
    })
}

fn post_verify_schema() -> Value {
    Value::Object(
        (*object_schema(
            vec![
                (
                    "expect",
                    bounded_array_schema(ui_predicate_schema(), 1, MAX_UI_PREDICATES as u64),
                ),
                ("timeout_ms", bounded_nonnegative_integer_schema(10_000)),
                ("stable_samples", bounded_positive_integer_schema(5)),
            ],
            &["expect"],
        ))
        .clone(),
    )
}

fn ui_predicate_schema() -> Value {
    json!({
        "oneOf": [
            {
                "type": "object",
                "properties": {"type":{"const":"window_exists"},"exists":{"type":"boolean"}},
                "required": ["type","exists"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {"type":{"const":"window_bounds"},"bounds":ui_rect_schema(),"tolerance_px":{"type":"integer","minimum":0,"maximum":100}},
                "required": ["type","bounds","tolerance_px"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {"type":{"const":"element_exists"},"selector":ui_selector_schema()},
                "required": ["type","selector"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {
                    "type":{"const":"element_state"},
                    "selector":ui_selector_schema(),
                    "enabled":{"type":"boolean"},
                    "selected":{"type":"boolean"},
                    "value_equals":{"type":"string","maxLength":MAX_TYPE_TEXT_BYTES}
                },
                "required": ["type","selector"],
                "additionalProperties": false
            }
        ]
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationIdArgs {
    operation_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextIdArgs {
    context_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScreenshotArgs {
    context_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpandInteractionScopeArgs {
    context_id: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetUiValueArgs {
    context_id: String,
    process_id: u32,
    window_id: u64,
    element_ref: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRegionArgs {
    context_id: Option<String>,
    process_id: u32,
    window_id: u64,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListWindowsArgs {
    process_id: Option<u32>,
    #[serde(default)]
    on_screen_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchApplicationArgs {
    identifier: Option<String>,
    name: Option<String>,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    new_instance: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectWindowArgs {
    context_id: Option<String>,
    delta: Option<WindowDeltaArgs>,
    #[serde(default)]
    open_context: bool,
    process_id: u32,
    window_id: u64,
    query: Option<String>,
    #[serde(default = "default_max_ui_elements")]
    max_elements: u32,
    #[serde(default = "default_max_ui_depth")]
    max_depth: u32,
    #[serde(default = "default_true")]
    include_screenshot: bool,
}

impl InspectWindowArgs {
    fn validate(&self) -> Result<(), McpError> {
        validate_window_args(self.process_id, self.window_id)?;
        if self.open_context && self.context_id.is_some() {
            return Err(McpError::invalid_params(
                "open_context and context_id are mutually exclusive",
                None,
            ));
        }
        if let Some(delta) = &self.delta {
            if (!self.open_context && self.context_id.is_none())
                || self.include_screenshot
                || self.query.is_some()
                || (self.open_context && delta.base_snapshot_ref.is_some())
                || delta.base_snapshot_ref.as_ref().is_some_and(|value| {
                    value.len() != 36
                        || !value.starts_with("ref_")
                        || !value[4..]
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
            {
                return Err(McpError::invalid_params(
                    "delta requires a text-only unfiltered contextual inspection and a valid optional base_snapshot_ref",
                    None,
                ));
            }
        }
        if self
            .query
            .as_ref()
            .is_some_and(|query| query.len() > MAX_UI_QUERY_BYTES)
            || self.max_elements == 0
            || (self.max_elements as usize) > MAX_UI_ELEMENTS
            || self.max_depth == 0
            || self.max_depth > 64
        {
            return Err(McpError::invalid_params(
                "Invalid window inspection bounds",
                None,
            ));
        }
        Ok(())
    }

    fn take_delta_request(&mut self) -> Option<WindowDeltaRequest> {
        self.delta.take().map(|args| WindowDeltaRequest {
            base_snapshot_ref: args.base_snapshot_ref,
            bounds: (self.max_elements, self.max_depth),
        })
    }

    fn into_command(self) -> DeviceCommand {
        if let Some(context_id) = self.context_id {
            DeviceCommand::InspectWindowContextual {
                context_id,
                process_id: self.process_id,
                window_id: self.window_id,
                query: self.query,
                max_elements: self.max_elements,
                max_depth: self.max_depth,
                include_screenshot: self.include_screenshot,
            }
        } else {
            DeviceCommand::InspectWindow {
                process_id: self.process_id,
                window_id: self.window_id,
                query: self.query,
                max_elements: self.max_elements,
                max_depth: self.max_depth,
                include_screenshot: self.include_screenshot,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyUiStateArgs {
    context_id: Option<String>,
    process_id: u32,
    window_id: u64,
    expect: Vec<UiPredicate>,
    #[serde(default = "default_verify_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_stable_samples")]
    stable_samples: u8,
    #[serde(default)]
    include_screenshot: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PostVerifyArgs {
    expect: Vec<UiPredicate>,
    #[serde(default = "default_verify_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_stable_samples")]
    stable_samples: u8,
}

impl PostVerifyArgs {
    fn into_command(self, action: &DeviceCommand) -> Result<DeviceCommand, McpError> {
        validate_ui_verification_bounds(&self.expect, self.timeout_ms, self.stable_samples)?;
        let (context_id, process_id, window_id) = match action {
            DeviceCommand::PointerClickAdvanced {
                context_id: Some(context_id),
                target:
                    PointerTarget::WindowPhysical {
                        process_id,
                        window_id,
                        ..
                    }
                    | PointerTarget::Element {
                        process_id,
                        window_id,
                        ..
                    },
                ..
            }
            | DeviceCommand::TypeTextAdvanced {
                context_id: Some(context_id),
                target:
                    InputTarget::Window {
                        process_id,
                        window_id: Some(window_id),
                    }
                    | InputTarget::WindowPoint {
                        process_id,
                        window_id,
                        ..
                    }
                    | InputTarget::Element {
                        process_id,
                        window_id,
                        ..
                    },
                ..
            } => (context_id.clone(), *process_id, *window_id),
            _ => {
                return Err(McpError::invalid_params(
                    "post_verify requires an exact contextual window target",
                    None,
                ));
            }
        };
        validate_window_args(process_id, window_id)?;
        Ok(DeviceCommand::VerifyUiStateContextual {
            context_id,
            process_id,
            window_id,
            predicates: self.expect,
            timeout_ms: self.timeout_ms,
            stable_samples: self.stable_samples,
            include_screenshot: false,
        })
    }
}

fn validate_ui_verification_bounds(
    expect: &[UiPredicate],
    timeout_ms: u64,
    stable_samples: u8,
) -> Result<(), McpError> {
    validate_ui_predicates(expect)?;
    if timeout_ms > 10_000 || !(1..=5).contains(&stable_samples) {
        return Err(McpError::invalid_params(
            "Invalid UI verification bounds",
            None,
        ));
    }
    Ok(())
}

fn post_verification_result(command: &DeviceCommand, result: DeviceResult) -> (bool, Value) {
    use crate::v2_m0::VerificationStatus;
    let normalized = command
        .ui_verification_contract()
        .and_then(|contract| contract.status(&result));
    if let (
        Some(status),
        DeviceResult::UiStateVerification {
            stable,
            samples,
            predicates,
            screenshot: None,
            ..
        },
    ) = (normalized, result)
    {
        return (
            status == VerificationStatus::Satisfied,
            json!({"status": status, "stable": stable, "samples": samples, "predicates": predicates}),
        );
    }
    (
        false,
        json!({"status":"unavailable","error":{"code":"verification_result_mismatch","retry_safe":false}}),
    )
}

fn default_max_ui_elements() -> u32 {
    500
}
fn default_max_ui_depth() -> u32 {
    25
}
fn default_verify_timeout_ms() -> u64 {
    5_000
}
fn default_stable_samples() -> u8 {
    2
}
fn default_true() -> bool {
    true
}

fn validate_window_args(process_id: u32, window_id: u64) -> Result<(), McpError> {
    if process_id == 0 || window_id == 0 {
        return Err(McpError::invalid_params(
            "process_id and window_id must be positive",
            None,
        ));
    }
    Ok(())
}

fn validate_launch_args(args: &LaunchApplicationArgs) -> Result<(), McpError> {
    let identifier = args
        .identifier
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    let name = args
        .name
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    if identifier.is_none() && name.is_none() {
        return Err(McpError::invalid_params(
            "identifier or name is required",
            None,
        ));
    }
    if identifier.is_some_and(|value| value.len() > 512)
        || name.is_some_and(|value| value.len() > 512)
        || args.targets.len() > 16
        || args
            .targets
            .iter()
            .any(|target| target.is_empty() || target.len() > 4096)
    {
        return Err(McpError::invalid_params(
            "Invalid application launch arguments",
            None,
        ));
    }
    Ok(())
}

fn validate_ui_predicates(predicates: &[UiPredicate]) -> Result<(), McpError> {
    if predicates.is_empty() || predicates.len() > MAX_UI_PREDICATES {
        return Err(McpError::invalid_params(
            "expect must contain 1..=8 predicates",
            None,
        ));
    }
    for predicate in predicates {
        match predicate {
            UiPredicate::WindowExists { .. } => {}
            UiPredicate::WindowBounds {
                bounds,
                tolerance_px,
            } => {
                if bounds.width == 0 || bounds.height == 0 || *tolerance_px > 100 {
                    return Err(McpError::invalid_params(
                        "Invalid window-bounds predicate",
                        None,
                    ));
                }
            }
            UiPredicate::ElementExists { selector } => validate_ui_selector(selector)?,
            UiPredicate::ElementState {
                selector,
                enabled,
                selected,
                value_equals,
            } => {
                validate_ui_selector(selector)?;
                if enabled.is_none() && selected.is_none() && value_equals.is_none() {
                    return Err(McpError::invalid_params(
                        "Element-state predicate requires a state",
                        None,
                    ));
                }
                if value_equals
                    .as_ref()
                    .is_some_and(|value| value.len() > MAX_TYPE_TEXT_BYTES)
                {
                    return Err(McpError::invalid_params(
                        "Element value predicate is too large",
                        None,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_ui_selector(selector: &crate::v2_m0::UiElementSelector) -> Result<(), McpError> {
    if selector.role.is_none() && selector.label_contains.is_none() {
        return Err(McpError::invalid_params(
            "UI selector cannot be empty",
            None,
        ));
    }
    if selector.role == Some(UiRole::Other)
        || selector
            .label_contains
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_UI_QUERY_BYTES)
    {
        return Err(McpError::invalid_params("Invalid UI selector", None));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TypeTextArgs {
    context_id: Option<String>,
    text: String,
    target_kind: Option<String>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: Option<i32>,
    y: Option<i32>,
    element_ref: Option<String>,
    delivery: Option<String>,
    delay_ms: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClickArgs {
    context_id: Option<String>,
    x: Option<i32>,
    y: Option<i32>,
    element_ref: Option<String>,
    action: Option<String>,
    button: Option<String>,
    coordinate_space: Option<String>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    click_count: Option<u8>,
    #[serde(default)]
    modifiers: Vec<String>,
    delivery: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DragArgs {
    context_id: Option<String>,
    from_x: i32,
    from_y: i32,
    to_x: i32,
    to_y: i32,
    duration_ms: u64,
    coordinate_space: Option<String>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    button: Option<String>,
    #[serde(default)]
    modifiers: Vec<String>,
    delivery: Option<String>,
    steps: Option<u16>,
}

fn require_positive_process_id(process_id: u32) -> Result<(), McpError> {
    if process_id == 0 {
        Err(McpError::invalid_params(
            "process_id must be positive",
            None,
        ))
    } else {
        Ok(())
    }
}

fn parse_delivery_mode(value: Option<&str>) -> Result<InputDeliveryMode, McpError> {
    match value.unwrap_or("background") {
        "background" => Ok(InputDeliveryMode::Background),
        "foreground" => Ok(InputDeliveryMode::Foreground),
        _ => Err(McpError::invalid_params(
            "delivery must be background or foreground",
            None,
        )),
    }
}

fn parse_keyboard_modifiers(values: &[String]) -> Result<Vec<KeyboardModifier>, McpError> {
    if values.len() > MAX_KEYBOARD_MODIFIERS {
        return Err(McpError::invalid_params(
            "too many keyboard modifiers",
            None,
        ));
    }
    let mut output = Vec::with_capacity(values.len());
    for value in values {
        let modifier = match value.as_str() {
            "meta" => KeyboardModifier::Meta,
            "shift" => KeyboardModifier::Shift,
            "alt" => KeyboardModifier::Alt,
            "control" => KeyboardModifier::Control,
            "function" => KeyboardModifier::Function,
            _ => return Err(McpError::invalid_params("invalid keyboard modifier", None)),
        };
        if output.contains(&modifier) {
            return Err(McpError::invalid_params(
                "duplicate keyboard modifier",
                None,
            ));
        }
        output.push(modifier);
    }
    Ok(output)
}

fn validate_keyboard_key_input(key: &str) -> Result<(), McpError> {
    let named = [
        "return", "tab", "escape", "up", "down", "left", "right", "space", "delete", "home", "end",
        "pageup", "pagedown", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11",
        "f12",
    ];
    let single_ascii = key.len() == 1 && key.as_bytes()[0].is_ascii_alphanumeric();
    if single_ascii || named.contains(&key) {
        Ok(())
    } else {
        Err(McpError::invalid_params("unsupported keyboard key", None))
    }
}

fn require_coordinate_pair(x: Option<i32>, y: Option<i32>) -> Result<(i32, i32), McpError> {
    match (x, y) {
        (Some(x), Some(y)) => Ok((x, y)),
        _ => Err(McpError::invalid_params(
            "coordinate click requires both x and y",
            None,
        )),
    }
}

fn parse_ui_element_action(value: &str) -> Result<UiElementAction, McpError> {
    match value {
        "press" => Ok(UiElementAction::Press),
        "open" => Ok(UiElementAction::Open),
        "show_menu" => Ok(UiElementAction::ShowMenu),
        "pick" => Ok(UiElementAction::Pick),
        "confirm" => Ok(UiElementAction::Confirm),
        "cancel" => Ok(UiElementAction::Cancel),
        _ => Err(McpError::invalid_params("invalid UI element action", None)),
    }
}

fn parse_click_target(
    context_id: Option<&str>,
    coordinate_space: Option<&str>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: Option<i32>,
    y: Option<i32>,
    element_ref: Option<String>,
) -> Result<PointerTarget, McpError> {
    if let Some(element_ref) = element_ref {
        if context_id.is_none() {
            return Err(McpError::invalid_params(
                "element_ref click requires context_id",
                None,
            ));
        }
        if coordinate_space.is_some() || x.is_some() || y.is_some() {
            return Err(McpError::invalid_params(
                "element_ref click cannot include coordinate fields",
                None,
            ));
        }
        let process_id = process_id.ok_or_else(|| {
            McpError::invalid_params("element_ref click requires process_id", None)
        })?;
        let window_id = window_id.ok_or_else(|| {
            McpError::invalid_params("element_ref click requires window_id", None)
        })?;
        validate_window_args(process_id, window_id)?;
        return Ok(PointerTarget::Element {
            process_id,
            window_id,
            element_ref,
        });
    }
    let (x, y) = require_coordinate_pair(x, y)?;
    parse_pointer_target(coordinate_space, process_id, window_id, x, y)
}

fn validate_element_click_options(
    target: &PointerTarget,
    button: PointerButton,
    click_count: u8,
    action: Option<UiElementAction>,
    modifiers: &[String],
) -> Result<(), McpError> {
    if !matches!(target, PointerTarget::Element { .. }) {
        if action.is_some() {
            return Err(McpError::invalid_params(
                "action is valid only for element_ref clicks",
                None,
            ));
        }
        return Ok(());
    }
    if !(1..=2).contains(&click_count) {
        return Err(McpError::invalid_params(
            "element_ref click_count must be 1 or 2",
            None,
        ));
    }
    if click_count == 2
        && (button != PointerButton::Left || action.is_some() || !modifiers.is_empty())
    {
        return Err(McpError::invalid_params(
            "element_ref double click supports only an unmodified left press",
            None,
        ));
    }
    if action.is_some_and(|action| action != UiElementAction::Press)
        && (button != PointerButton::Left || !modifiers.is_empty())
    {
        return Err(McpError::invalid_params(
            "non-press element actions cannot combine with button overrides or modifiers",
            None,
        ));
    }
    Ok(())
}

fn parse_pointer_target(
    coordinate_space: Option<&str>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: i32,
    y: i32,
) -> Result<PointerTarget, McpError> {
    match coordinate_space.unwrap_or_else(|| {
        if process_id.is_some() || window_id.is_some() {
            "window_physical"
        } else {
            "desktop_physical"
        }
    }) {
        "desktop_physical" => {
            if process_id.is_some() || window_id.is_some() {
                return Err(McpError::invalid_params(
                    "desktop_physical cannot include process_id or window_id",
                    None,
                ));
            }
            Ok(PointerTarget::DesktopPhysical { x, y })
        }
        "window_physical" => {
            let process_id = process_id.ok_or_else(|| {
                McpError::invalid_params("window_physical requires process_id", None)
            })?;
            let window_id = window_id.ok_or_else(|| {
                McpError::invalid_params("window_physical requires window_id", None)
            })?;
            validate_window_args(process_id, window_id)?;
            Ok(PointerTarget::WindowPhysical {
                process_id,
                window_id,
                x,
                y,
            })
        }
        _ => Err(McpError::invalid_params(
            "coordinate_space must be desktop_physical or window_physical",
            None,
        )),
    }
}

fn parse_input_target(
    target_kind: Option<&str>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: Option<i32>,
    y: Option<i32>,
    element_ref: Option<String>,
) -> Result<InputTarget, McpError> {
    let inferred = target_kind.unwrap_or_else(|| {
        if element_ref.is_some() {
            "element"
        } else if x.is_some() || y.is_some() {
            "window_point"
        } else if process_id.is_some() || window_id.is_some() {
            "window"
        } else {
            "desktop"
        }
    });
    match inferred {
        "desktop" => {
            if process_id.is_some()
                || window_id.is_some()
                || x.is_some()
                || y.is_some()
                || element_ref.is_some()
            {
                return Err(McpError::invalid_params(
                    "desktop target cannot include process/window/point fields",
                    None,
                ));
            }
            Ok(InputTarget::Desktop)
        }
        "window" => {
            let process_id = process_id.ok_or_else(|| {
                McpError::invalid_params("window target requires process_id", None)
            })?;
            require_positive_process_id(process_id)?;
            if window_id == Some(0) || x.is_some() || y.is_some() || element_ref.is_some() {
                return Err(McpError::invalid_params("invalid window target", None));
            }
            Ok(InputTarget::Window {
                process_id,
                window_id,
            })
        }
        "window_point" => {
            let process_id = process_id.ok_or_else(|| {
                McpError::invalid_params("window_point requires process_id", None)
            })?;
            let window_id = window_id
                .ok_or_else(|| McpError::invalid_params("window_point requires window_id", None))?;
            let x = x.ok_or_else(|| McpError::invalid_params("window_point requires x", None))?;
            let y = y.ok_or_else(|| McpError::invalid_params("window_point requires y", None))?;
            if element_ref.is_some() {
                return Err(McpError::invalid_params(
                    "window_point cannot include element_ref",
                    None,
                ));
            }
            validate_window_args(process_id, window_id)?;
            Ok(InputTarget::WindowPoint {
                process_id,
                window_id,
                x,
                y,
            })
        }
        "element" => {
            let process_id = process_id.ok_or_else(|| {
                McpError::invalid_params("element target requires process_id", None)
            })?;
            let window_id = window_id.ok_or_else(|| {
                McpError::invalid_params("element target requires window_id", None)
            })?;
            let element_ref = element_ref.ok_or_else(|| {
                McpError::invalid_params("element target requires element_ref", None)
            })?;
            if x.is_some() || y.is_some() {
                return Err(McpError::invalid_params(
                    "element target cannot include coordinates",
                    None,
                ));
            }
            validate_window_args(process_id, window_id)?;
            Ok(InputTarget::Element {
                process_id,
                window_id,
                element_ref,
            })
        }
        _ => Err(McpError::invalid_params(
            "target_kind must be desktop, window, window_point, or element",
            None,
        )),
    }
}

fn parse_scroll_target(
    target_kind: Option<&str>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: Option<i32>,
    y: Option<i32>,
) -> Result<ScrollTarget, McpError> {
    let inferred = target_kind.unwrap_or_else(|| {
        if process_id.is_some() && (x.is_some() || y.is_some()) {
            "window_point"
        } else if process_id.is_some() || window_id.is_some() {
            "window"
        } else if x.is_some() || y.is_some() {
            "desktop_point"
        } else {
            "window"
        }
    });
    match inferred {
        "window" => {
            let process_id = process_id.ok_or_else(|| {
                McpError::invalid_params("window scroll requires process_id", None)
            })?;
            require_positive_process_id(process_id)?;
            if window_id == Some(0) || x.is_some() || y.is_some() {
                return Err(McpError::invalid_params(
                    "invalid window scroll target",
                    None,
                ));
            }
            Ok(ScrollTarget::Window {
                process_id,
                window_id,
            })
        }
        "window_point" => {
            let process_id = process_id.ok_or_else(|| {
                McpError::invalid_params("window_point scroll requires process_id", None)
            })?;
            let window_id = window_id.ok_or_else(|| {
                McpError::invalid_params("window_point scroll requires window_id", None)
            })?;
            let x =
                x.ok_or_else(|| McpError::invalid_params("window_point scroll requires x", None))?;
            let y =
                y.ok_or_else(|| McpError::invalid_params("window_point scroll requires y", None))?;
            validate_window_args(process_id, window_id)?;
            Ok(ScrollTarget::WindowPoint {
                process_id,
                window_id,
                x,
                y,
            })
        }
        "desktop_point" => {
            if process_id.is_some() || window_id.is_some() {
                return Err(McpError::invalid_params(
                    "desktop_point cannot include process_id or window_id",
                    None,
                ));
            }
            let x =
                x.ok_or_else(|| McpError::invalid_params("desktop_point scroll requires x", None))?;
            let y =
                y.ok_or_else(|| McpError::invalid_params("desktop_point scroll requires y", None))?;
            Ok(ScrollTarget::DesktopPoint { x, y })
        }
        _ => Err(McpError::invalid_params(
            "target_kind must be window, window_point, or desktop_point",
            None,
        )),
    }
}

fn parse_scroll_direction(value: &str) -> Result<ScrollDirection, McpError> {
    match value {
        "up" => Ok(ScrollDirection::Up),
        "down" => Ok(ScrollDirection::Down),
        "left" => Ok(ScrollDirection::Left),
        "right" => Ok(ScrollDirection::Right),
        _ => Err(McpError::invalid_params("invalid scroll direction", None)),
    }
}

fn parse_scroll_granularity(value: Option<&str>) -> Result<ScrollGranularity, McpError> {
    match value.unwrap_or("line") {
        "line" => Ok(ScrollGranularity::Line),
        "page" => Ok(ScrollGranularity::Page),
        _ => Err(McpError::invalid_params("invalid scroll granularity", None)),
    }
}

fn validate_menu_path(path: &[String]) -> Result<(), McpError> {
    if path.is_empty()
        || path.len() > MAX_MENU_PATH_SEGMENTS
        || path
            .iter()
            .any(|segment| segment.trim().is_empty() || segment.len() > MAX_MENU_SEGMENT_BYTES)
    {
        return Err(McpError::invalid_params(
            "invalid application menu path",
            None,
        ));
    }
    Ok(())
}

fn parse_pointer_button(value: Option<&str>) -> Result<PointerButton, McpError> {
    match value.unwrap_or("left") {
        "left" => Ok(PointerButton::Left),
        "right" => Ok(PointerButton::Right),
        "middle" => Ok(PointerButton::Middle),
        _ => Err(McpError::invalid_params(
            "button must be left, right, or middle",
            None,
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminateApplicationArgs {
    process_id: u32,
    application: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateWindowArgs {
    process_id: u32,
    window_id: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetWindowFrameArgs {
    context_id: Option<String>,
    process_id: u32,
    window_id: u64,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvokeMenuArgs {
    context_id: Option<String>,
    process_id: u32,
    window_id: u64,
    path: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyboardInputArgs {
    context_id: Option<String>,
    key: String,
    #[serde(default)]
    modifiers: Vec<String>,
    target_kind: Option<String>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: Option<i32>,
    y: Option<i32>,
    element_ref: Option<String>,
    delivery: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScrollArgs {
    context_id: Option<String>,
    direction: String,
    granularity: Option<String>,
    #[serde(default = "default_scroll_amount")]
    amount: u8,
    target_kind: Option<String>,
    process_id: Option<u32>,
    window_id: Option<u64>,
    x: Option<i32>,
    y: Option<i32>,
    delivery: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClipboardReadArgs {
    context_id: Option<String>,
    #[serde(default)]
    include_text: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClipboardWriteArgs {
    context_id: Option<String>,
    text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PointerPositionArgs {
    context_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MovePointerArgs {
    context_id: String,
    x: i32,
    y: i32,
}

fn default_scroll_amount() -> u8 {
    3
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecuteProcessArgs {
    #[serde(default)]
    operation_id: Option<String>,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    timeout_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellArgs {
    #[serde(default)]
    operation_id: Option<String>,
    command: String,
    cwd: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    timeout_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadProcessOutputArgs {
    output_ref: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedJobStartArgs {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    hard_lifetime_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedJobRefArgs {
    job_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedJobOutputArgs {
    job_ref: String,
    stream: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedJobRenewArgs {
    job_ref: String,
    lease_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaywrightTestStartArgs {
    workspace: String,
    test_paths: Vec<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    grep: Option<String>,
    #[serde(default)]
    workers: Option<u16>,
    hard_lifetime_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaywrightTestRefArgs {
    test_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaywrightTestOutputArgs {
    test_ref: String,
    stream: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFileArgs {
    path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListDirectoryArgs {
    path: String,
    #[serde(default)]
    after: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteWorkspaceFileArgs {
    path: String,
    data_base64: String,
    #[serde(default)]
    expected_absent: bool,
    #[serde(default)]
    expected_sha256: Option<String>,
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(*byte, b'a'..=b'f'))
}

fn parse_arguments<T: DeserializeOwned>(arguments: Option<JsonObject>) -> Result<T, McpError> {
    serde_json::from_value(Value::Object(arguments.unwrap_or_default()))
        .map_err(|_| McpError::invalid_params("Tool arguments do not match the input schema", None))
}

fn extract_audit_metadata(
    arguments: &mut Option<JsonObject>,
) -> Result<OperationAuditMetadata, McpError> {
    let Some(arguments) = arguments else {
        return Ok(OperationAuditMetadata::empty());
    };
    let mut audit = OperationAuditMetadata::empty();
    if let Some(value) = arguments.remove("operation_purpose") {
        let purpose: OperationPurposeV1 = serde_json::from_value(value)
            .map_err(|_| McpError::invalid_params("Invalid operation purpose", None))?;
        if purpose != OperationPurposeV1::Unspecified {
            audit.operation_purpose = Some(purpose);
        }
    }
    audit.workflow_id = take_audit_string(arguments, "workflow_id")?;
    audit.workflow_step_id = take_audit_string(arguments, "workflow_step_id")?;
    audit.client_correlation_id = take_audit_string(arguments, "client_correlation_id")?;
    audit
        .validate()
        .map_err(|_| McpError::invalid_params("Audit correlation labels are invalid", None))?;
    Ok(audit)
}

fn take_audit_string(arguments: &mut JsonObject, key: &str) -> Result<Option<String>, McpError> {
    let Some(value) = arguments.remove(key) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(ToOwned::to_owned)
        .map(Some)
        .ok_or_else(|| McpError::invalid_params("Audit correlation labels must be strings", None))
}

fn capability_supports_operation_recovery(capability: DeviceCapability) -> bool {
    !matches!(capability.class(), crate::v2_m0::CapabilityClass::Observe)
}

fn capability_accepts_audit(capability: DeviceCapability) -> bool {
    capability_supports_operation_recovery(capability)
}

fn parse_managed_job_stream(value: &str) -> Result<ProcessOutputStream, McpError> {
    match value {
        "stdout" => Ok(ProcessOutputStream::Stdout),
        "stderr" => Ok(ProcessOutputStream::Stderr),
        _ => Err(McpError::invalid_params(
            "stream must be stdout or stderr",
            None,
        )),
    }
}

fn env_map(env: BTreeMap<String, String>) -> Vec<ProcessEnvVar> {
    env.into_iter()
        .map(|(key, value)| ProcessEnvVar { key, value })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NorthboundConfigError {
    InvalidUrl,
    HttpsRequired,
    InvalidResourceUri,
    InvalidAuthorizationServerUri,
    InvalidTrustedProxyIssuerUri,
    InvalidTrustedProxyPrincipal,
    InvalidScope,
    DuplicateScope,
}

impl fmt::Display for NorthboundConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NorthboundConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct AuditCaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    struct AuditCaptureSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    struct StaticStatusProvider(crate::v2_operator_status::OperatorStatusReport);

    #[async_trait]
    impl OperatorStatusProvider for StaticStatusProvider {
        async fn status(&self) -> Result<crate::v2_operator_status::OperatorStatusReport, ()> {
            Ok(self.0.clone())
        }
    }

    fn healthy_operator_status() -> crate::v2_operator_status::OperatorStatusReport {
        use crate::{
            v2_doctor::{
                CheckpointReaderCompatibility, LaneReadiness, OperatorToolingStatus,
                ReadinessLanes, RecoveryKeyReadinessStatus, RuntimePairingStatus,
            },
            v2_operator_status::{
                BackendStatus, ControlPlaneConnectivity, ControlPlaneSummary,
                HandoffOperatorStatus, HandoffSummary, IncidentReviewAvailability,
                MaintenanceOperatorStatus, MaintenanceSummary, MutationAuthorityOperatorStatus,
                MutationAuthorityOperatorSummary, OPERATOR_STATUS_SCHEMA_VERSION,
                OperatorNextAction, OperatorOverallStatus, OperatorReasonCode,
                OperatorRuntimeSummary, OperatorStatusReport, QuarantineStatus, RecoverySummary,
                RuntimeVerificationStatus,
            },
        };
        OperatorStatusReport {
            schema_version: OPERATOR_STATUS_SCHEMA_VERSION,
            overall: OperatorOverallStatus::Healthy,
            control_plane: ControlPlaneSummary {
                connectivity: ControlPlaneConnectivity::Connected,
                agent_connected: Some(true),
                backend: BackendStatus::Ready,
            },
            lanes: ReadinessLanes {
                control_plane: LaneReadiness::Ready,
                computer_use_observation: LaneReadiness::Ready,
                filesystem_observation: LaneReadiness::Ready,
                workspace_mutation: LaneReadiness::Ready,
                effectful_execution: LaneReadiness::Ready,
                browser_effectful_execution: LaneReadiness::Ready,
            },
            recovery: RecoverySummary {
                quarantine: QuarantineStatus::Clear,
                live_quarantine_count: Some(0),
                replay_safe: None,
                recovery_mode: "normal".into(),
                incident_review: IncidentReviewAvailability::NotRequired,
                key_readiness: RecoveryKeyReadinessStatus::Ready,
                key_next_action: OperatorNextAction::None,
            },
            handoff: HandoffSummary {
                status: HandoffOperatorStatus::Idle,
            },
            mutation_authority: MutationAuthorityOperatorSummary {
                status: MutationAuthorityOperatorStatus::VerifiedV2,
                owner: Some("v2".into()),
                epoch: Some(1),
            },
            runtime: OperatorRuntimeSummary {
                package_version: env!("CARGO_PKG_VERSION").into(),
                source_commit: Some("a".repeat(40)),
                verification: RuntimeVerificationStatus::Verified,
                runtime_pairing: RuntimePairingStatus::Compatible,
                operator_tooling: OperatorToolingStatus::Compatible,
                checkpoint_reader_compatibility: CheckpointReaderCompatibility::Compatible,
                audit_key_file: crate::v2_operator_status::AuditKeyFileStatus::ConfiguredFileValid,
                audit_key_live: crate::v2_operator_status::AuditKeyLiveStatus::Unknown,
                local_agent_state_storage: crate::v2_operator_status::LocalStoragePressure::Normal,
                local_temp_storage: crate::v2_operator_status::LocalStoragePressure::Normal,
            },
            maintenance: MaintenanceSummary {
                status: MaintenanceOperatorStatus::None,
                phase: None,
            },
            primary_reason: OperatorReasonCode::None,
            next_action: OperatorNextAction::None,
        }
    }

    impl std::io::Write for AuditCaptureSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for AuditCaptureWriter {
        type Writer = AuditCaptureSink;

        fn make_writer(&'a self) -> Self::Writer {
            AuditCaptureSink(self.0.clone())
        }
    }

    #[test]
    fn caller_supplied_client_info_is_bounded_and_distinguishes_operations() {
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(AuditCaptureWriter(bytes.clone()))
            .finish();
        let alpha = Implementation::new("operator-cli", "1.2.3");
        let beta = Implementation::new("automation-worker", "9.8.7");
        tracing::subscriber::with_default(subscriber, || {
            log_northbound_client_initialized(&alpha);
            log_northbound_operation_requested(
                "op-alpha",
                "dev-audit",
                DeviceCapability::Shell,
                Some(alpha.clone()),
            );
            log_northbound_client_initialized(&beta);
            log_northbound_operation_requested(
                "op-beta",
                "dev-audit",
                DeviceCapability::Shell,
                Some(beta.clone()),
            );
        });
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        for expected in [
            "v2_northbound_client_initialized",
            "v2_northbound_operation_requested",
            "operator-cli",
            "1.2.3",
            "automation-worker",
            "9.8.7",
            "op-alpha",
            "op-beta",
            "mcp_client_info_untrusted",
        ] {
            assert!(
                log.contains(expected),
                "missing client audit field {expected}"
            );
        }
        let unsafe_client = Implementation::new(format!("{}\nforged", "x".repeat(256)), "\r\n");
        let audit = NorthboundClientAudit::from_implementation(&unsafe_client);
        assert!(audit.name.len() <= MAX_AUDIT_CLIENT_NAME_BYTES);
        assert!(!audit.name.contains('\n'));
        assert_eq!(audit.version, "unknown");
    }

    #[test]
    fn protected_resource_metadata_uses_mcp_endpoint_path_insertion() {
        let config = NorthboundMcpConfig::new(
            "https://hub.example/public/mcp",
            "https://auth.example/tenant",
            vec!["mcp:use".into()],
        )
        .unwrap();
        assert_eq!(config.mcp_path(), "/public/mcp");
        assert_eq!(
            config.metadata_url(),
            "https://hub.example/.well-known/oauth-protected-resource/public/mcp"
        );
        assert_eq!(
            config.protected_resource_metadata(),
            json!({
                "resource": "https://hub.example/public/mcp",
                "authorization_servers": ["https://auth.example/tenant"],
                "scopes_supported": ["mcp:use"],
                "bearer_methods_supported": ["header"]
            })
        );
    }

    #[test]
    fn root_resource_uses_root_protected_resource_metadata_endpoint() {
        assert_eq!(
            protected_resource_metadata_path("/"),
            "/.well-known/oauth-protected-resource"
        );
    }

    #[test]
    fn config_requires_https_and_header_safe_explicit_scopes() {
        assert!(
            NorthboundMcpConfig::new(
                "http://hub.example/mcp",
                "https://auth.example",
                vec!["mcp:use".into()]
            )
            .is_err()
        );
        assert!(
            NorthboundMcpConfig::new(
                "https://hub.example/mcp",
                "https://auth.example",
                vec!["bad\"scope".into()]
            )
            .is_err()
        );
    }

    #[test]
    fn trusted_proxy_config_requires_https_and_nonempty_fixed_principal() {
        assert!(
            TrustedProxyConfig::new(
                "https://hub.example/mcp",
                "https://access.example",
                "single-principal",
            )
            .is_ok()
        );
        assert!(
            TrustedProxyConfig::new(
                "http://hub.example/mcp",
                "https://access.example",
                "single-principal",
            )
            .is_err()
        );
        assert!(
            TrustedProxyConfig::new("https://hub.example/mcp", "https://access.example", "",)
                .is_err()
        );
    }

    #[tokio::test]
    async fn trusted_proxy_uses_only_configured_principal_and_strips_identity_credentials() {
        let configured =
            AuthenticatedClientPrincipal::new("https://access.example", "fixed-user").unwrap();
        let app = Router::new()
            .route(
                "/mcp",
                get(|request: Request| async move {
                    let principal = request
                        .extensions()
                        .get::<NorthboundAuthContext>()
                        .map(|auth| auth.principal.clone());
                    Json(json!({
                        "issuer": principal.as_ref().map(|p| p.issuer.as_str()),
                        "subject": principal.as_ref().map(|p| p.subject.as_str()),
                        "authorization_visible": request.headers().contains_key(AUTHORIZATION),
                        "cf_jwt_visible": request.headers().contains_key("cf-access-jwt-assertion"),
                        "x_user_visible": request.headers().contains_key("x-user")
                    }))
                }),
            )
            .layer(middleware::from_fn_with_state(
                TrustedProxyAuthState {
                    principal: configured,
                    resource_url: Url::parse("https://hub.example/mcp").unwrap(),
                },
                trusted_proxy_guard,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let response = Client::new()
            .get(format!("http://{address}/mcp"))
            .header(AUTHORIZATION, "Bearer caller-controlled")
            .header("Cf-Access-Jwt-Assertion", "proxy-credential")
            .header("X-User", "attacker-selected-user")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["issuer"], "https://access.example");
        assert_eq!(body["subject"], "fixed-user");
        assert_eq!(body["authorization_visible"], false);
        assert_eq!(body["cf_jwt_visible"], false);
        assert_eq!(body["x_user_visible"], false);
        task.abort();
    }

    #[test]
    fn bearer_parser_rejects_duplicates_and_malformed_values() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers).unwrap(), None);
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        assert_eq!(bearer_token(&headers).unwrap(), Some("abc"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer def"));
        assert!(bearer_token(&headers).is_err());

        let mut malformed = HeaderMap::new();
        malformed.insert(AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(bearer_token(&malformed).is_err());
    }

    #[test]
    fn query_bearer_tokens_are_detected() {
        assert!(query_contains_access_token(Some("x=1&access_token=secret")));
        assert!(!query_contains_access_token(Some("token=secret&x=1")));
    }

    #[test]
    fn audience_binding_accepts_only_same_canonical_resource() {
        assert!(canonical_resource_eq(
            "HTTPS://HUB.EXAMPLE/mcp",
            "https://hub.example/mcp"
        ));
        assert!(!canonical_resource_eq(
            "https://hub.example/other",
            "https://hub.example/mcp"
        ));
        assert!(!canonical_resource_eq(
            "https://other.example/mcp",
            "https://hub.example/mcp"
        ));
    }

    #[test]
    fn introspection_requires_active_subject_audience_and_optional_matching_issuer() {
        let verifier = OAuthIntrospectionVerifier::new(OAuthIntrospectionConfig::new(
            "https://auth.example",
            "https://hub.example/mcp",
            "https://auth.example/introspect",
            "hub",
            "secret",
        ))
        .unwrap();
        let verified = verifier
            .validate_response(IntrospectionResponse {
                active: true,
                sub: Some("user-1".into()),
                aud: Some(AudienceClaim::One("https://hub.example/mcp".into())),
                scope: Some("mcp:use extra".into()),
                exp: Some(u64::MAX),
                iss: Some("https://auth.example".into()),
            })
            .unwrap();
        assert_eq!(verified.principal.subject, "user-1");
        assert!(verified.scopes.contains("mcp:use"));

        assert!(matches!(
            verifier.validate_response(IntrospectionResponse {
                active: true,
                sub: Some("user-1".into()),
                aud: Some(AudienceClaim::One("https://other.example/mcp".into())),
                scope: Some("mcp:use".into()),
                exp: Some(u64::MAX),
                iss: None,
            }),
            Err(TokenVerificationError::InvalidToken)
        ));
    }

    #[test]
    fn policy_is_exact_principal_device_capability_and_rejects_wrong_device() {
        let doc = NorthboundPolicyDocument::from_json(
            r#"{"grants":[{"issuer":"https://auth.example","subject":"u1","device_id":"dev-a","capabilities":["read_file"]}]}"#,
        )
        .unwrap();
        let policy = doc.build_policy("https://auth.example", "dev-a").unwrap();
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "u1").unwrap();
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::ReadFile)
                .is_ok()
        );
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::Shell)
                .is_err()
        );

        let wrong = NorthboundPolicyDocument::from_json(
            r#"{"grants":[{"issuer":"https://auth.example","subject":"u1","device_id":"dev-b","capabilities":["read_file"]}]}"#,
        )
        .unwrap();
        assert!(matches!(
            wrong.build_policy("https://auth.example", "dev-a"),
            Err(NorthboundPolicyError::DeviceMismatch)
        ));
    }

    #[test]
    fn storage_capacity_requires_exact_grant_and_has_no_path_arguments() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "u1").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, "dev-a", DeviceCapability::ReadFile);
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::StorageCapacity)
                .is_err()
        );
        policy.allow_device_capability(&principal, "dev-a", DeviceCapability::StorageCapacity);
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::StorageCapacity)
                .is_ok()
        );
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-b", DeviceCapability::StorageCapacity)
                .is_err()
        );
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::Shell)
                .is_err()
        );
        let tool = all_tools()
            .into_iter()
            .find(|tool| tool.name.as_ref() == TOOL_STORAGE_CAPACITY)
            .unwrap();
        let schema = serde_json::to_value(&tool.input_schema).unwrap();
        assert_eq!(schema["properties"], json!({}));
        assert_eq!(schema["additionalProperties"], false);
    }

    #[test]
    fn exact_policy_filters_mcp_tool_discovery() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "u1").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, "dev-a", DeviceCapability::ReadFile);
        let visible: Vec<_> = all_tools()
            .into_iter()
            .filter(|tool| {
                tool_capability(tool.name.as_ref()).is_some_and(|capability| {
                    policy
                        .authorize_device_capability(&principal, "dev-a", capability)
                        .is_ok()
                })
            })
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(visible, vec![TOOL_READ_FILE.to_owned()]);
        assert!(!visible.contains(&TOOL_SCREENSHOT.to_owned()));
        assert!(!visible.contains(&TOOL_TYPE_TEXT.to_owned()));
    }

    #[test]
    fn workspace_mutation_authority_is_exact_and_principal_scoped() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "u1").unwrap();
        let other = AuthenticatedClientPrincipal::new("https://auth.example", "u2").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, "dev-a", DeviceCapability::WriteWorkspaceFile);

        assert!(
            policy
                .authorize_device_capability(
                    &principal,
                    "dev-a",
                    DeviceCapability::WriteWorkspaceFile,
                )
                .is_ok()
        );
        assert!(
            policy
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::Shell)
                .is_err()
        );
        assert!(
            policy
                .authorize_device_capability(&other, "dev-a", DeviceCapability::WriteWorkspaceFile,)
                .is_err()
        );

        let visible: Vec<_> = all_tools()
            .into_iter()
            .filter(|tool| {
                tool_capability(tool.name.as_ref()).is_some_and(|capability| {
                    policy
                        .authorize_device_capability(&principal, "dev-a", capability)
                        .is_ok()
                })
            })
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(visible, vec![TOOL_WRITE_WORKSPACE_FILE.to_owned()]);
    }

    #[test]
    fn exact_screenshot_authorization_does_not_expose_type_text() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "u1").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, "dev-a", DeviceCapability::Screenshot);
        let visible: Vec<_> = all_tools()
            .into_iter()
            .filter(|tool| {
                tool_capability(tool.name.as_ref()).is_some_and(|capability| {
                    policy
                        .authorize_device_capability(&principal, "dev-a", capability)
                        .is_ok()
                })
            })
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(visible, vec![TOOL_SCREENSHOT.to_owned()]);
    }

    #[derive(Debug)]
    struct ExactTestAuthorizer {
        principal: AuthenticatedClientPrincipal,
        device_id: String,
        capability: DeviceCapability,
    }

    impl DeviceCapabilityAuthorizer for ExactTestAuthorizer {
        fn authorize_device_capability(
            &self,
            principal: &AuthenticatedClientPrincipal,
            device_id: &str,
            capability: DeviceCapability,
        ) -> Result<(), TrustError> {
            if principal == &self.principal
                && device_id == self.device_id
                && capability == self.capability
            {
                Ok(())
            } else {
                Err(TrustError::ClientDeviceCapabilityDenied)
            }
        }
    }

    #[test]
    fn replaceable_authorizer_keeps_exact_principal_device_capability_boundary() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "u1").unwrap();
        let authorizer = ExactTestAuthorizer {
            principal: principal.clone(),
            device_id: "dev-a".into(),
            capability: DeviceCapability::ReadFile,
        };
        assert!(
            authorizer
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::ReadFile)
                .is_ok()
        );
        assert!(
            authorizer
                .authorize_device_capability(&principal, "dev-a", DeviceCapability::Shell)
                .is_err()
        );
        assert!(
            authorizer
                .authorize_device_capability(&principal, "dev-b", DeviceCapability::ReadFile)
                .is_err()
        );
        let other = AuthenticatedClientPrincipal::new("https://auth.example", "u2").unwrap();
        assert!(
            authorizer
                .authorize_device_capability(&other, "dev-a", DeviceCapability::ReadFile)
                .is_err()
        );
    }

    #[derive(Clone)]
    struct FakeVerifier {
        result: Result<VerifiedAccessToken, TokenVerificationError>,
    }

    #[async_trait]
    impl AccessTokenVerifier for FakeVerifier {
        async fn verify(
            &self,
            _token: &str,
        ) -> Result<VerifiedAccessToken, TokenVerificationError> {
            self.result.clone()
        }
    }

    fn test_auth_state(
        result: Result<VerifiedAccessToken, TokenVerificationError>,
    ) -> NorthboundAuthState {
        NorthboundAuthState {
            verifier: Arc::new(FakeVerifier { result }),
            config: Arc::new(
                NorthboundMcpConfig::new(
                    "https://hub.example/mcp",
                    "https://auth.example",
                    vec!["mcp:use".into()],
                )
                .unwrap(),
            ),
        }
    }

    async fn spawn_guarded_test_server(
        result: Result<VerifiedAccessToken, TokenVerificationError>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/mcp",
                get(|request: Request| async move {
                    let principal = request
                        .extensions()
                        .get::<NorthboundAuthContext>()
                        .map(|auth| auth.principal.subject.clone());
                    let bearer_visible = request.headers().contains_key(AUTHORIZATION);
                    Json(json!({
                        "principal": principal,
                        "bearer_visible_downstream": bearer_visible
                    }))
                }),
            )
            .layer(middleware::from_fn_with_state(
                test_auth_state(result),
                oauth_resource_guard,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/mcp"), task)
    }

    fn verified(scopes: &[&str]) -> VerifiedAccessToken {
        VerifiedAccessToken {
            principal: AuthenticatedClientPrincipal::new("https://auth.example", "user-1").unwrap(),
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        }
    }

    #[tokio::test]
    async fn oauth_guard_emits_standard_challenges_and_strips_bearer_before_mcp() {
        let client = Client::new();

        let (url, task) = spawn_guarded_test_server(Ok(verified(&["mcp:use"]))).await;
        let missing = client.get(&url).send().await.unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let challenge = missing
            .headers()
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(challenge.starts_with("Bearer"));
        assert!(challenge.contains(
            "resource_metadata=\"https://hub.example/.well-known/oauth-protected-resource/mcp\""
        ));
        assert!(challenge.contains("scope=\"mcp:use\""));

        let query = client
            .get(format!("{url}?access_token=must-not-be-used"))
            .send()
            .await
            .unwrap();
        assert_eq!(query.status(), StatusCode::BAD_REQUEST);

        let accepted = client
            .get(&url)
            .bearer_auth("northbound-secret-token")
            .send()
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        let body: Value = accepted.json().await.unwrap();
        assert_eq!(body["principal"], "user-1");
        assert_eq!(body["bearer_visible_downstream"], false);
        task.abort();

        let (url, task) = spawn_guarded_test_server(Ok(verified(&["other"]))).await;
        let insufficient = client.get(&url).bearer_auth("token").send().await.unwrap();
        assert_eq!(insufficient.status(), StatusCode::FORBIDDEN);
        assert!(
            insufficient
                .headers()
                .get(WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("error=\"insufficient_scope\"")
        );
        task.abort();

        let (url, task) =
            spawn_guarded_test_server(Err(TokenVerificationError::InvalidToken)).await;
        let invalid = client
            .get(&url)
            .bearer_auth("invalid")
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        assert!(
            invalid
                .headers()
                .get(WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("error=\"invalid_token\"")
        );
        task.abort();
    }

    fn temp_state_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cumg-northbound-{name}-{}-{}",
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
    fn finalized_semantic_authorization_is_narrow_only_and_privacy_bounded() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };

        let state_dir = temp_state_dir("semantic-final-command");
        let device_identity = DeviceIdentity::generate();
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
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let device_id = hub.device_id().to_owned();
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "semantic-user").unwrap();
        let mut exact = ClientAuthorizationPolicy::default();
        exact.allow_device_capability(&principal, &device_id, DeviceCapability::TypeText);
        exact.allow_device_capability(&principal, &device_id, DeviceCapability::BrowserNavigate);
        let semantic = SemanticConstraintPolicy::from_json(
            r#"{"revision":9,"rules":[
                {"kind":"type_text_max_utf8_bytes","rule_id":"text-small","max_utf8_bytes":5},
                {"kind":"browser_navigate_requested_origins","rule_id":"nav-prod","allowed_origins":["https://example.com"]}
            ]}"#,
        )
        .unwrap();
        let service = V2NorthboundMcp::new(handle, exact)
            .with_semantic_constraints(semantic)
            .unwrap();

        let allowed_text = service
            .authorize_final_command(
                &principal,
                DeviceCommand::TypeText {
                    text: "éé".into()
                },
                None,
            )
            .unwrap();
        assert_eq!(
            allowed_text.command.capability(),
            DeviceCapability::TypeText
        );
        let evidence = allowed_text.semantic_constraint.unwrap();
        assert_eq!(evidence.revision, 9);
        assert_eq!(evidence.kind, "type_text_max_utf8_bytes");
        assert_eq!(evidence.rule_id, "text-small");
        assert_eq!(evidence.snapshot_digest.len(), 64);

        let secret_text = "TOP_SECRET_VALUE";
        let denied = match service.authorize_final_command(
            &principal,
            DeviceCommand::TypeText {
                text: secret_text.into(),
            },
            None,
        ) {
            Ok(_) => panic!("oversized finalized text unexpectedly authorized"),
            Err(error) => error,
        };
        let denied_debug = format!("{denied:?}");
        assert!(denied_debug.contains("semantic_constraint_denied"));
        assert!(!denied_debug.contains(secret_text));

        let allowed_url = "https://example.com/private?token=URL_SECRET_VALUE";
        let allowed_nav = service
            .authorize_final_command(
                &principal,
                DeviceCommand::Browser {
                    command: BrowserBackendCommand::Navigate {
                        context_id: "ctx".into(),
                        backend_target_id: "target".into(),
                        backend_tab_id: "tab".into(),
                        url: allowed_url.into(),
                    },
                },
                None,
            )
            .unwrap();
        match &allowed_nav.command {
            DeviceCommand::Browser {
                command: BrowserBackendCommand::Navigate { url, .. },
            } => assert_eq!(url, allowed_url),
            _ => panic!("expected finalized browser navigation"),
        }
        assert_eq!(allowed_nav.semantic_constraint.unwrap().rule_id, "nav-prod");

        let denied_url = "https://evil.example/private?token=EVIL_URL_SECRET";
        let denied = match service.authorize_final_command(
            &principal,
            DeviceCommand::Browser {
                command: BrowserBackendCommand::Navigate {
                    context_id: "ctx".into(),
                    backend_target_id: "target".into(),
                    backend_tab_id: "tab".into(),
                    url: denied_url.into(),
                },
            },
            None,
        ) {
            Ok(_) => panic!("disallowed finalized origin unexpectedly authorized"),
            Err(error) => error,
        };
        let denied_debug = format!("{denied:?}");
        assert!(denied_debug.contains("semantic_constraint_denied"));
        assert!(!denied_debug.contains(denied_url));
        assert!(!denied_debug.contains("EVIL_URL_SECRET"));

        let other = AuthenticatedClientPrincipal::new("https://auth.example", "other").unwrap();
        let exact_denied = match service.authorize_final_command(
            &other,
            DeviceCommand::TypeText { text: "ok".into() },
            None,
        ) {
            Ok(_) => panic!("semantic policy unexpectedly widened exact capability authority"),
            Err(error) => error,
        };
        assert!(format!("{exact_denied:?}").contains("capability_not_authorized"));

        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn browser_publicizer_never_leaks_backend_target_tab_or_page_refs() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };

        let device_identity = DeviceIdentity::generate();
        let state_dir = temp_state_dir("browser-publicizer");
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(1),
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
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let device_id = hub.device_id().to_owned();
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "browser-user").unwrap();
        let service = V2NorthboundMcp::new(handle, ClientAuthorizationPolicy::default());
        let binding = InteractionContextManager::new(InteractionContextLimits::default())
            .unwrap()
            .open(&principal, &device_id, 7, 11, 1)
            .unwrap();

        let bind_command = BrowserBackendCommand::Bind {
            context_id: binding.id.as_str().to_owned(),
            process_id: 42,
            window_id: 9,
        };
        let bind_response = V2NorthboundMcp::publicize_browser_result(
            &mut *service.interactions.lock().await,
            PreparedBrowserCall {
                binding: binding.clone(),
                command: bind_command,
                public_target_ref: None,
                public_tab_ref: None,
                upload_refs: Vec::new(),
            },
            DeviceResult::Browser {
                result: BrowserBackendResult::Bound {
                    backend_target_id: "RAW_TARGET_BIND_SECRET".into(),
                    process_id: 42,
                    window_id: 9,
                    tabs: vec![crate::v2_browser_runtime::BrowserBackendTab {
                        backend_tab_id: "RAW_TAB_BIND_SECRET".into(),
                        title: Some("Example".into()),
                        url: Some("https://example.com".into()),
                        active: Some(true),
                    }],
                },
            },
        )
        .unwrap();
        let bind_wire = match bind_response {
            CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            other => panic!("unexpected browser response: {other:?}"),
        };
        assert!(!bind_wire.contains("RAW_TARGET_BIND_SECRET"));
        assert!(!bind_wire.contains("RAW_TAB_BIND_SECRET"));
        assert!(bind_wire.contains("ref_"));

        let (target_ref, tab_ref) = {
            let mut state = service.interactions.lock().await;
            let target_ref = state
                .browser_refs
                .mint_target(&binding, "RAW_TARGET_SNAPSHOT_SECRET")
                .unwrap();
            let tab_ref = state
                .browser_refs
                .mint_tab(&binding, &target_ref, "RAW_TAB_SNAPSHOT_SECRET")
                .unwrap();
            (target_ref, tab_ref)
        };
        let inspect_command = BrowserBackendCommand::Inspect {
            context_id: binding.id.as_str().to_owned(),
            backend_target_id: "RAW_TARGET_SNAPSHOT_SECRET".into(),
            backend_tab_id: "RAW_TAB_SNAPSHOT_SECRET".into(),
            backend_scope_ref: None,
            query: None,
            backend_continuation: None,
            include_screenshot: false,
        };
        let snapshot_response = V2NorthboundMcp::publicize_browser_result(
            &mut *service.interactions.lock().await,
            PreparedBrowserCall {
                binding: binding.clone(),
                command: inspect_command,
                public_target_ref: Some(target_ref),
                public_tab_ref: Some(tab_ref),
                upload_refs: Vec::new(),
            },
            DeviceResult::Browser {
                result: BrowserBackendResult::Snapshot {
                    backend_snapshot_id: "RAW_SNAPSHOT_SECRET".into(),
                    outline: "button Example".into(),
                    action_refs: vec![BrowserBackendSemanticRef {
                        backend_ref: "RAW_ACTION_REF_SECRET".into(),
                        role: "button".into(),
                        name: Some("Example".into()),
                        value: None,
                        states: vec![],
                        actions: vec![BrowserAction::Click],
                        frame: "main".into(),
                        visibility: "visible".into(),
                    }],
                    content_refs: vec![BrowserBackendSemanticRef {
                        backend_ref: "RAW_CONTENT_REF_SECRET".into(),
                        role: "text".into(),
                        name: Some("Content".into()),
                        value: None,
                        states: vec![],
                        actions: vec![],
                        frame: "main".into(),
                        visibility: "visible".into(),
                    }],
                    complete: false,
                    omitted: 1,
                    backend_continuation: Some("RAW_CONTINUATION_SECRET".into()),
                    screenshot: None,
                },
            },
        )
        .unwrap();
        let snapshot_wire = match snapshot_response {
            CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            other => panic!("unexpected browser response: {other:?}"),
        };
        for secret in [
            "RAW_TARGET_SNAPSHOT_SECRET",
            "RAW_TAB_SNAPSHOT_SECRET",
            "RAW_SNAPSHOT_SECRET",
            "RAW_ACTION_REF_SECRET",
            "RAW_CONTENT_REF_SECRET",
            "RAW_CONTINUATION_SECRET",
        ] {
            assert!(
                !snapshot_wire.contains(secret),
                "backend identity leaked in snapshot"
            );
        }
        assert!(snapshot_wire.contains("ref_"));

        drop(service);
        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn unified_status_is_read_only_privacy_bounded_and_visible_while_agent_is_offline() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };

        let device_identity = DeviceIdentity::generate();
        let state_dir = temp_state_dir("offline-unified-status");
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(1),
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
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "status-user").unwrap();
        let other =
            AuthenticatedClientPrincipal::new("https://auth.example", "other-user").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, handle.device_id(), DeviceCapability::ReadFile);
        let service = V2NorthboundMcp::new(handle.clone(), policy)
            .with_status_provider(Arc::new(StaticStatusProvider(healthy_operator_status())));

        let names: Vec<_> = service
            .tools_for(&principal)
            .await
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(names, vec![TOOL_CUMG_STATUS.to_owned()]);
        assert!(handle.desktop_quarantine().await.is_none());

        let response = service.cumg_status(&principal).await.unwrap();
        let wire = match response {
            CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            other => panic!("unexpected status response: {other:?}"),
        };
        assert!(wire.contains("unavailable"));
        assert!(wire.contains("control_plane_unavailable"));
        assert!(wire.contains("live_quarantine_count"));
        assert!(wire.contains("inspect_doctor"));
        assert!(wire.contains("not_configured"));
        let loaded = service.clone().with_request_fingerprint_secret(
            b"fixture-secret-not-for-status-output-012345".as_slice(),
        );
        let loaded_wire = match loaded.cumg_status(&principal).await.unwrap() {
            CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            other => panic!("unexpected status response: {other:?}"),
        };
        assert!(loaded_wire.contains("loaded"));
        assert!(!loaded_wire.contains("fixture-secret-not-for-status-output"));
        assert!(loaded.cumg_status(&other).await.is_err());
        for forbidden in [
            "operation_id",
            "argv",
            "cwd",
            "typed_text",
            "clipboard",
            "credential",
            "token",
            "locator",
        ] {
            assert!(!wire.contains(forbidden), "status leaked {forbidden}");
        }
        assert!(handle.desktop_quarantine().await.is_none());
        assert!(service.cumg_status(&other).await.is_err());

        drop(service);
        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn operation_recovery_remains_discoverable_while_agent_is_offline() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };

        let device_identity = DeviceIdentity::generate();
        let state_dir = temp_state_dir("offline-recovery-discovery");
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(1),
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
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "recovery-user").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, handle.device_id(), DeviceCapability::Shell);
        let service = V2NorthboundMcp::new(handle, policy);

        let names: Vec<_> = service
            .tools_for(&principal)
            .await
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(names, vec![TOOL_GET_OPERATION.to_owned()]);

        drop(service);
        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn authenticated_2026_mcp_request_exposes_no_device_tools_without_live_agent() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };

        let device_identity = DeviceIdentity::generate();
        let state_dir = temp_state_dir("mcp-http");
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(1),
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
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let device_id = hub.device_id().to_owned();
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "user-1").unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(&principal, &device_id, DeviceCapability::ReadFile);

        let config = NorthboundMcpConfig::new(
            "https://hub.example/mcp",
            "https://auth.example",
            vec!["mcp:use".into()],
        )
        .unwrap();
        let router = build_northbound_router(
            V2NorthboundMcp::new(handle, policy),
            config,
            Arc::new(FakeVerifier {
                result: Ok(verified(&["mcp:use"])),
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let rejected = Client::new()
            .post(format!("http://{address}/mcp"))
            .bearer_auth("northbound-only-token")
            .header("Origin", "https://evil.example")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

        let wrong_port = Client::new()
            .post(format!("http://{address}/mcp"))
            .bearer_auth("northbound-only-token")
            .header("Origin", "https://hub.example:8443")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_port.status(), StatusCode::FORBIDDEN);

        let response = Client::new()
            .post(format!("http://{address}/mcp"))
            .bearer_auth("northbound-only-token")
            .header("Origin", "https://hub.example")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let raw = response.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "unexpected MCP response: {raw}");
        let body: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|error| panic!("non-JSON MCP response ({error}): {raw}"));
        let tools = body["result"]["tools"].as_array().unwrap();
        let names: Vec<_> = tools
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        // Authentication and policy allow are necessary but not sufficient. This
        // fixture has no live Agent advertisement, so discovery must stay empty.
        assert!(names.is_empty());

        task.abort();
        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn trusted_proxy_mcp_ignores_caller_identity_but_requires_live_agent() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };

        let device_identity = DeviceIdentity::generate();
        let state_dir = temp_state_dir("trusted-proxy-mcp-http");
        let (hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(1),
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
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let device_id = hub.device_id().to_owned();
        let proxy_config = TrustedProxyConfig::new(
            "https://hub.example/mcp",
            "https://access.example",
            "fixed-user",
        )
        .unwrap();
        let mut policy = ClientAuthorizationPolicy::default();
        policy.allow_device_capability(
            proxy_config.principal(),
            &device_id,
            DeviceCapability::ReadFile,
        );
        let router = build_trusted_proxy_router(V2NorthboundMcp::new(handle, policy), proxy_config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let rejected = Client::new()
            .post(format!("http://{address}/mcp"))
            .header("Origin", "https://evil.example")
            .header("X-User", "attacker-selected-user")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

        let wrong_port = Client::new()
            .post(format!("http://{address}/mcp"))
            .header("Origin", "https://hub.example:8443")
            .header("X-User", "attacker-selected-user")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_port.status(), StatusCode::FORBIDDEN);

        let response = Client::new()
            .post(format!("http://{address}/mcp"))
            .header("Origin", "https://hub.example")
            .header("X-User", "attacker-selected-user")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let raw = response.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "unexpected MCP response: {raw}");
        let body: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|error| panic!("non-JSON MCP response ({error}): {raw}"));
        let names: Vec<_> = body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        // The fixed trusted-proxy principal is still authoritative, but policy
        // alone does not manufacture a backend capability while the Agent is offline.
        assert!(names.is_empty());

        task.abort();
        drop(hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[test]
    fn oauth_debug_representations_redact_secret_and_principal() {
        let secret = "INTROSPECTION_SECRET_DO_NOT_LOG";
        let config = OAuthIntrospectionConfig::new(
            "https://auth.example",
            "https://hub.example/mcp",
            "https://auth.example/introspect",
            "client-id",
            secret,
        );
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(secret));
        assert!(rendered.contains("[REDACTED]"));

        let token = VerifiedAccessToken {
            principal: AuthenticatedClientPrincipal::new(
                "https://auth.example",
                "PRIVATE_SUBJECT_DO_NOT_LOG",
            )
            .unwrap(),
            scopes: ["mcp:use".to_owned()].into_iter().collect(),
        };
        let token_debug = format!("{token:?}");
        assert!(!token_debug.contains("PRIVATE_SUBJECT_DO_NOT_LOG"));
        assert!(token_debug.contains("[REDACTED]"));
    }

    #[test]
    fn live_backend_advertisement_narrows_semantic_discovery_fail_closed() {
        let advertisement = CapabilityAdvertisement {
            backend: "fixture".into(),
            backend_version: "1".into(),
            platform: "test".into(),
            capability_schema_version: crate::v2_m0::CAPABILITY_SCHEMA_VERSION,
            revision: 1,
            supported: vec![DeviceCapability::ListWindows],
        };
        assert!(capability_is_live(
            Some(&advertisement),
            DeviceCapability::ListWindows,
        ));
        assert!(!capability_is_live(
            Some(&advertisement),
            DeviceCapability::InspectWindow,
        ));
        // Discovery is the exact intersection of policy and a live backend
        // advertisement. An offline Agent exposes no semantic device tools.
        assert!(!capability_is_live(None, DeviceCapability::InspectWindow,));
    }

    #[test]
    fn northbound_exposes_typed_semantic_capabilities_without_generic_raw_tool() {
        let mappings = [
            (TOOL_LIST_APPS, DeviceCapability::ListApplications),
            (TOOL_GET_SCREEN_SIZE, DeviceCapability::ScreenGeometry),
            (TOOL_SCREENSHOT, DeviceCapability::Screenshot),
            (TOOL_CLICK, DeviceCapability::PointerClick),
            (TOOL_DRAG, DeviceCapability::PointerDrag),
            (TOOL_TYPE_TEXT, DeviceCapability::TypeText),
            (TOOL_EXECUTE_PROCESS, DeviceCapability::ExecuteProcess),
            (TOOL_SHELL, DeviceCapability::Shell),
            (
                TOOL_READ_PROCESS_OUTPUT,
                DeviceCapability::ReadProcessOutput,
            ),
            (TOOL_MANAGED_JOB_START, DeviceCapability::ManagedJobControl),
            (TOOL_MANAGED_JOB_STATUS, DeviceCapability::ManagedJobObserve),
            (TOOL_MANAGED_JOB_OUTPUT, DeviceCapability::ManagedJobObserve),
            (TOOL_MANAGED_JOB_RENEW, DeviceCapability::ManagedJobControl),
            (TOOL_MANAGED_JOB_STOP, DeviceCapability::ManagedJobControl),
            (
                TOOL_PLAYWRIGHT_TEST_START,
                DeviceCapability::PlaywrightTestControl,
            ),
            (
                TOOL_PLAYWRIGHT_TEST_STATUS,
                DeviceCapability::PlaywrightTestObserve,
            ),
            (
                TOOL_PLAYWRIGHT_TEST_OUTPUT,
                DeviceCapability::PlaywrightTestObserve,
            ),
            (
                TOOL_PLAYWRIGHT_TEST_STOP,
                DeviceCapability::PlaywrightTestControl,
            ),
            (TOOL_READ_FILE, DeviceCapability::ReadFile),
            (TOOL_LIST_DIRECTORY, DeviceCapability::ListDirectory),
            (TOOL_STORAGE_CAPACITY, DeviceCapability::StorageCapacity),
            (
                TOOL_WRITE_WORKSPACE_FILE,
                DeviceCapability::WriteWorkspaceFile,
            ),
            (TOOL_LIST_WINDOWS, DeviceCapability::ListWindows),
            (TOOL_LAUNCH_APPLICATION, DeviceCapability::LaunchApplication),
            (TOOL_INSPECT_WINDOW, DeviceCapability::InspectWindow),
            (TOOL_VERIFY_UI_STATE, DeviceCapability::VerifyUiState),
            (
                TOOL_TERMINATE_APPLICATION,
                DeviceCapability::TerminateApplication,
            ),
            (TOOL_ACTIVATE_WINDOW, DeviceCapability::ActivateWindow),
            (TOOL_SET_WINDOW_FRAME, DeviceCapability::SetWindowFrame),
            (TOOL_INVOKE_MENU, DeviceCapability::InvokeMenu),
            (TOOL_KEYBOARD_INPUT, DeviceCapability::KeyboardInput),
            (TOOL_SCROLL, DeviceCapability::Scroll),
            (TOOL_CLIPBOARD_READ, DeviceCapability::ClipboardRead),
            (TOOL_CLIPBOARD_WRITE, DeviceCapability::ClipboardWrite),
            (TOOL_GET_POINTER_POSITION, DeviceCapability::PointerPosition),
            (TOOL_MOVE_POINTER, DeviceCapability::MovePointer),
            (TOOL_SET_UI_VALUE, DeviceCapability::SetUiValue),
            (TOOL_CAPTURE_REGION, DeviceCapability::CaptureRegion),
            (
                TOOL_EXPAND_INTERACTION_SCOPE,
                DeviceCapability::DesktopScope,
            ),
            (TOOL_BROWSER_PREPARE, DeviceCapability::BrowserPrepare),
            (TOOL_BROWSER_BIND, DeviceCapability::BrowserInspect),
            (TOOL_BROWSER_INSPECT, DeviceCapability::BrowserInspect),
            (TOOL_BROWSER_NAVIGATE, DeviceCapability::BrowserNavigate),
            (TOOL_BROWSER_CLICK, DeviceCapability::BrowserClick),
            (TOOL_BROWSER_TYPE, DeviceCapability::BrowserType),
            (TOOL_BROWSER_DIALOG, DeviceCapability::BrowserDialog),
            (TOOL_BROWSER_POINTER, DeviceCapability::BrowserPointer),
            (
                TOOL_BROWSER_STAGE_UPLOAD_FILE,
                DeviceCapability::BrowserUploadFile,
            ),
            (
                TOOL_BROWSER_UPLOAD_FILE,
                DeviceCapability::BrowserUploadFile,
            ),
            (TOOL_BROWSER_DOWNLOAD, DeviceCapability::BrowserDownload),
        ];
        for (tool, capability) in mappings {
            assert_eq!(tool_capability(tool), Some(capability));
        }
        assert_eq!(tool_capability(TOOL_OPEN_INTERACTION_CONTEXT), None);
        assert_eq!(tool_capability(TOOL_CLOSE_INTERACTION_CONTEXT), None);
        assert_eq!(tool_capability(TOOL_GET_OPERATION), None);
        assert_eq!(tool_capability(TOOL_CUMG_STATUS), None);
        let names: Vec<_> = all_tools()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(names.len(), mappings.len() + 4);
        let unique_names = names.iter().collect::<std::collections::HashSet<_>>();
        assert_eq!(unique_names.len(), names.len(), "duplicate MCP tool name");
        assert!(names.contains(&TOOL_OPEN_INTERACTION_CONTEXT.to_owned()));
        assert!(names.contains(&TOOL_CLOSE_INTERACTION_CONTEXT.to_owned()));
        assert!(names.contains(&TOOL_GET_OPERATION.to_owned()));
        assert!(names.contains(&TOOL_CUMG_STATUS.to_owned()));
        assert!(
            !names
                .iter()
                .any(|name| name == "raw_cua" || name == "call_tool")
        );
        assert!(!names.iter().any(|name| name == "browser_upload"));
        assert!(!names.iter().any(|name| name == "browser_download"));
        assert_eq!(tool_capability("browser_upload"), None);
        assert_eq!(tool_capability("browser_download"), None);
    }

    #[test]
    fn browser_core_rejects_desktop_scoped_contexts_without_implicit_downgrade() {
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "browser-user").unwrap();
        let mut binding = InteractionContextManager::new(InteractionContextLimits::default())
            .unwrap()
            .open(&principal, "dev-browser", 3, 4, 1)
            .unwrap();
        assert_eq!(binding.scope, InteractionScope::WindowScoped);
        assert!(require_browser_window_scope(binding.clone()).is_ok());
        binding.scope = InteractionScope::DesktopScoped;
        assert!(require_browser_window_scope(binding).is_err());
    }

    #[test]
    fn browser_tool_schemas_expose_only_cumg_semantics_and_safe_transfer_surface() {
        let tools = all_tools();
        let browser_names = [
            TOOL_BROWSER_PREPARE,
            TOOL_BROWSER_BIND,
            TOOL_BROWSER_INSPECT,
            TOOL_BROWSER_NAVIGATE,
            TOOL_BROWSER_CLICK,
            TOOL_BROWSER_TYPE,
            TOOL_BROWSER_DIALOG,
            TOOL_BROWSER_POINTER,
            TOOL_BROWSER_STAGE_UPLOAD_FILE,
            TOOL_BROWSER_UPLOAD_FILE,
            TOOL_BROWSER_DOWNLOAD,
        ];
        for name in browser_names {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            let schema = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(!schema.contains("target_id"));
            assert!(!schema.contains("tab_id"));
            assert!(!schema.contains("cdp"));
            assert!(!schema.contains("approval"));
            assert!(!schema.contains("bearer"));
            assert!(!schema.contains("proxy"));
        }
        assert!(
            tools
                .iter()
                .any(|tool| tool.name.as_ref() == TOOL_BROWSER_STAGE_UPLOAD_FILE)
        );
        assert!(
            tools
                .iter()
                .any(|tool| tool.name.as_ref() == TOOL_BROWSER_UPLOAD_FILE)
        );
        assert!(
            tools
                .iter()
                .any(|tool| tool.name.as_ref() == TOOL_BROWSER_DOWNLOAD)
        );
        assert!(
            !tools
                .iter()
                .any(|tool| tool.name.as_ref() == "browser_download")
        );
    }

    #[test]
    fn browser_dialog_inspect_cannot_smuggle_resolution_authority() {
        let base = json!({
            "context_id": "ctx_0123456789abcdef0123456789abcdef",
            "target_ref": "ref_0123456789abcdef0123456789abcdef",
            "tab_ref": "ref_1123456789abcdef0123456789abcdef",
            "action": "inspect",
            "delivery": "background"
        });
        let request: BrowserDialogRequest = serde_json::from_value(base.clone()).unwrap();
        assert!(request.validate().is_ok());

        let mut with_ref = base.clone();
        with_ref["dialog_ref"] = json!("ref_2123456789abcdef0123456789abcdef");
        let request: BrowserDialogRequest = serde_json::from_value(with_ref).unwrap();
        assert_eq!(
            request.validate(),
            Err(BrowserContractError::InvalidDialogAction)
        );

        let mut foreground = base;
        foreground["delivery"] = json!("foreground");
        let request: BrowserDialogRequest = serde_json::from_value(foreground).unwrap();
        assert_eq!(
            request.validate(),
            Err(BrowserContractError::InvalidDialogAction)
        );
    }

    #[test]
    fn operation_recovery_ids_and_states_are_closed_and_stable() {
        let valid = "op_0123456789abcdef0123456789abcdef";
        assert!(validate_operation_id(valid).is_ok());
        for invalid in [
            "",
            "op_0123",
            "OP_0123456789abcdef0123456789abcdef",
            "op_0123456789ABCDEF0123456789abcdef",
            "op_0123456789abcdef0123456789abcdeg",
        ] {
            assert!(
                validate_operation_id(invalid).is_err(),
                "accepted {invalid}"
            );
        }

        let output = crate::v2_m0::ProcessOutput {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: true,
            cancelled: false,
            duration_ms: 10,
        };
        assert_eq!(
            public_recovery_state(
                HubOperationState::Failed,
                Some(&RecoverableOperationResult::Shell { output })
            ),
            "timed_out"
        );
        assert_eq!(
            public_recovery_state(HubOperationState::Indeterminate, None),
            "indeterminate"
        );
        assert_eq!(
            public_recovery_state(HubOperationState::Dispatched, None),
            "running"
        );
        let mut guidance = json!({});
        add_indeterminate_guidance(&mut guidance, "get_operation_then_reconcile");
        assert_eq!(
            guidance,
            json!({
                "execution_may_have_occurred": true,
                "blind_replay_safe": false,
                "next_action": "get_operation_then_reconcile",
                "follow_up_effectful_operation": "new_operation_id_required"
            })
        );
        let mut confirmed = json!({});
        add_confirmed_not_executed_guidance(&mut confirmed);
        assert_eq!(
            confirmed,
            json!({
                "execution_may_have_occurred": false,
                "blind_replay_safe": false,
                "next_action": "retry_with_new_operation_id_if_still_needed",
                "follow_up_effectful_operation": "new_operation_id_required"
            })
        );
    }

    #[test]
    fn shell_tool_description_pins_platform_dialects() {
        let tool = all_tools()
            .into_iter()
            .find(|tool| tool.name.as_ref() == TOOL_SHELL)
            .unwrap();
        let value = serde_json::to_value(tool).unwrap();
        let description = value["description"].as_str().unwrap();
        assert!(description.contains("cmd.exe /D /S /C"));
        assert!(description.contains("%NAME%"));
        assert!(description.contains("/bin/sh -c"));
        assert!(description.contains("do not wrap the entire command"));
    }
    #[test]
    fn effectful_tool_schemas_accept_bounded_audit_labels_but_observe_tools_do_not() {
        let tools = all_tools();
        for name in [
            TOOL_SHELL,
            TOOL_EXECUTE_PROCESS,
            TOOL_BROWSER_NAVIGATE,
            TOOL_CLICK,
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap();
            let schema = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(
                schema.contains("workflow_id"),
                "missing workflow_id on {name}"
            );
            assert!(
                schema.contains("workflow_step_id"),
                "missing workflow_step_id on {name}"
            );
            assert!(
                schema.contains("client_correlation_id"),
                "missing client_correlation_id on {name}"
            );
            assert!(schema.contains("operation_purpose"));
            assert!(schema.contains("disk_capacity_check"));
            assert!(schema.contains("^[A-Za-z0-9_.:-]+$"));
        }
        for name in [
            TOOL_GET_OPERATION,
            TOOL_CUMG_STATUS,
            TOOL_READ_FILE,
            TOOL_BROWSER_INSPECT,
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap();
            let schema = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(
                !schema.contains("workflow_id"),
                "audit label leaked onto {name}"
            );
            assert!(!schema.contains("operation_purpose"));
        }
    }

    #[test]
    fn audit_labels_are_stripped_before_strict_tool_argument_parsing() {
        let mut arguments = Some(
            serde_json::json!({
                "operation_id": "op_0123456789abcdef0123456789abcdef",
                "workflow_id": "wf_release_42",
                "workflow_step_id": "step_verify",
                "client_correlation_id": "corr_7",
                "operation_purpose": "test_execution",
                "command": "echo bounded",
                "cwd": "/tmp",
                "env": {},
                "timeout_ms": 1000
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let audit = extract_audit_metadata(&mut arguments).unwrap();
        assert_eq!(audit.workflow_id.as_deref(), Some("wf_release_42"));
        assert_eq!(audit.workflow_step_id.as_deref(), Some("step_verify"));
        assert_eq!(audit.client_correlation_id.as_deref(), Some("corr_7"));
        assert_eq!(
            audit.operation_purpose,
            Some(OperationPurposeV1::TestExecution)
        );
        for value in [
            json!("raw-secret-value"),
            json!(null),
            json!(123),
            json!("ディスク"),
        ] {
            let mut invalid = Some(
                json!({"operation_purpose": value})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            assert!(extract_audit_metadata(&mut invalid).is_err());
        }
        let parsed: ShellArgs = parse_arguments(arguments).unwrap();
        assert_eq!(parsed.command, "echo bounded");

        let mut invalid = Some(
            serde_json::json!({"workflow_id": "contains whitespace"})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert!(extract_audit_metadata(&mut invalid).is_err());
    }

    #[test]
    fn process_and_shell_schemas_expose_bounded_execution_environment_contract() {
        let tools = all_tools();
        for name in [TOOL_EXECUTE_PROCESS, TOOL_SHELL] {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap();
            let contract = tool
                .input_schema
                .get("x-cumg-execution-environment")
                .unwrap();
            assert_eq!(contract["profile"], "constrained", "{name}");
            assert_eq!(contract["child_environment_reset"], true, "{name}");
            assert_eq!(
                contract["environment_inheritance"], "allowlisted_agent_service_environment",
                "{name}"
            );
            assert_eq!(
                contract["path_inheritance"], "agent_service_environment_if_present",
                "{name}"
            );
            assert_eq!(contract["caller_path_override"], false, "{name}");
            assert_eq!(contract["login_profile_loading"], false, "{name}");
            assert_eq!(
                contract["missing_executable_next_action"], "use_absolute_executable_path",
                "{name}"
            );
            assert_eq!(contract["authority"], "non_authoritative", "{name}");

            let env_description = tool.input_schema["properties"]["env"]["description"]
                .as_str()
                .unwrap();
            assert!(env_description.contains("PATH"));
            assert!(env_description.contains("cannot be overridden"));

            let serialized = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(!serialized.contains("/opt/homebrew"));
            assert!(!serialized.contains("/Users/"));
            assert!(!serialized.contains("AWS_SECRET_ACCESS_KEY"));
        }

        let observe = tools
            .iter()
            .find(|tool| tool.name.as_ref() == TOOL_READ_FILE)
            .unwrap();
        assert!(
            observe
                .input_schema
                .get("x-cumg-execution-environment")
                .is_none()
        );
    }

    #[test]
    fn effectful_tool_schemas_expose_optional_recovery_ref() {
        let tools = all_tools();
        for name in [
            TOOL_EXECUTE_PROCESS,
            TOOL_SHELL,
            TOOL_CLICK,
            TOOL_TYPE_TEXT,
            TOOL_LAUNCH_APPLICATION,
            TOOL_BROWSER_NAVIGATE,
            TOOL_BROWSER_TYPE,
            TOOL_BROWSER_DOWNLOAD,
            TOOL_GET_OPERATION,
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap();
            let schema = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(
                schema.contains("operation_id"),
                "missing operation_id on {name}"
            );
            assert!(schema.contains("^op_[0-9a-f]{32}$"));
            assert!(schema.contains("fresh cryptographically secure random 128-bit value"));
            assert!(schema.contains("Never hand-author"));
            assert!(schema.contains("retain it for get_operation"));
        }
        for name in [TOOL_SCREENSHOT, TOOL_READ_FILE, TOOL_BROWSER_INSPECT] {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap();
            let schema = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(
                !schema.contains("operation_id"),
                "recovery ref leaked onto {name}"
            );
        }
        let recovery = tools
            .iter()
            .find(|tool| tool.name.as_ref() == TOOL_GET_OPERATION)
            .unwrap();
        assert_eq!(
            recovery.annotations.as_ref().and_then(|a| a.read_only_hint),
            Some(true)
        );
    }

    #[test]
    fn effectful_operation_id_is_removed_before_strict_argument_parsing() {
        let operation_id = "op_0123456789abcdef0123456789abcdef";
        let mut arguments = Some(
            json!({"operation_id": operation_id, "x": 10, "y": 20})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert_eq!(
            requested_operation_id(TOOL_CLICK, &mut arguments)
                .unwrap()
                .as_deref(),
            Some(operation_id)
        );
        let parsed: ClickArgs = parse_arguments(arguments).unwrap();
        assert_eq!((parsed.x, parsed.y), (Some(10), Some(20)));

        let mut observe = Some(
            json!({"operation_id": operation_id, "path": "bounded.txt"})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert_eq!(
            requested_operation_id(TOOL_READ_FILE, &mut observe).unwrap(),
            None
        );
        assert!(parse_arguments::<ReadFileArgs>(observe).is_err());

        assert_eq!(
            recoverable_result_json(RecoverableOperationResult::EffectfulStatus),
            json!({"type": "effectful_status", "payload_retained": false})
        );
    }

    #[test]
    fn patterned_operation_id_is_shape_valid_but_not_recommended() {
        let patterned = "op_69696969696969696969696969696969";
        assert!(validate_operation_id(patterned).is_ok());

        let schema = serde_json::to_string(&operation_id_schema()).unwrap();
        assert!(schema.contains("Never hand-author"));
        assert!(schema.contains("patterned/counter values"));
    }

    #[test]
    fn operational_failures_are_tool_results_not_protocol_errors() {
        let error = hub_error_to_mcp(HubCommandError::DeviceIndeterminate {
            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
        });
        let data = error.data.as_ref().unwrap();
        assert_eq!(
            data.get("blocking_operation_id").and_then(Value::as_str),
            Some("op_0123456789abcdef0123456789abcdef")
        );
        assert!(data.get("operation_id").is_none());
        let response = execution_error_response(error);
        let serialized = match response {
            CallToolResponse::Complete(result) => {
                assert_eq!(result.is_error, Some(true));
                serde_json::to_string(&result).unwrap()
            }
            other => panic!("unexpected tool response: {other:?}"),
        };
        assert!(serialized.contains("device_indeterminate"));
        assert!(serialized.contains("retry_safe"));
        assert!(serialized.contains("execution_may_have_occurred"));
        assert!(serialized.contains("blind_replay_safe"));
        assert!(serialized.contains("get_operation_then_reconcile"));
        assert!(serialized.contains("new_operation_id_required"));
        assert!(serialized.contains("blocking_operation_id"));
        assert!(serialized.contains("op_0123456789abcdef0123456789abcdef"));
        assert!(!serialized.contains("ExceptionGroup"));

        let response = execution_error_response(hub_error_to_mcp(HubCommandError::Remote(
            crate::v2_m0::DeviceErrorCode::BrowserConsentRequired,
        )));
        let serialized = match response {
            CallToolResponse::Complete(result) => {
                assert_eq!(result.is_error, Some(true));
                serde_json::to_string(&result).unwrap()
            }
            other => panic!("unexpected tool response: {other:?}"),
        };
        assert!(serialized.contains("browser_consent_required"));
        assert!(!serialized.contains("provider"));
    }

    #[test]
    fn semantic_refusal_remediation_is_bounded_deterministic_and_non_authoritative() {
        let cases = [
            (
                "interaction_context_stale",
                "caller",
                "open_fresh_interaction_context",
            ),
            (
                "interaction_scope_expansion_required",
                "caller",
                "expand_interaction_scope_explicitly",
            ),
            (
                "ui_element_ref_stale",
                "caller",
                "refresh_window_snapshot_and_ref",
            ),
            ("browser_binding_stale", "caller", "refresh_browser_binding"),
            (
                "browser_ref_stale",
                "caller",
                "refresh_browser_snapshot_and_ref",
            ),
            (
                "browser_input_trust_unavailable",
                "caller",
                "inspect_trusted_input_route",
            ),
            (
                "browser_consent_required",
                "local_user",
                "obtain_browser_consent",
            ),
            (
                "browser_reconnect_exhausted",
                "operator",
                "inspect_browser_runtime",
            ),
            (
                "capability_not_authorized",
                "operator",
                "inspect_capability_or_policy",
            ),
            (
                "mutation_resume_required",
                "local_user",
                "local_user_resume_mutations",
            ),
        ];

        for (code, actor, action) in cases {
            let mut data = json!({"code": code});
            add_refusal_remediation(&mut data, code);
            assert_eq!(data["remediation_available"], true, "{code}");
            assert_eq!(data["required_actor"], actor, "{code}");
            assert_eq!(data["next_action"], action, "{code}");
            assert_eq!(data["same_operation_replay_safe"], false, "{code}");
            assert_eq!(data["remediation_is_authority"], false, "{code}");
            assert_eq!(data["fresh_call_required"], true, "{code}");
        }

        let mut unknown = json!({"code": "future_refusal_code"});
        add_refusal_remediation(&mut unknown, "future_refusal_code");
        assert_eq!(unknown, json!({"code": "future_refusal_code"}));
    }

    #[test]
    fn every_closed_browser_refusal_has_remediation_metadata() {
        let codes = [
            crate::v2_m0::DeviceErrorCode::BrowserRouteUnavailable,
            crate::v2_m0::DeviceErrorCode::BrowserRequiresSetup,
            crate::v2_m0::DeviceErrorCode::BrowserBindingAmbiguous,
            crate::v2_m0::DeviceErrorCode::BrowserBindingStale,
            crate::v2_m0::DeviceErrorCode::BrowserWrongTargetRefused,
            crate::v2_m0::DeviceErrorCode::BrowserTabRequired,
            crate::v2_m0::DeviceErrorCode::BrowserTabNotFound,
            crate::v2_m0::DeviceErrorCode::BrowserRefStale,
            crate::v2_m0::DeviceErrorCode::BrowserInputTrustUnavailable,
            crate::v2_m0::DeviceErrorCode::BrowserEndpointOwnerMismatch,
            crate::v2_m0::DeviceErrorCode::BrowserConsentRequired,
            crate::v2_m0::DeviceErrorCode::BrowserConsentRevoked,
            crate::v2_m0::DeviceErrorCode::BrowserReconnectExhausted,
            crate::v2_m0::DeviceErrorCode::BrowserInputIncomplete,
            crate::v2_m0::DeviceErrorCode::BrowserActionUnavailable,
            crate::v2_m0::DeviceErrorCode::BrowserOriginOutsideScope,
            crate::v2_m0::DeviceErrorCode::BrowserRefused,
        ];
        for code in codes {
            assert!(code.is_browser_refusal());
            let remediation = refusal_remediation(code.safe_code())
                .unwrap_or_else(|| panic!("missing remediation for {}", code.safe_code()));
            assert!(!remediation.next_action.is_empty());
            assert!(matches!(
                remediation.required_actor,
                "caller" | "local_user" | "operator"
            ));
            assert!(remediation.fresh_call_required);
        }
    }

    #[test]
    fn browser_refusals_surface_machine_readable_remediation_without_fallback() {
        let cases = [
            (
                crate::v2_m0::DeviceErrorCode::BrowserRouteUnavailable,
                "browser_prepare",
                "caller",
            ),
            (
                crate::v2_m0::DeviceErrorCode::BrowserRefStale,
                "refresh_browser_snapshot_and_ref",
                "caller",
            ),
            (
                crate::v2_m0::DeviceErrorCode::BrowserConsentRequired,
                "obtain_browser_consent",
                "local_user",
            ),
            (
                crate::v2_m0::DeviceErrorCode::BrowserReconnectExhausted,
                "inspect_browser_runtime",
                "operator",
            ),
        ];
        for (code, next_action, actor) in cases {
            let error = hub_error_to_mcp(HubCommandError::Remote(code));
            let data = error.data.as_ref().unwrap();
            assert_eq!(data["code"], code.safe_code());
            assert_eq!(data["next_action"], next_action);
            assert_eq!(data["required_actor"], actor);
            assert_eq!(data["same_operation_replay_safe"], false);
            assert_eq!(data["remediation_is_authority"], false);

            let response = execution_error_response(error);
            let serialized = match response {
                CallToolResponse::Complete(result) => {
                    assert_eq!(result.is_error, Some(true));
                    serde_json::to_string(&result).unwrap()
                }
                other => panic!("unexpected tool response: {other:?}"),
            };
            assert!(serialized.contains(next_action));
            assert!(serialized.contains(actor));
            assert!(!serialized.contains("auto_fallback"));
            assert!(!serialized.contains("auto_escalate"));
            assert!(!serialized.contains("provider_message"));
        }
    }

    #[test]
    fn interaction_refusals_use_codes_not_message_parsing() {
        let stale = semantic_refusal_error(
            "Interaction context is invalid, stale, or expired",
            "interaction_context_stale",
        );
        let stale_data = stale.data.as_ref().unwrap();
        assert_eq!(stale_data["code"], "interaction_context_stale");
        assert_eq!(stale_data["next_action"], "open_fresh_interaction_context");
        assert_eq!(stale_data["required_actor"], "caller");

        let scope = semantic_refusal_error(
            "Interaction context has not been explicitly expanded to desktop scope",
            "interaction_scope_expansion_required",
        );
        let scope_data = scope.data.as_ref().unwrap();
        assert_eq!(scope_data["code"], "interaction_scope_expansion_required");
        assert_eq!(
            scope_data["next_action"],
            "expand_interaction_scope_explicitly"
        );
        assert_eq!(scope_data["same_operation_replay_safe"], false);

        let browser = browser_ref_error_to_mcp(BrowserRefError::UnknownRef);
        let browser_data = browser.data.as_ref().unwrap();
        assert_eq!(browser_data["code"], "browser_ref_stale");
        assert_eq!(
            browser_data["next_action"],
            "refresh_browser_snapshot_and_ref"
        );
    }

    #[test]
    fn mutation_resume_guidance_survives_tool_result_projection() {
        let response =
            execution_error_response(hub_error_to_mcp(HubCommandError::MutationResumeRequired {
                operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            }));
        let serialized = match response {
            CallToolResponse::Complete(result) => {
                assert_eq!(result.is_error, Some(true));
                serde_json::to_string(&result).unwrap()
            }
            other => panic!("unexpected tool response: {other:?}"),
        };
        for expected in [
            "mutation_resume_required",
            "local_user_resume_mutations",
            "local_user",
            "same_operation_replay_safe",
            "remediation_is_authority",
            "effectful_execution_fenced",
        ] {
            assert!(serialized.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn process_policy_failures_are_stable_privacy_safe_northbound_codes() {
        let cases = [
            (
                crate::v2_m0::DeviceErrorCode::WorkingDirectoryDenied,
                "working_directory_denied",
                "Working directory is outside the allowed roots",
            ),
            (
                crate::v2_m0::DeviceErrorCode::InvalidTimeout,
                "invalid_timeout",
                "Timeout is outside the allowed range",
            ),
            (
                crate::v2_m0::DeviceErrorCode::ProgramDenied,
                "program_denied",
                "Program is not allowed",
            ),
            (
                crate::v2_m0::DeviceErrorCode::ProcessSpawnFailed,
                "process_spawn_failed",
                "Process could not be started",
            ),
        ];
        for (code, expected_code, expected_message) in cases {
            let response =
                execution_error_response(hub_error_to_mcp(HubCommandError::Remote(code)));
            let serialized = match response {
                CallToolResponse::Complete(result) => {
                    assert_eq!(result.is_error, Some(true));
                    serde_json::to_string(&result).unwrap()
                }
                other => panic!("unexpected tool response: {other:?}"),
            };
            assert!(serialized.contains(expected_code));
            assert!(serialized.contains(expected_message));
            assert!(!serialized.contains("/Users/"));
            assert!(!serialized.contains("C:\\Users\\"));
            assert!(!serialized.contains("secret-value"));
        }
    }

    #[test]
    fn authorization_denial_remains_distinct_from_execution_policy() {
        let authorization = serde_json::to_string(&capability_not_authorized_error()).unwrap();
        let policy = serde_json::to_string(&hub_error_to_mcp(HubCommandError::Remote(
            crate::v2_m0::DeviceErrorCode::WorkingDirectoryDenied,
        )))
        .unwrap();
        assert!(authorization.contains("capability_not_authorized"));
        assert!(!authorization.contains("working_directory_denied"));
        assert!(policy.contains("working_directory_denied"));
        assert!(!policy.contains("capability_not_authorized"));
    }

    #[test]
    fn agent_offline_and_indeterminate_remain_distinct_from_execution_policy() {
        let offline =
            serde_json::to_string(&hub_error_to_mcp(HubCommandError::AgentOffline)).unwrap();
        let indeterminate =
            serde_json::to_string(&hub_error_to_mcp(HubCommandError::Indeterminate)).unwrap();
        let policy = serde_json::to_string(&hub_error_to_mcp(HubCommandError::Remote(
            crate::v2_m0::DeviceErrorCode::WorkingDirectoryDenied,
        )))
        .unwrap();
        assert!(offline.contains("agent_offline"));
        assert!(indeterminate.contains("device_indeterminate"));
        assert!(indeterminate.contains("execution_may_have_occurred"));
        assert!(indeterminate.contains("inspect_reconciliation_status"));
        assert!(indeterminate.contains("new_operation_id_required"));
        assert!(policy.contains("working_directory_denied"));
    }

    #[test]
    fn cancellation_and_indeterminate_have_deliberate_safe_codes() {
        let cancelled = serde_json::to_string(&operation_cancelled_error()).unwrap();
        let cancelled_before_dispatch =
            serde_json::to_string(&hub_error_to_mcp(HubCommandError::CancelledBeforeDispatch))
                .unwrap();
        let indeterminate =
            serde_json::to_string(&hub_error_to_mcp(HubCommandError::Indeterminate)).unwrap();
        assert!(cancelled.contains("operation_cancelled"));
        assert!(cancelled_before_dispatch.contains("cancelled_before_dispatch"));
        assert!(indeterminate.contains("device_indeterminate"));
    }

    #[test]
    fn confirmed_not_executed_is_distinct_from_retry_safe_replay() {
        let error = hub_error_to_mcp(HubCommandError::ConfirmedNotExecuted);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["code"], "confirmed_not_executed");
        assert_eq!(data["execution_may_have_occurred"], false);
        assert_eq!(data["blind_replay_safe"], false);
        assert_eq!(
            data["next_action"],
            "retry_with_new_operation_id_if_still_needed"
        );
        assert_eq!(
            data["follow_up_effectful_operation"],
            "new_operation_id_required"
        );

        let response =
            execution_error_response(hub_error_to_mcp(HubCommandError::ConfirmedNotExecuted));
        let serialized = match response {
            CallToolResponse::Complete(result) => {
                assert_eq!(result.is_error, Some(true));
                serde_json::to_string(&result).unwrap()
            }
            other => panic!("unexpected tool response: {other:?}"),
        };
        assert!(serialized.contains("confirmed_not_executed"));
        assert!(serialized.contains("execution_may_have_occurred"));
        assert!(serialized.contains("blind_replay_safe"));
        assert!(serialized.contains("retry_with_new_operation_id_if_still_needed"));
        assert!(serialized.contains("new_operation_id_required"));
        assert!(serialized.contains("retry_safe"));
    }

    #[test]
    fn environment_policy_failures_are_stable_northbound_codes() {
        for (code, expected) in [
            (
                crate::v2_m0::DeviceErrorCode::EnvironmentKeyDenied,
                "environment_key_denied",
            ),
            (
                crate::v2_m0::DeviceErrorCode::InvalidEnvironment,
                "invalid_environment",
            ),
            (
                crate::v2_m0::DeviceErrorCode::TooManyEnvironmentEntries,
                "too_many_environment_entries",
            ),
        ] {
            let response =
                execution_error_response(hub_error_to_mcp(HubCommandError::Remote(code)));
            let serialized = match response {
                CallToolResponse::Complete(result) => {
                    assert_eq!(result.is_error, Some(true));
                    serde_json::to_string(&result).unwrap()
                }
                other => panic!("unexpected tool response: {other:?}"),
            };
            assert!(serialized.contains(expected));
            assert!(serialized.contains("retry_safe"));
            assert!(!serialized.contains("AWS_SECRET_ACCESS_KEY"));
            assert!(!serialized.contains("secret-value"));
        }

        let generic = serde_json::to_string(&hub_error_to_mcp(HubCommandError::Remote(
            crate::v2_m0::DeviceErrorCode::InternalFailure,
        )))
        .unwrap();
        assert!(generic.contains("internal_failure"));
        assert!(!generic.contains("process_"));
    }

    #[test]
    fn execution_budget_error_is_typed_and_payload_free() {
        let error = hub_error_to_mcp(HubCommandError::Remote(
            crate::v2_m0::DeviceErrorCode::ExecutionBudgetExceeded,
        ));
        let serialized = serde_json::to_string(&error).unwrap();
        assert!(serialized.contains("execution_budget_exceeded"));
        assert!(serialized.contains("configured backend execution budget"));
        assert!(!serialized.contains("hello"));
        assert!(!serialized.contains("1403"));
    }

    #[test]
    fn browser_refusal_mcp_error_carries_only_closed_safe_code() {
        let error = hub_error_to_mcp(HubCommandError::Remote(
            crate::v2_m0::DeviceErrorCode::BrowserInputTrustUnavailable,
        ));
        let serialized = serde_json::to_string(&error).unwrap();
        assert!(serialized.contains("browser_input_trust_unavailable"));
        assert!(!serialized.contains("provider"));
        assert!(!serialized.contains("CDP"));
        assert!(!serialized.contains("Chromium"));
    }

    #[test]
    fn pointer_button_and_drag_bounds_fail_closed() {
        assert_eq!(parse_pointer_button(None).unwrap(), PointerButton::Left);
        assert_eq!(
            parse_pointer_button(Some("right")).unwrap(),
            PointerButton::Right
        );
        assert!(parse_pointer_button(Some("primary")).is_err());
    }

    #[test]
    fn terminate_application_requires_bounded_recovery_identity_without_changing_agent_command() {
        let tools = all_tools();
        let tool = tools
            .iter()
            .find(|tool| tool.name.as_ref() == TOOL_TERMINATE_APPLICATION)
            .unwrap();
        let schema = serde_json::to_value(&tool.input_schema).unwrap();
        let required = schema["required"].as_array().unwrap();
        assert!(required.iter().any(|value| value == "process_id"));
        assert!(required.iter().any(|value| value == "application"));
        assert_eq!(
            schema["properties"]["application"]["maxLength"],
            MAX_RECOVERY_TARGET_TEXT_BYTES
        );

        assert!(
            parse_arguments::<TerminateApplicationArgs>(Some(
                serde_json::json!({"process_id": 42})
                    .as_object()
                    .unwrap()
                    .clone(),
            ))
            .is_err()
        );
        let args: TerminateApplicationArgs = parse_arguments(Some(
            serde_json::json!({"process_id": 42, "application": "Monokura"})
                .as_object()
                .unwrap()
                .clone(),
        ))
        .unwrap();
        assert_eq!(args.process_id, 42);
        assert_eq!(args.application, "Monokura");
        let command = DeviceCommand::TerminateApplication {
            process_id: args.process_id,
        };
        assert_eq!(
            command,
            DeviceCommand::TerminateApplication { process_id: 42 }
        );
    }

    #[test]
    fn browser_inbox_reuses_resolution_and_consumes_only_accepted_authority() {
        let principal =
            AuthenticatedClientPrincipal::new("https://auth.example", "browser").unwrap();
        let mut state = NorthboundInteractionState::new();
        let binding = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        let target = state.browser_refs.mint_target(&binding, "target").unwrap();
        let tab = state
            .browser_refs
            .mint_tab(&binding, &target, "tab")
            .unwrap();
        let other_tab = state
            .browser_refs
            .mint_tab(&binding, &target, "other-tab")
            .unwrap();
        let other_snapshot = state
            .browser_refs
            .begin_snapshot(&binding, &target, &other_tab, "other-snapshot")
            .unwrap();
        let other_element = state
            .browser_refs
            .mint_action_element(
                &binding,
                &target,
                &other_tab,
                &other_snapshot,
                "other-element",
                &[BrowserAction::Click],
            )
            .unwrap();
        let snapshot = state
            .browser_refs
            .begin_snapshot(&binding, &target, &tab, "snapshot")
            .unwrap();
        let element = state
            .browser_refs
            .mint_action_element(
                &binding,
                &target,
                &tab,
                &snapshot,
                "element",
                &[
                    BrowserAction::Click,
                    BrowserAction::Type,
                    BrowserAction::Pointer,
                    BrowserAction::Upload,
                ],
            )
            .unwrap();
        let continuation = state
            .browser_refs
            .mint_continuation(&binding, &target, &tab, &snapshot, "continuation")
            .unwrap();
        let dialog = state
            .browser_refs
            .mint_dialog(&binding, &target, &tab, "dialog")
            .unwrap();
        let file = state
            .refs
            .mint(&binding, ScopedRefKind::UploadFile, "file")
            .unwrap();
        let request = |fields: Value| {
            let mut args =
                json!({"context_id": binding.id.as_str(), "target_ref":target,"tab_ref":tab});
            args.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            args.as_object().cloned()
        };
        let requests = [
            (
                TOOL_BROWSER_INSPECT,
                request(json!({"continuation_ref":continuation,"include_screenshot":false})),
            ),
            (
                TOOL_BROWSER_INSPECT,
                request(json!({"scope_ref":element,"include_screenshot":false})),
            ),
            (
                TOOL_BROWSER_CLICK,
                request(
                    json!({"target":{"kind":"element","element_ref":element},"input_route":"trusted"}),
                ),
            ),
            (
                TOOL_BROWSER_TYPE,
                request(
                    json!({"element_ref":element,"text":"fixture","mode":"insert_text","replace":true}),
                ),
            ),
            (
                TOOL_BROWSER_DIALOG,
                request(json!({"dialog_ref":dialog,"action":"accept","delivery":"background"})),
            ),
            (
                TOOL_BROWSER_POINTER,
                request(
                    json!({"element_ref":element,"action":"drag","destination_ref":element,"delta_x":0,"delta_y":0,"input_route":"trusted"}),
                ),
            ),
            (
                TOOL_BROWSER_UPLOAD_FILE,
                request(json!({"element_ref":element,"file_refs":[file]})),
            ),
            (
                TOOL_BROWSER_DOWNLOAD,
                request(
                    json!({"element_ref":element,"destination_name":"fixture.txt","max_bytes":128,"overwrite":false}),
                ),
            ),
        ];
        // Preparation and final resolution use the same function. Repeated
        // preparation (e.g. denied auth or Busy) cannot consume authority.
        for (tool, args) in &requests {
            let first =
                V2NorthboundMcp::resolve_browser_call(&state, binding.clone(), tool, args.clone())
                    .unwrap();
            let second =
                V2NorthboundMcp::resolve_browser_call(&state, binding.clone(), tool, args.clone())
                    .unwrap();
            assert_eq!(first.command, second.command);
        }
        assert_eq!(
            state
                .refs
                .resolve(&file, &binding, ScopedRefKind::UploadFile),
            Ok("file")
        );
        let (tool, args) = &requests[6];
        let upload =
            V2NorthboundMcp::resolve_browser_call(&state, binding.clone(), tool, args.clone())
                .unwrap();
        state.record_browser_inbox(upload, "upload-accepted");
        assert!(
            state
                .refs
                .resolve(&file, &binding, ScopedRefKind::UploadFile)
                .is_err()
        );
        for (tool, args) in &requests {
            assert!(
                V2NorthboundMcp::resolve_browser_call(&state, binding.clone(), tool, args.clone())
                    .is_err(),
                "{tool} reused retired authority"
            );
        }
        assert!(
            state
                .browser_refs
                .resolve_action(
                    &binding,
                    &target,
                    &other_tab,
                    &other_element,
                    BrowserAction::Click
                )
                .is_ok()
        );
        // Late browser observations cannot publish after later accepted work.
        let inspect_args = request(json!({"include_screenshot":false}));
        let inspect_a = V2NorthboundMcp::resolve_browser_call(
            &state,
            binding.clone(),
            TOOL_BROWSER_INSPECT,
            inspect_args.clone(),
        )
        .unwrap();
        let inspect_b = V2NorthboundMcp::resolve_browser_call(
            &state,
            binding.clone(),
            TOOL_BROWSER_INSPECT,
            inspect_args.clone(),
        )
        .unwrap();
        state.record_browser_inbox(inspect_a, "inspection-a");
        state.record_browser_inbox(inspect_b, "inspection-b");
        let projected = V2NorthboundMcp::resolve_browser_call(
            &state,
            binding.clone(),
            TOOL_BROWSER_INSPECT,
            inspect_args,
        )
        .unwrap();
        let result = DeviceResult::Browser {
            result: BrowserBackendResult::Snapshot {
                backend_snapshot_id: "snapshot-b".into(),
                outline: String::new(),
                action_refs: vec![],
                content_refs: vec![],
                complete: true,
                omitted: 0,
                backend_continuation: None,
                screenshot: None,
            },
        };
        assert!(
            state
                .require_browser_publication(&projected, &result, "inspection-a")
                .is_err()
        );
        assert!(
            state
                .require_browser_publication(&projected, &result, "inspection-b")
                .is_ok()
        );
        // Rebinding invalidates old tab authority and supersedes old binds.
        let bind_args = json!({"context_id":binding.id.as_str(),"process_id":42,"window_id":9})
            .as_object()
            .cloned();
        let bind = V2NorthboundMcp::resolve_browser_call(
            &state,
            binding.clone(),
            TOOL_BROWSER_BIND,
            bind_args.clone(),
        )
        .unwrap();
        state.record_browser_inbox(bind, "bind-new");
        assert!(
            state
                .require_browser_publication(&projected, &result, "inspection-b")
                .is_err()
        );
        let bind = V2NorthboundMcp::resolve_browser_call(
            &state,
            binding.clone(),
            TOOL_BROWSER_BIND,
            bind_args,
        )
        .unwrap();
        let wrong_window = DeviceResult::Browser {
            result: BrowserBackendResult::Bound {
                backend_target_id: "wrong".into(),
                process_id: 42,
                window_id: 10,
                tabs: vec![],
            },
        };
        assert!(
            state
                .require_browser_publication(&bind, &wrong_window, "bind-old")
                .is_err()
        );
        assert!(
            state
                .require_browser_publication(&bind, &wrong_window, "bind-new")
                .is_ok()
        );
        assert!(V2NorthboundMcp::publicize_browser_result(&mut state, bind, wrong_window).is_err());
        assert!(state.browser_refs.is_empty());
    }

    #[test]
    fn device_mutation_retires_native_and_browser_authority_without_dropping_carriers() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "alice").unwrap();
        let other = AuthenticatedClientPrincipal::new("https://auth.example", "bob").unwrap();
        let mut state = NorthboundInteractionState::new();
        let native = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        let browser = state.contexts.open(&other, "device", 1, 2, 1).unwrap();
        state.record_native_inspection(&native.id, "native-observation");
        let native_ref = state
            .refs
            .mint_window_batch(
                &native,
                (42, 9),
                &[(ScopedRefKind::Element, "fixture-element")],
                &[],
            )
            .unwrap()
            .remove(0);
        let target = state
            .browser_refs
            .mint_target(&browser, "fixture-target")
            .unwrap();
        let tab = state
            .browser_refs
            .mint_tab(&browser, &target, "fixture-tab")
            .unwrap();
        let other_tab = state
            .browser_refs
            .mint_tab(&browser, &target, "fixture-other-tab")
            .unwrap();
        state
            .browser_bindings
            .insert(browser.id.clone(), "bind".into());
        use crate::v2_browser_refs::BrowserTabInboxKind;
        state
            .browser_refs
            .record_tab_inbox(
                &browser,
                &target,
                &tab,
                "browser-observation",
                BrowserTabInboxKind::DocumentObservation,
            )
            .unwrap();
        let snapshot = state
            .browser_refs
            .begin_snapshot(&browser, &target, &tab, "fixture-snapshot")
            .unwrap();
        let element = state
            .browser_refs
            .mint_action_element(
                &browser,
                &target,
                &tab,
                &snapshot,
                "fixture-action",
                &[BrowserAction::Click],
            )
            .unwrap();
        let continuation = state
            .browser_refs
            .mint_continuation(&browser, &target, &tab, &snapshot, "fixture-continuation")
            .unwrap();
        let dialog = state
            .browser_refs
            .mint_dialog(&browser, &target, &tab, "fixture-dialog")
            .unwrap();
        let other_snapshot = state
            .browser_refs
            .begin_snapshot(&browser, &target, &other_tab, "fixture-other-snapshot")
            .unwrap();
        let other_element = state
            .browser_refs
            .mint_action_element(
                &browser,
                &target,
                &other_tab,
                &other_snapshot,
                "fixture-other-action",
                &[BrowserAction::Click],
            )
            .unwrap();
        let file = state
            .refs
            .mint(&browser, ScopedRefKind::UploadFile, "fixture-file")
            .unwrap();
        state.delta_baselines.insert(
            native.id.clone(),
            WindowDeltaBaseline {
                target: (42, 9),
                bounds: (20, 5),
                complete: true,
                digests: vec![],
                snapshot_ref: "comparison-only".into(),
            },
        );
        let proof = NativeRefProof {
            public_ref: native_ref,
            target: (42, 9),
        };
        assert!(
            state
                .check_native_ref(&native, &proof, "fixture-element")
                .is_ok()
        );
        assert!(
            state
                .browser_refs
                .resolve_action(&browser, &target, &tab, &element, BrowserAction::Click)
                .is_ok()
        );
        // Device observations are invalidated at acceptance, not when a
        // potentially ambiguous provider result returns.
        state.retire_device_ui_observations();
        assert!(
            state
                .check_native_ref(&native, &proof, "fixture-element")
                .is_err()
        );
        assert!(
            state
                .require_latest_native_inspection(&native.id, "native-observation")
                .is_err()
        );
        assert!(
            state
                .browser_refs
                .require_latest_tab_inbox(&browser, &target, &tab, "browser-observation")
                .is_err()
        );
        assert!(state.browser_bindings.is_empty());
        assert!(
            state
                .browser_refs
                .resolve_action(&browser, &target, &tab, &element, BrowserAction::Click)
                .is_err()
        );
        assert!(
            state
                .browser_refs
                .resolve_action(
                    &browser,
                    &target,
                    &other_tab,
                    &other_element,
                    BrowserAction::Click
                )
                .is_err()
        );
        assert!(
            state
                .browser_refs
                .resolve_continuation(&browser, &target, &tab, &continuation)
                .is_err()
        );
        assert!(
            state
                .browser_refs
                .resolve_dialog(&browser, &target, &tab, &dialog)
                .is_err()
        );
        assert!(
            state
                .browser_refs
                .resolve_target_tab(&browser, &target, &tab)
                .is_ok()
        );
        assert!(
            state
                .refs
                .resolve(&file, &browser, ScopedRefKind::UploadFile)
                .is_ok()
        );
        assert!(state.delta_baselines.contains_key(&native.id));
        assert!(state.validate_inbox_binding(&principal, &native, 2).is_ok());
        assert!(state.validate_inbox_binding(&other, &browser, 2).is_ok());
    }

    #[test]
    fn native_inbox_order_fences_prepared_refs_and_late_observations() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "alice").unwrap();
        let mut state = NorthboundInteractionState::new();
        let ctx = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        let other = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        state.record_native_inspection(&ctx.id, "inspection-a");
        let old = state
            .refs
            .mint_window_batch(&ctx, (1, 2), &[(ScopedRefKind::Element, "token")], &[])
            .unwrap()
            .remove(0);
        let carrier = state
            .refs
            .mint(&ctx, ScopedRefKind::UploadFile, "upload")
            .unwrap();
        let proof = NativeRefProof {
            public_ref: old,
            target: (1, 2),
        };
        assert!(state.validate_inbox_binding(&principal, &ctx, 2).is_ok());
        assert!(state.check_native_ref(&ctx, &proof, "token").is_ok());
        assert!(state.check_native_ref(&ctx, &proof, "different").is_err());
        state.record_native_inspection(&ctx.id, "inspection-b");
        assert!(state.check_native_ref(&ctx, &proof, "token").is_err());
        assert!(
            state
                .require_latest_native_inspection(&ctx.id, "inspection-a")
                .is_err()
        );
        assert!(
            state
                .require_latest_native_inspection(&ctx.id, "inspection-b")
                .is_ok()
        );
        assert_eq!(
            state
                .refs
                .resolve(&carrier, &ctx, ScopedRefKind::UploadFile),
            Ok("upload")
        );
        assert!(state.validate_inbox_binding(&principal, &other, 2).is_ok());
        state.expanding_scope.insert(ctx.id.clone());
        assert!(state.validate_inbox_binding(&principal, &ctx, 2).is_err());
        assert!(
            state
                .require_latest_native_inspection(&ctx.id, "inspection-b")
                .is_err()
        );
        let expired_at = DEFAULT_CONTEXT_IDLE_TIMEOUT_MS + 2;
        assert!(
            state
                .validate_inbox_binding(&principal, &other, expired_at)
                .is_err()
        );
        // Final check is non-mutating; the lifecycle owner prunes all
        // associated metadata and refs, not just the binding.
        assert_eq!(state.contexts.len(), 2);
        assert_eq!(state.prune_expired(expired_at).len(), 2);
        assert!(
            state.native_observations.is_empty()
                && state.expanding_scope.is_empty()
                && state.refs.is_empty()
        );
    }

    #[test]
    fn context_cleanup_retains_intent_across_busy_and_lost_waiter_and_never_fakes_ack() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "alice").unwrap();
        let mut state = NorthboundInteractionState::new();
        let context = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        state
            .contexts
            .close(&context.id, &principal, "device")
            .unwrap();
        state.retire_context(&context.id);
        assert_eq!(state.retired.len(), 1);
        state.poll_cleanup_with(|_, _| Err(HubCommandError::Busy));
        assert!(matches!(
            state.retired[&context.id].cleanup,
            ContextCleanupState::Pending
        ));
        let (sender, receiver) = tokio::sync::watch::channel(None);
        state.poll_cleanup_with(|_, _| Ok((1, receiver.clone())));
        drop(receiver);
        state.poll_cleanup_with(|_, _| panic!("must not resubmit"));
        sender.send(Some(Err(HubCommandError::Busy))).unwrap();
        state.poll_cleanup_with(|_, _| panic!("must not submit while harvesting"));
        assert!(matches!(
            state.retired[&context.id].cleanup,
            ContextCleanupState::Pending
        ));
        let (sender, receiver) = tokio::sync::watch::channel(None);
        state.poll_cleanup_with(|_, _| Ok((1, receiver.clone())));
        sender.send(Some(Ok(true))).unwrap();
        drop(sender);
        state.poll_cleanup_with(|_, _| panic!("must not resubmit confirmed cleanup"));
        assert!(state.retired.is_empty());

        let lost = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        state
            .contexts
            .close(&lost.id, &principal, "device")
            .unwrap();
        state.retire_context(&lost.id);
        let (sender, receiver) = tokio::sync::watch::channel(None);
        state.poll_cleanup_with(|_, _| Ok((1, receiver.clone())));
        drop(sender);
        state.poll_cleanup_with(|_, _| panic!("must not replay unknown delivery"));
        assert!(matches!(
            state.retired[&lost.id].cleanup,
            ContextCleanupState::Unconfirmed { generation: 1 }
        ));
        state.poll_cleanup_with(|id, after| {
            assert_eq!(id, &lost.id);
            assert_eq!(after, Some(1));
            Err(HubCommandError::SessionSuperseded)
        });
        let (sender, receiver) = tokio::sync::watch::channel(None);
        state.poll_cleanup_with(|id, after| {
            assert_eq!(id, &lost.id);
            assert_eq!(after, Some(1));
            Ok((2, receiver.clone()))
        });
        sender.send(Some(Ok(false))).unwrap();
        state.poll_cleanup_with(|_, _| panic!("must harvest before retry"));
        assert!(matches!(
            state.retired[&lost.id].cleanup,
            ContextCleanupState::Unconfirmed { generation: 2 }
        ));
        let (sender, receiver) = tokio::sync::watch::channel(None);
        state.poll_cleanup_with(|id, after| {
            assert_eq!(id, &lost.id);
            assert_eq!(after, Some(2));
            Ok((3, receiver.clone()))
        });
        sender.send(Some(Ok(true))).unwrap();
        state.poll_cleanup_with(|_, _| panic!("must not replay confirmed cleanup"));
        assert!(state.retired.is_empty());
        for index in 0..MAX_TRACKED_INTERACTION_CONTEXTS {
            let id = InteractionContextId::parse(&format!("ctx_{index:032x}")).unwrap();
            state.retire_context(&id);
        }
        assert!(!state.has_context_capacity());
        assert_eq!(state.retired.len(), MAX_TRACKED_INTERACTION_CONTEXTS);
        // Saturation must not discard unconfirmed obligations; capacity is
        // recovered only after positive ACKs, even if all callers are gone.
        state.poll_cleanup_with(|_, _| Err(HubCommandError::Busy));
        assert!(!state.has_context_capacity());
        let mut senders = Vec::new();
        state.poll_cleanup_with(|_, _| {
            let (sender, receiver) = tokio::sync::watch::channel(None);
            senders.push(sender);
            Ok((4, receiver))
        });
        assert!(!state.has_context_capacity());
        assert_eq!(senders.len(), MAX_TRACKED_INTERACTION_CONTEXTS);
        for sender in senders {
            sender.send(Some(Ok(true))).unwrap();
        }
        state.poll_cleanup_with(|_, _| panic!("confirmed cleanup must not replay"));
        assert!(state.retired.is_empty());
        assert!(state.has_context_capacity());
    }

    #[tokio::test]
    async fn dropped_close_before_insertion_and_idle_expiry_retain_cleanup_without_client() {
        use crate::{
            v2_m0::{DeviceIdentity, GrantAuthority},
            v2_m0_transport::HubIdentity,
            v2_m1_hub::{HubProvisionedMaterial, HubServiceConfig, SingleDeviceHub},
        };
        let state_dir = temp_state_dir("offline-context-cleanup");
        let device_identity = DeviceIdentity::generate();
        let (_hub, handle) = SingleDeviceHub::new(
            HubServiceConfig {
                state_dir: state_dir.clone(),
                heartbeat_timeout: Duration::from_secs(5),
                max_agent_session_lifetime: Duration::from_secs(3600),
                agent_session_reauth_drain: Duration::from_secs(30),
                checkpoint_generation_rollover_bytes: 512 * 1024,
                max_queued_per_device: 1,
                max_agent_sessions: 2,
                max_agent_session_starts_per_minute: 30,
            },
            HubProvisionedMaterial {
                hub_identity: HubIdentity::generate(),
                grant_signer: GrantAuthority::generate().into(),
                device_verifier: device_identity.verifying_key(),
                device_rotation: None,
            },
        )
        .unwrap();
        let device_id = handle.device_id().to_owned();
        let service = V2NorthboundMcp::new(handle, ClientAuthorizationPolicy::default());
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "alice").unwrap();
        let (closing, expired) = {
            let mut state = service.interactions.lock().await;
            let now = unix_time_ms().unwrap();
            let expired = state
                .contexts
                .open(
                    &principal,
                    &device_id,
                    1,
                    2,
                    now - DEFAULT_CONTEXT_IDLE_TIMEOUT_MS - 1,
                )
                .unwrap();
            // Keep the expiry case until the maintenance loop sees it.
            // Opening at the earlier time avoids implicit pruning in open().
            let closing = state
                .contexts
                .open(
                    &principal,
                    &device_id,
                    1,
                    2,
                    now - DEFAULT_CONTEXT_IDLE_TIMEOUT_MS - 1,
                )
                .unwrap();
            state
                .contexts
                .validate_and_touch(
                    &closing.id,
                    &principal,
                    &device_id,
                    1,
                    2,
                    now - DEFAULT_CONTEXT_IDLE_TIMEOUT_MS / 2,
                )
                .unwrap();
            service.ensure_context_maintenance(&mut state);
            (closing.id, expired.id)
        };
        let task = {
            let service = service.clone();
            let principal = principal.clone();
            let closing = closing.clone();
            tokio::spawn(async move {
                service
                    .close_interaction_context(&principal, closing.as_str())
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if service
                    .interactions
                    .lock()
                    .await
                    .retired
                    .contains_key(&closing)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // No live Agent means no control can have been inserted. Abort the
        // actual close future after local retirement and before insertion.
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if service
                    .interactions
                    .lock()
                    .await
                    .retired
                    .contains_key(&expired)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        {
            let mut state = service.interactions.lock().await;
            assert!(state.contexts.is_empty());
            assert_eq!(state.retired.len(), 2);
            assert!(
                state
                    .retired
                    .values()
                    .all(|r| matches!(r.cleanup, ContextCleanupState::Pending))
            );
            // Positive completion is the only removal condition. Inject the
            // existing watch outcome to verify worker shutdown when empty.
            let mut senders = Vec::new();
            state.poll_cleanup_with(|_, _| {
                let (sender, receiver) = tokio::sync::watch::channel(None);
                senders.push(sender);
                Ok((2, receiver))
            });
            assert_eq!(senders.len(), 2);
            for sender in senders {
                sender.send(Some(Ok(true))).unwrap();
            }
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let state = service.interactions.lock().await;
                if !state.maintenance_running {
                    assert!(state.retired.is_empty());
                    break;
                }
                drop(state);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(service);
        drop(_hub);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[test]
    fn expected_binding_rejects_closed_expanded_and_superseded_contexts() {
        let principal = AuthenticatedClientPrincipal::new("https://auth.example", "alice").unwrap();
        let mut state = NorthboundInteractionState::new();
        let first = state.contexts.open(&principal, "device", 1, 2, 1).unwrap();
        let first_ref = state
            .refs
            .mint_window_batch(&first, (1, 2), &[(ScopedRefKind::Element, "first")], &[])
            .unwrap()
            .remove(0);
        assert!(
            state
                .validate_expected_binding(&principal, &first, "device", 1, 2, 2)
                .is_ok()
        );
        state
            .contexts
            .expand_to_desktop_after_authorization(&first.id, &principal, "device", 1, 2, 3)
            .unwrap();
        assert!(
            state
                .validate_expected_binding(&principal, &first, "device", 1, 2, 4)
                .is_err()
        );
        assert_eq!(
            state.fence_live_binding("device", 2, 3),
            vec![first.id.clone()]
        );
        assert!(
            state
                .refs
                .resolve_window(&first_ref, &first, ScopedRefKind::Element, (1, 2))
                .is_err()
        );
        let second = state.contexts.open(&principal, "device", 2, 3, 5).unwrap();
        assert!(
            state
                .validate_expected_binding(&principal, &first, "device", 2, 3, 6)
                .is_err()
        );
        assert!(
            state
                .validate_expected_binding(&principal, &second, "device", 2, 3, 6)
                .is_ok()
        );
        state
            .contexts
            .close(&second.id, &principal, "device")
            .unwrap();
        assert!(
            state
                .validate_expected_binding(&principal, &second, "device", 2, 3, 7)
                .is_err()
        );
        assert!(state.refs.is_empty());
    }

    #[test]
    fn unclassified_execution_error_is_not_misreported_as_cancellation() {
        let error = execution_error_response(McpError::internal_error("fixture error", None));
        let wire = match error {
            CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            other => panic!("unexpected error response: {other:?}"),
        };
        assert!(wire.contains("internal_failure"));
        assert!(!wire.contains("tool_call_cancelled"));
    }

    #[test]
    fn inspect_window_open_context_is_opt_in_and_validates_before_allocation() {
        let parse = |value: Value| -> Result<InspectWindowArgs, McpError> {
            parse_arguments(value.as_object().cloned())
        };
        let old = parse(json!({"process_id": 101, "window_id": 77})).unwrap();
        assert!(!old.open_context);
        assert!(old.include_screenshot);
        old.validate().unwrap();
        assert!(matches!(
            old.into_command(),
            DeviceCommand::InspectWindow { .. }
        ));
        let old_context = parse(json!({"process_id": 101, "window_id": 77,
            "context_id": "ctx_0123456789abcdef0123456789abcdef"}))
        .unwrap();
        old_context.validate().unwrap();
        assert!(matches!(
            old_context.into_command(),
            DeviceCommand::InspectWindowContextual { .. }
        ));
        let opt_in = parse(json!({"process_id": 101, "window_id": 77,
            "open_context": true, "include_screenshot": false}))
        .unwrap();
        opt_in.validate().unwrap();
        assert!(opt_in.open_context && !opt_in.include_screenshot);
        for invalid in [
            json!({"process_id": 101, "window_id": 77, "open_context": true,
                "context_id": "ctx_0123456789abcdef0123456789abcdef"}),
            json!({"process_id": 0, "window_id": 77, "open_context": true}),
            json!({"process_id": 101, "window_id": 0, "open_context": true}),
            json!({"process_id": 101, "window_id": 77, "open_context": true, "max_elements": 0}),
            json!({"process_id": 101, "window_id": 77, "open_context": true, "max_depth": 65}),
            json!({"process_id": 101, "window_id": 77, "delta": {}, "include_screenshot": false}),
            json!({"process_id": 101, "window_id": 77, "open_context": true, "delta": {}}),
            json!({"process_id": 101, "window_id": 77, "open_context": true, "delta": {}, "query":"button", "include_screenshot": false}),
            json!({"process_id": 101, "window_id": 77, "open_context": true, "delta": {"base_snapshot_ref":"ref_0123456789abcdef0123456789abcdef"}, "include_screenshot": false}),
            json!({"process_id": 101, "window_id": 77, "context_id":"ctx_0123456789abcdef0123456789abcdef", "delta": {"base_snapshot_ref":"ref_invalid"}, "include_screenshot": false}),
        ] {
            assert!(parse(invalid).unwrap().validate().is_err());
        }
        assert!(
            parse(json!({"process_id": 101, "window_id": 77, "open_context": "true"})).is_err()
        );

        let tool = all_tools()
            .into_iter()
            .find(|tool| tool.name.as_ref() == TOOL_INSPECT_WINDOW)
            .unwrap();
        let schema = serde_json::to_value(&tool.input_schema).unwrap();
        assert_eq!(schema["properties"]["open_context"]["type"], "boolean");
        assert!(
            !schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field == "open_context")
        );
        assert_eq!(
            tool_capability(TOOL_INSPECT_WINDOW),
            Some(DeviceCapability::InspectWindow)
        );
    }

    #[test]
    fn native_element_tool_schemas_expose_only_scoped_element_refs() {
        let tools = all_tools();
        let click = tools
            .iter()
            .find(|tool| tool.name.as_ref() == TOOL_CLICK)
            .expect("click tool");
        let click_schema = serde_json::to_value(&click.input_schema).unwrap();
        let click_properties = click_schema["properties"].as_object().unwrap();
        assert!(click_properties.contains_key("element_ref"));
        assert!(click_properties.contains_key("action"));
        let click_required = click_schema["required"].as_array().unwrap();
        assert!(!click_required.iter().any(|field| field == "x"));
        assert!(!click_required.iter().any(|field| field == "y"));
        let serialized = serde_json::to_string(&click_schema).unwrap();
        assert!(!serialized.contains("element_token"));
        assert!(!serialized.contains("element_index"));
        assert!(!serialized.contains("snapshot_id"));

        for name in [TOOL_TYPE_TEXT, TOOL_KEYBOARD_INPUT] {
            let tool = tools
                .iter()
                .find(|tool| tool.name.as_ref() == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            let schema = serde_json::to_string(&tool.input_schema).unwrap();
            assert!(schema.contains("element_ref"));
            assert!(schema.contains("\"element\""));
            assert!(!schema.contains("element_token"));
            assert!(!schema.contains("snapshot_id"));
        }
    }

    #[test]
    fn scoped_native_element_ref_extraction_covers_all_element_consumers() {
        let public_ref = "ref_0123456789abcdef0123456789abcdef".to_owned();
        let context = Some("ctx_0123456789abcdef0123456789abcdef".to_owned());
        let mut commands = [
            DeviceCommand::PointerClickAdvanced {
                context_id: context.clone(),
                target: PointerTarget::Element {
                    process_id: 42,
                    window_id: 7,
                    element_ref: public_ref.clone(),
                },
                button: PointerButton::Left,
                click_count: 1,
                action: Some(UiElementAction::Press),
                modifiers: vec![],
                delivery: InputDeliveryMode::Background,
            },
            DeviceCommand::TypeTextAdvanced {
                context_id: context.clone(),
                text: "hello".into(),
                target: InputTarget::Element {
                    process_id: 42,
                    window_id: 7,
                    element_ref: public_ref.clone(),
                },
                delivery: InputDeliveryMode::Background,
                delay_ms: 30,
            },
            DeviceCommand::KeyboardInput {
                context_id: context,
                key: "return".into(),
                modifiers: vec![],
                target: InputTarget::Element {
                    process_id: 42,
                    window_id: 7,
                    element_ref: public_ref.clone(),
                },
                delivery: InputDeliveryMode::Background,
            },
            DeviceCommand::SetUiValue {
                context_id: "ctx_0123456789abcdef0123456789abcdef".into(),
                process_id: 42,
                window_id: 7,
                element_ref: public_ref.clone(),
                value: "value".into(),
            },
        ];
        for command in &mut commands {
            assert_eq!(
                command_scoped_ui_element_ref_mut(command)
                    .map(|(target, value)| (target, value.as_str())),
                Some(((42, 7), public_ref.as_str()))
            );
        }

        let mut coordinate = DeviceCommand::PointerClickAdvanced {
            context_id: Some("ctx_0123456789abcdef0123456789abcdef".into()),
            target: PointerTarget::WindowPhysical {
                process_id: 42,
                window_id: 7,
                x: 1,
                y: 2,
            },
            button: PointerButton::Left,
            click_count: 1,
            action: None,
            modifiers: vec![],
            delivery: InputDeliveryMode::Background,
        };
        assert!(command_scoped_ui_element_ref_mut(&mut coordinate).is_none());
    }

    #[test]
    fn native_element_targets_are_context_bound_and_coordinate_exclusive() {
        let public_ref = "ref_0123456789abcdef0123456789abcdef";
        let context = "ctx_0123456789abcdef0123456789abcdef";
        let target = parse_click_target(
            Some(context),
            None,
            Some(42),
            Some(7),
            None,
            None,
            Some(public_ref.into()),
        )
        .unwrap();
        assert_eq!(
            target,
            PointerTarget::Element {
                process_id: 42,
                window_id: 7,
                element_ref: public_ref.into(),
            }
        );
        assert!(
            parse_click_target(
                None,
                None,
                Some(42),
                Some(7),
                None,
                None,
                Some(public_ref.into()),
            )
            .is_err()
        );
        assert!(
            parse_click_target(
                Some(context),
                None,
                Some(42),
                Some(7),
                Some(1),
                Some(2),
                Some(public_ref.into()),
            )
            .is_err()
        );

        let input = parse_input_target(
            Some("element"),
            Some(42),
            Some(7),
            None,
            None,
            Some(public_ref.into()),
        )
        .unwrap();
        assert_eq!(
            input,
            InputTarget::Element {
                process_id: 42,
                window_id: 7,
                element_ref: public_ref.into(),
            }
        );
        assert!(
            parse_input_target(
                Some("element"),
                Some(42),
                Some(7),
                Some(1),
                Some(2),
                Some(public_ref.into()),
            )
            .is_err()
        );
    }

    #[test]
    fn native_element_action_options_fail_closed() {
        let target = PointerTarget::Element {
            process_id: 42,
            window_id: 7,
            element_ref: "ref_0123456789abcdef0123456789abcdef".into(),
        };
        assert!(
            validate_element_click_options(
                &target,
                PointerButton::Left,
                1,
                Some(UiElementAction::Open),
                &[],
            )
            .is_ok()
        );
        assert!(
            validate_element_click_options(&target, PointerButton::Right, 2, None, &[],).is_err()
        );
        assert!(
            validate_element_click_options(&target, PointerButton::Left, 3, None, &[],).is_err()
        );
    }

    #[test]
    fn type_text_arguments_fail_closed_before_dispatch() {
        assert!(
            parse_arguments::<TypeTextArgs>(Some(
                serde_json::json!({"text": "ok", "shell": "echo nope"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ))
            .is_err()
        );
        assert!(serde_json::from_value::<TypeTextArgs>(serde_json::json!({"text": "ok"})).is_ok());
    }

    #[test]
    fn interaction_scope_classification_is_explicit_and_monotonic() {
        let context_id = Some("ctx_0123456789abcdef0123456789abcdef".into());
        let window_click = DeviceCommand::PointerClickAdvanced {
            context_id: context_id.clone(),
            target: PointerTarget::WindowPhysical {
                process_id: 1,
                window_id: 2,
                x: 3,
                y: 4,
            },
            button: PointerButton::Left,
            click_count: 1,
            action: None,
            modifiers: vec![],
            delivery: InputDeliveryMode::Background,
        };
        assert!(command_requires_window_scope(&window_click));
        assert!(!command_requires_desktop_scope(&window_click));

        let element_click = DeviceCommand::PointerClickAdvanced {
            context_id: context_id.clone(),
            target: PointerTarget::Element {
                process_id: 1,
                window_id: 2,
                element_ref: "ref_0123456789abcdef0123456789abcdef".into(),
            },
            button: PointerButton::Left,
            click_count: 1,
            action: Some(UiElementAction::Press),
            modifiers: vec![],
            delivery: InputDeliveryMode::Background,
        };
        assert!(command_requires_window_scope(&element_click));
        assert!(!command_requires_desktop_scope(&element_click));

        let desktop_click = DeviceCommand::PointerClickAdvanced {
            context_id,
            target: PointerTarget::DesktopPhysical { x: 3, y: 4 },
            button: PointerButton::Left,
            click_count: 1,
            action: None,
            modifiers: vec![],
            delivery: InputDeliveryMode::Foreground,
        };
        assert!(command_requires_desktop_scope(&desktop_click));
        assert!(!command_requires_window_scope(&desktop_click));

        let capture = DeviceCommand::CaptureRegion {
            context_id: Some("ctx_0123456789abcdef0123456789abcdef".into()),
            process_id: 1,
            window_id: 2,
            bounds: UiRect {
                x: 0,
                y: 0,
                width: 10,
                height: 10,
            },
        };
        assert!(command_requires_window_scope(&capture));
        assert!(!command_requires_desktop_scope(&capture));

        let clipboard = DeviceCommand::ClipboardRead {
            context_id: Some("ctx_0123456789abcdef0123456789abcdef".into()),
            include_text: false,
        };
        assert!(!command_requires_window_scope(&clipboard));
        assert!(!command_requires_desktop_scope(&clipboard));
    }
}
