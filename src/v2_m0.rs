//! V2-M0 control-plane prototype.
//!
//! This module is deliberately isolated from the V1 MCP gateway. It proves the
//! control semantics before any Hub/Agent transport is selected.

use crate::v2_browser_runtime::{
    BrowserBackendCommand, BrowserBackendResult, BrowserRuntimeCapability,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const CONTROL_SCHEMA_VERSION: u16 = 13;
pub const CAPABILITY_SCHEMA_VERSION: u16 = 9;
/// First dedicated persisted registry schema. The numeric value intentionally
/// matches the last historical control schema that was written into this field,
/// so current rollback binaries can still read newly persisted checkpoints.
pub const DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION: u16 = 8;
/// First dedicated persisted grant-ledger schema; see the registry note above.
pub const GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION: u16 = 7;
pub const MAX_GRANT_LIFETIME_MS: u64 = 5 * 60 * 1000;
pub const MAX_TYPE_TEXT_BYTES: usize = 32 * 1024;
pub const MAX_SCREENSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WINDOW_RESULTS: usize = 512;
pub const MAX_UI_ELEMENTS: usize = 512;
pub const MAX_UI_QUERY_BYTES: usize = 1_024;
pub const MAX_UI_TEXT_BYTES: usize = 2 * 1024;
pub const MAX_UI_REF_BYTES: usize = 512;
pub const MAX_UI_PREDICATES: usize = 8;
pub const MAX_KEYBOARD_MODIFIERS: usize = 5;
pub const MAX_MENU_PATH_SEGMENTS: usize = 16;
pub const MAX_MENU_SEGMENT_BYTES: usize = 200;
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;
pub const MAX_CLIPBOARD_TYPES: usize = 64;
pub const MAX_CLIPBOARD_TYPE_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityClass {
    Observe,
    Interact,
    System,
    Dangerous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCapability {
    ListApplications,
    ScreenGeometry,
    Screenshot,
    PointerClick,
    PointerDrag,
    TypeText,
    ExecuteProcess,
    Shell,
    ReadProcessOutput,
    ManagedJobControl,
    ManagedJobObserve,
    PlaywrightTestControl,
    PlaywrightTestObserve,
    ReadFile,
    ListDirectory,
    StorageCapacity,
    WriteWorkspaceFile,
    ListWindows,
    LaunchApplication,
    InspectWindow,
    VerifyUiState,
    TerminateApplication,
    ActivateWindow,
    SetWindowFrame,
    InvokeMenu,
    KeyboardInput,
    Scroll,
    ClipboardRead,
    ClipboardWrite,
    PointerPosition,
    MovePointer,
    SetUiValue,
    CaptureRegion,
    DesktopScope,
    BrowserInspect,
    BrowserPrepare,
    BrowserNavigate,
    BrowserClick,
    BrowserType,
    BrowserDialog,
    BrowserPointer,
    BrowserUploadFile,
    BrowserDownload,
}

impl DeviceCapability {
    pub fn is_recovery_evidence_read_only(self) -> bool {
        matches!(
            self,
            Self::ListApplications
                | Self::ScreenGeometry
                | Self::Screenshot
                | Self::ReadProcessOutput
                | Self::ReadFile
                | Self::ListDirectory
                | Self::StorageCapacity
                | Self::ListWindows
                | Self::InspectWindow
                | Self::VerifyUiState
                | Self::ClipboardRead
                | Self::PointerPosition
                | Self::CaptureRegion
                | Self::BrowserInspect
        )
    }

    pub fn class(self) -> CapabilityClass {
        match self {
            Self::ListApplications
            | Self::ScreenGeometry
            | Self::Screenshot
            | Self::ReadProcessOutput
            | Self::ManagedJobObserve
            | Self::PlaywrightTestObserve
            | Self::ReadFile
            | Self::ListDirectory
            | Self::StorageCapacity
            | Self::ListWindows
            | Self::InspectWindow
            | Self::VerifyUiState
            | Self::ClipboardRead
            | Self::PointerPosition
            | Self::CaptureRegion
            | Self::BrowserInspect => CapabilityClass::Observe,
            Self::PointerClick
            | Self::PointerDrag
            | Self::TypeText
            | Self::InvokeMenu
            | Self::KeyboardInput
            | Self::Scroll
            | Self::ClipboardWrite
            | Self::MovePointer
            | Self::SetUiValue
            | Self::BrowserNavigate
            | Self::BrowserClick
            | Self::BrowserType
            | Self::BrowserDialog
            | Self::BrowserPointer => CapabilityClass::Interact,
            Self::LaunchApplication
            | Self::ActivateWindow
            | Self::SetWindowFrame
            | Self::DesktopScope
            | Self::BrowserPrepare => CapabilityClass::System,
            // Direct process/free-form shell, forced process termination, local
            // file exfiltration, and browser-originated local writes are exact
            // dangerous capabilities rather than generic browser authority.
            Self::ExecuteProcess
            | Self::Shell
            | Self::ManagedJobControl
            | Self::PlaywrightTestControl
            | Self::TerminateApplication
            | Self::BrowserUploadFile
            | Self::BrowserDownload
            | Self::WriteWorkspaceFile => CapabilityClass::Dangerous,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputDeliveryMode {
    Background,
    Foreground,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardModifier {
    Meta,
    Shift,
    Alt,
    Control,
    Function,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiElementAction {
    Press,
    Open,
    ShowMenu,
    Pick,
    Confirm,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "space", rename_all = "snake_case")]
pub enum PointerTarget {
    DesktopPhysical {
        x: i32,
        y: i32,
    },
    WindowPhysical {
        process_id: u32,
        window_id: u64,
        x: i32,
        y: i32,
    },
    Element {
        process_id: u32,
        window_id: u64,
        element_ref: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputTarget {
    Desktop,
    Window {
        process_id: u32,
        window_id: Option<u64>,
    },
    WindowPoint {
        process_id: u32,
        window_id: u64,
        x: i32,
        y: i32,
    },
    Element {
        process_id: u32,
        window_id: u64,
        element_ref: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrollDirection {
    Up,
    Down,
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrollGranularity {
    Line,
    Page,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScrollTarget {
    Window {
        process_id: u32,
        window_id: Option<u64>,
    },
    WindowPoint {
        process_id: u32,
        window_id: u64,
        x: i32,
        y: i32,
    },
    DesktopPoint {
        x: i32,
        y: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEnvVar {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: Vec<ProcessEnvVar>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRequest {
    pub command: String,
    pub cwd: String,
    pub env: Vec<ProcessEnvVar>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessOutputStream {
    Stdout,
    Stderr,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutputRef {
    pub output_ref: String,
    pub retained_bytes: u64,
    pub complete: bool,
}

impl fmt::Debug for ProcessOutputRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessOutputRef")
            .field("output_ref", &"[redacted]")
            .field("retained_bytes", &self.retained_bytes)
            .field("complete", &self.complete)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutputRefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<ProcessOutputRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<ProcessOutputRef>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProcessOutputLocator {
    pub locator: String,
    pub retained_bytes: u64,
    pub complete: bool,
}

impl fmt::Debug for AgentProcessOutputLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentProcessOutputLocator")
            .field("locator", &"[redacted]")
            .field("retained_bytes", &self.retained_bytes)
            .field("complete", &self.complete)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProcessOutputLocators {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<AgentProcessOutputLocator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<AgentProcessOutputLocator>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    pub name: String,
    pub kind: DirectoryEntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub window_id: u64,
    pub process_id: u32,
    pub application: String,
    pub title: String,
    pub bounds: UiRect,
    pub is_on_screen: bool,
    pub on_current_workspace: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiRole {
    Window,
    Button,
    Text,
    TextField,
    Checkbox,
    RadioButton,
    Link,
    Menu,
    MenuItem,
    Toolbar,
    Tab,
    List,
    ListItem,
    Table,
    Row,
    Cell,
    Group,
    Image,
    Slider,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElement {
    pub element_ref: String,
    pub role: UiRole,
    pub label: Option<String>,
    pub value: Option<String>,
    pub bounds: Option<UiRect>,
    pub enabled: Option<bool>,
    pub selected: Option<bool>,
    pub parent_ref: Option<String>,
    pub depth: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElementSelector {
    pub role: Option<UiRole>,
    pub label_contains: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiPredicate {
    WindowExists {
        exists: bool,
    },
    WindowBounds {
        bounds: UiRect,
        tolerance_px: u32,
    },
    ElementExists {
        selector: UiElementSelector,
    },
    ElementState {
        selector: UiElementSelector,
        enabled: Option<bool>,
        selected: Option<bool>,
        value_equals: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Satisfied,
    Unsatisfied,
    Unknown,
}

/// Backend-neutral verification requirements derived from the admitted
/// command. No provider-specific interpretation of an aggregate success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UiVerificationContract {
    predicate_count: usize,
    stable_samples: u8,
    include_screenshot: bool,
}

impl UiVerificationContract {
    pub(crate) fn status(self, result: &DeviceResult) -> Option<VerificationStatus> {
        let DeviceResult::UiStateVerification {
            status,
            stable,
            samples,
            predicates,
            screenshot,
        } = result
        else {
            return None;
        };
        if self.predicate_count == 0
            || self.predicate_count > MAX_UI_PREDICATES
            || !(1..=5).contains(&self.stable_samples)
            || predicates.len() != self.predicate_count
            || screenshot.is_some() != self.include_screenshot
        {
            return None;
        }
        if *status == VerificationStatus::Satisfied
            && (!*stable
                || *samples < u32::from(self.stable_samples)
                || predicates
                    .iter()
                    .any(|predicate| predicate.status != VerificationStatus::Satisfied))
        {
            return Some(VerificationStatus::Unknown);
        }
        Some(*status)
    }

    pub(crate) fn normalize(self, result: &mut DeviceResult) -> bool {
        let Some(normalized) = self.status(result) else {
            return false;
        };
        if let DeviceResult::UiStateVerification { status, .. } = result {
            *status = normalized;
        }
        true
    }

    pub(crate) fn satisfied(self, result: &DeviceResult) -> bool {
        self.status(result) == Some(VerificationStatus::Satisfied)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiPredicateResult {
    pub status: VerificationStatus,
    pub unknown_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiImage {
    pub data_base64: String,
    pub mime_type: String,
    pub width_pixels: u32,
    pub height_pixels: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BrowserUploadPayload(String);

impl BrowserUploadPayload {
    pub(crate) fn after_contract_validation(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BrowserUploadPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserUploadPayload([redacted])")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkspaceWritePath(String);

impl WorkspaceWritePath {
    pub(crate) fn after_contract_validation(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WorkspaceWritePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkspaceWritePath([redacted])")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkspaceWritePayload(String);

impl WorkspaceWritePayload {
    pub(crate) fn after_contract_validation(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WorkspaceWritePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkspaceWritePayload([redacted])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkspaceWritePrecondition {
    ExpectedAbsent,
    ExpectedSha256 { sha256: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceCommand {
    ListApplications,
    ScreenGeometry,
    Screenshot,
    ScreenshotContextual {
        context_id: String,
    },
    PointerClick {
        x: i32,
        y: i32,
        button: PointerButton,
    },
    PointerClickAdvanced {
        context_id: Option<String>,
        target: PointerTarget,
        button: PointerButton,
        click_count: u8,
        action: Option<UiElementAction>,
        modifiers: Vec<KeyboardModifier>,
        delivery: InputDeliveryMode,
    },
    PointerDrag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        duration_ms: u64,
    },
    PointerDragAdvanced {
        context_id: Option<String>,
        from: PointerTarget,
        to: PointerTarget,
        button: PointerButton,
        modifiers: Vec<KeyboardModifier>,
        delivery: InputDeliveryMode,
        duration_ms: u64,
        steps: u16,
    },
    TypeText {
        text: String,
    },
    TypeTextAdvanced {
        context_id: Option<String>,
        text: String,
        target: InputTarget,
        delivery: InputDeliveryMode,
        delay_ms: u16,
    },
    ExecuteProcess {
        request: ProcessRequest,
    },
    Shell {
        request: ShellRequest,
    },
    ReadProcessOutput {
        locator: String,
        source_operation_id: String,
        stream: ProcessOutputStream,
        offset: u64,
        max_bytes: u64,
    },
    ManagedJobStart {
        request: ProcessRequest,
    },
    ManagedJobStatus {
        locator: String,
    },
    ManagedJobOutput {
        locator: String,
        stream: ProcessOutputStream,
        offset: u64,
        max_bytes: u64,
    },
    ManagedJobRenew {
        locator: String,
        lease_ms: u64,
    },
    ManagedJobStop {
        locator: String,
    },
    PlaywrightTestStart {
        request: crate::v2_playwright_sandbox::PlaywrightTestRequest,
    },
    PlaywrightTestStatus {
        locator: String,
    },
    PlaywrightTestOutput {
        locator: String,
        stream: ProcessOutputStream,
        offset: u64,
        max_bytes: u64,
    },
    PlaywrightTestStop {
        locator: String,
    },
    ReadFile {
        path: String,
        #[serde(default)]
        offset: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    StorageCapacity,
    ListDirectory {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
    },
    WriteWorkspaceFile {
        path: WorkspaceWritePath,
        data_base64: WorkspaceWritePayload,
        expected_bytes: u64,
        content_sha256: String,
        precondition: WorkspaceWritePrecondition,
    },
    ListWindows {
        process_id: Option<u32>,
        on_screen_only: bool,
    },
    LaunchApplication {
        identifier: Option<String>,
        name: Option<String>,
        targets: Vec<String>,
        new_instance: bool,
    },
    InspectWindow {
        process_id: u32,
        window_id: u64,
        query: Option<String>,
        max_elements: u32,
        max_depth: u32,
        include_screenshot: bool,
    },
    InspectWindowContextual {
        context_id: String,
        process_id: u32,
        window_id: u64,
        query: Option<String>,
        max_elements: u32,
        max_depth: u32,
        include_screenshot: bool,
    },
    VerifyUiState {
        process_id: u32,
        window_id: u64,
        predicates: Vec<UiPredicate>,
        timeout_ms: u64,
        stable_samples: u8,
        include_screenshot: bool,
    },
    VerifyUiStateContextual {
        context_id: String,
        process_id: u32,
        window_id: u64,
        predicates: Vec<UiPredicate>,
        timeout_ms: u64,
        stable_samples: u8,
        include_screenshot: bool,
    },
    TerminateApplication {
        process_id: u32,
    },
    ActivateWindow {
        process_id: u32,
        window_id: Option<u64>,
    },
    SetWindowFrame {
        context_id: Option<String>,
        process_id: u32,
        window_id: u64,
        bounds: UiRect,
    },
    InvokeMenu {
        context_id: Option<String>,
        process_id: u32,
        window_id: u64,
        path: Vec<String>,
    },
    KeyboardInput {
        context_id: Option<String>,
        key: String,
        modifiers: Vec<KeyboardModifier>,
        target: InputTarget,
        delivery: InputDeliveryMode,
    },
    Scroll {
        context_id: Option<String>,
        direction: ScrollDirection,
        granularity: ScrollGranularity,
        amount: u8,
        target: ScrollTarget,
        delivery: InputDeliveryMode,
    },
    ClipboardRead {
        context_id: Option<String>,
        include_text: bool,
    },
    ClipboardWrite {
        context_id: Option<String>,
        text: String,
    },
    PointerPosition {
        context_id: Option<String>,
    },
    MovePointer {
        context_id: String,
        x: i32,
        y: i32,
    },
    SetUiValue {
        context_id: String,
        process_id: u32,
        window_id: u64,
        element_ref: String,
        value: String,
    },
    CaptureRegion {
        context_id: Option<String>,
        process_id: u32,
        window_id: u64,
        bounds: UiRect,
    },
    ExpandInteractionScope {
        context_id: String,
        reason: String,
    },
    StageBrowserUploadFile {
        context_id: String,
        file_name: String,
        data_base64: BrowserUploadPayload,
        expected_bytes: u64,
    },
    Browser {
        command: BrowserBackendCommand,
    },
}

impl DeviceCommand {
    /// Shared context identity for admission and backend-session lifecycle ordering.
    pub(crate) fn interaction_context_id(&self) -> Option<&str> {
        match self {
            Self::ScreenshotContextual { context_id }
            | Self::InspectWindowContextual { context_id, .. }
            | Self::VerifyUiStateContextual { context_id, .. }
            | Self::MovePointer { context_id, .. }
            | Self::SetUiValue { context_id, .. }
            | Self::ExpandInteractionScope { context_id, .. } => Some(context_id.as_str()),
            Self::PointerClickAdvanced { context_id, .. }
            | Self::PointerDragAdvanced { context_id, .. }
            | Self::TypeTextAdvanced { context_id, .. }
            | Self::SetWindowFrame { context_id, .. }
            | Self::InvokeMenu { context_id, .. }
            | Self::KeyboardInput { context_id, .. }
            | Self::Scroll { context_id, .. }
            | Self::ClipboardRead { context_id, .. }
            | Self::ClipboardWrite { context_id, .. }
            | Self::PointerPosition { context_id }
            | Self::CaptureRegion { context_id, .. } => context_id.as_deref(),
            Self::StageBrowserUploadFile { context_id, .. } => Some(context_id.as_str()),
            Self::Browser { command } => Some(command.context_id()),
            _ => None,
        }
    }

    pub(crate) fn ui_verification_contract(&self) -> Option<UiVerificationContract> {
        match self {
            Self::VerifyUiState {
                predicates,
                stable_samples,
                include_screenshot,
                ..
            }
            | Self::VerifyUiStateContextual {
                predicates,
                stable_samples,
                include_screenshot,
                ..
            } => Some(UiVerificationContract {
                predicate_count: predicates.len(),
                stable_samples: *stable_samples,
                include_screenshot: *include_screenshot,
            }),
            _ => None,
        }
    }

    pub fn capability(&self) -> DeviceCapability {
        match self {
            Self::ListApplications => DeviceCapability::ListApplications,
            Self::ScreenGeometry => DeviceCapability::ScreenGeometry,
            Self::Screenshot | Self::ScreenshotContextual { .. } => DeviceCapability::Screenshot,
            Self::PointerClick { .. } | Self::PointerClickAdvanced { .. } => {
                DeviceCapability::PointerClick
            }
            Self::PointerDrag { .. } | Self::PointerDragAdvanced { .. } => {
                DeviceCapability::PointerDrag
            }
            Self::TypeText { .. } | Self::TypeTextAdvanced { .. } => DeviceCapability::TypeText,
            Self::ExecuteProcess { .. } => DeviceCapability::ExecuteProcess,
            Self::Shell { .. } => DeviceCapability::Shell,
            Self::ReadProcessOutput { .. } => DeviceCapability::ReadProcessOutput,
            Self::ManagedJobStart { .. }
            | Self::ManagedJobRenew { .. }
            | Self::ManagedJobStop { .. } => DeviceCapability::ManagedJobControl,
            Self::ManagedJobStatus { .. } | Self::ManagedJobOutput { .. } => {
                DeviceCapability::ManagedJobObserve
            }
            Self::PlaywrightTestStart { .. } | Self::PlaywrightTestStop { .. } => {
                DeviceCapability::PlaywrightTestControl
            }
            Self::PlaywrightTestStatus { .. } | Self::PlaywrightTestOutput { .. } => {
                DeviceCapability::PlaywrightTestObserve
            }
            Self::ReadFile { .. } => DeviceCapability::ReadFile,
            Self::ListDirectory { .. } => DeviceCapability::ListDirectory,
            Self::StorageCapacity => DeviceCapability::StorageCapacity,
            Self::WriteWorkspaceFile { .. } => DeviceCapability::WriteWorkspaceFile,
            Self::ListWindows { .. } => DeviceCapability::ListWindows,
            Self::LaunchApplication { .. } => DeviceCapability::LaunchApplication,
            Self::InspectWindow { .. } | Self::InspectWindowContextual { .. } => {
                DeviceCapability::InspectWindow
            }
            Self::VerifyUiState { .. } | Self::VerifyUiStateContextual { .. } => {
                DeviceCapability::VerifyUiState
            }
            Self::TerminateApplication { .. } => DeviceCapability::TerminateApplication,
            Self::ActivateWindow { .. } => DeviceCapability::ActivateWindow,
            Self::SetWindowFrame { .. } => DeviceCapability::SetWindowFrame,
            Self::InvokeMenu { .. } => DeviceCapability::InvokeMenu,
            Self::KeyboardInput { .. } => DeviceCapability::KeyboardInput,
            Self::Scroll { .. } => DeviceCapability::Scroll,
            Self::ClipboardRead { .. } => DeviceCapability::ClipboardRead,
            Self::ClipboardWrite { .. } => DeviceCapability::ClipboardWrite,
            Self::PointerPosition { .. } => DeviceCapability::PointerPosition,
            Self::MovePointer { .. } => DeviceCapability::MovePointer,
            Self::SetUiValue { .. } => DeviceCapability::SetUiValue,
            Self::CaptureRegion { .. } => DeviceCapability::CaptureRegion,
            Self::ExpandInteractionScope { .. } => DeviceCapability::DesktopScope,
            Self::StageBrowserUploadFile { .. } => DeviceCapability::BrowserUploadFile,
            Self::Browser { command } => browser_device_capability(command.capability()),
        }
    }

    pub fn class(&self) -> CapabilityClass {
        self.capability().class()
    }

    /// True only when the semantic operation cannot intentionally mutate user or
    /// desktop state. This classification is shared by the Agent execution-safety
    /// boundary and northbound accounting so post-dispatch failures cannot be
    /// interpreted differently at different layers.
    /// Conservative northbound observation fence. Scope and private file
    /// staging only change authority/storage for the owning context.
    /// All other effectful commands may change UI indirectly.
    pub(crate) fn retires_device_ui_observations(&self) -> bool {
        !self.is_read_only()
            && !matches!(
                self,
                Self::ExpandInteractionScope { .. } | Self::StageBrowserUploadFile { .. }
            )
    }

    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::ListApplications
                | Self::ScreenGeometry
                | Self::Screenshot
                | Self::ScreenshotContextual { .. }
                | Self::ReadProcessOutput { .. }
                | Self::ManagedJobStatus { .. }
                | Self::ManagedJobOutput { .. }
                | Self::PlaywrightTestStatus { .. }
                | Self::PlaywrightTestOutput { .. }
                | Self::ReadFile { .. }
                | Self::ListDirectory { .. }
                | Self::StorageCapacity
                | Self::ListWindows { .. }
                | Self::InspectWindow { .. }
                | Self::InspectWindowContextual { .. }
                | Self::VerifyUiState { .. }
                | Self::VerifyUiStateContextual { .. }
                | Self::ClipboardRead { .. }
                | Self::PointerPosition { .. }
                | Self::CaptureRegion { .. }
                | Self::Browser {
                    command: BrowserBackendCommand::Bind { .. }
                        | BrowserBackendCommand::Inspect { .. }
                        | BrowserBackendCommand::Dialog {
                            action: crate::v2_browser::BrowserDialogAction::Inspect,
                            ..
                        },
                }
        )
    }
}

fn browser_device_capability(capability: BrowserRuntimeCapability) -> DeviceCapability {
    match capability {
        BrowserRuntimeCapability::Inspect => DeviceCapability::BrowserInspect,
        BrowserRuntimeCapability::Prepare => DeviceCapability::BrowserPrepare,
        BrowserRuntimeCapability::Navigate => DeviceCapability::BrowserNavigate,
        BrowserRuntimeCapability::Click => DeviceCapability::BrowserClick,
        BrowserRuntimeCapability::Type => DeviceCapability::BrowserType,
        BrowserRuntimeCapability::Dialog => DeviceCapability::BrowserDialog,
        BrowserRuntimeCapability::Pointer => DeviceCapability::BrowserPointer,
        BrowserRuntimeCapability::UploadFile => DeviceCapability::BrowserUploadFile,
        BrowserRuntimeCapability::Download => DeviceCapability::BrowserDownload,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityAdvertisement {
    pub backend: String,
    pub backend_version: String,
    pub platform: String,
    pub capability_schema_version: u16,
    pub revision: u64,
    pub supported: Vec<DeviceCapability>,
}

impl CapabilityAdvertisement {
    pub fn supports(&self, capability: DeviceCapability) -> bool {
        self.supported.contains(&capability)
    }
}

#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_secret_key_bytes(secret_key: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&secret_key),
        }
    }

    pub(crate) fn secret_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.signing_key.verifying_key().to_bytes().to_vec()
    }

    pub fn enrollment_proof(&self, challenge: &[u8]) -> Vec<u8> {
        self.signing_key.sign(challenge).to_bytes().to_vec()
    }

    pub fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        self.signing_key.sign(message).to_bytes().to_vec()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSession {
    pub device_id: String,
    pub generation: u64,
    pub capabilities: CapabilityAdvertisement,
}

#[derive(Debug, Clone)]
struct EnrolledDevice {
    verifying_key: VerifyingKey,
    generation: u64,
    capabilities: Option<CapabilityAdvertisement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledDeviceSnapshot {
    pub device_id: String,
    pub verifying_key: [u8; 32],
    pub generation: u64,
    pub capabilities: Option<CapabilityAdvertisement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegistrySnapshot {
    pub schema_version: u16,
    pub devices: Vec<EnrolledDeviceSnapshot>,
    pub revoked_device_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceRegistry {
    devices: HashMap<String, EnrolledDevice>,
    revoked: HashSet<String>,
}

impl DeviceRegistry {
    pub fn snapshot(&self) -> DeviceRegistrySnapshot {
        let mut devices: Vec<_> = self
            .devices
            .iter()
            .map(|(device_id, device)| EnrolledDeviceSnapshot {
                device_id: device_id.clone(),
                verifying_key: device.verifying_key.to_bytes(),
                generation: device.generation,
                capabilities: device.capabilities.clone(),
            })
            .collect();
        devices.sort_by(|left, right| left.device_id.cmp(&right.device_id));
        let mut revoked_device_ids: Vec<_> = self.revoked.iter().cloned().collect();
        revoked_device_ids.sort();
        DeviceRegistrySnapshot {
            schema_version: DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION,
            devices,
            revoked_device_ids,
        }
    }

    pub fn from_snapshot(snapshot: DeviceRegistrySnapshot) -> Result<Self, ControlError> {
        if snapshot.schema_version != DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION {
            return Err(ControlError::UnsupportedControlSchema {
                got: snapshot.schema_version,
            });
        }
        let mut devices = HashMap::new();
        for device in snapshot.devices {
            if devices.contains_key(&device.device_id) {
                return Err(ControlError::InvalidRegistrySnapshot);
            }
            let verifying_key = VerifyingKey::from_bytes(&device.verifying_key)
                .map_err(|_| ControlError::InvalidRegistrySnapshot)?;
            if let Some(capabilities) = &device.capabilities {
                if capabilities.capability_schema_version != CAPABILITY_SCHEMA_VERSION {
                    return Err(ControlError::UnsupportedCapabilitySchema {
                        got: capabilities.capability_schema_version,
                    });
                }
            }
            devices.insert(
                device.device_id,
                EnrolledDevice {
                    verifying_key,
                    generation: device.generation,
                    capabilities: device.capabilities,
                },
            );
        }
        let revoked = snapshot.revoked_device_ids.into_iter().collect();
        Ok(Self { devices, revoked })
    }

    /// Restore only known historical persisted registry formats. Historical
    /// capability advertisements are validated against the exact schema pairing
    /// that existed at that checkpoint version, then discarded: a process restart
    /// already invalidates transport liveness and a fresh Agent must advertise the
    /// current capability schema before becoming online. This is deliberately
    /// narrower than accepting old wire/control messages.
    pub(crate) fn from_persisted_snapshot(
        mut snapshot: DeviceRegistrySnapshot,
    ) -> Result<Self, ControlError> {
        if snapshot.schema_version == DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION
            && snapshot.devices.iter().all(|device| {
                device.capabilities.as_ref().is_none_or(|capabilities| {
                    capabilities.capability_schema_version == CAPABILITY_SCHEMA_VERSION
                })
            })
        {
            return Self::from_snapshot(snapshot);
        }

        // Historical persisted registry/capability pairings are exact. Validate
        // the pairing before discarding stale capability advertisements so a
        // checkpoint can never be reinterpreted under a different capability
        // schema after upgrade.
        for device in &snapshot.devices {
            let Some(capabilities) = &device.capabilities else {
                continue;
            };
            let capability_schema = capabilities.capability_schema_version;
            let valid_pairing = match snapshot.schema_version {
                2 => capability_schema == 2,
                3 => capability_schema == 3,
                4..=6 => capability_schema == 4,
                7 => capability_schema == 5, // released v0.4.0
                // Persisted registry shape stayed at 8 while the live v0.5/v0.6
                // capability schema advanced. Historical ads are discarded below.
                8 => matches!(capability_schema, 6..=8),
                got => return Err(ControlError::UnsupportedControlSchema { got }),
            };
            if !valid_pairing {
                return Err(ControlError::InvalidRegistrySnapshot);
            }
        }

        snapshot.schema_version = DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION;
        for device in &mut snapshot.devices {
            device.capabilities = None;
        }
        Self::from_snapshot(snapshot)
    }

    /// Offline administrative provisioning for a device public key that was
    /// transferred through an operator-controlled trust channel. Runtime
    /// enrollment should still use challenge/proof when keys are introduced in-band.
    pub fn provision_trusted_device(&mut self, verifying_key: VerifyingKey) -> String {
        let key_bytes = verifying_key.to_bytes();
        let device_id = format!("dev_{}", hex(&key_bytes));
        self.devices
            .entry(device_id.clone())
            .or_insert(EnrolledDevice {
                verifying_key,
                generation: 0,
                capabilities: None,
            });
        device_id
    }

    pub fn device_verifier(&self, device_id: &str) -> Result<VerifyingKey, ControlError> {
        self.devices
            .get(device_id)
            .map(|device| device.verifying_key)
            .ok_or(ControlError::UnknownDevice)
    }

    pub fn disconnect(&mut self, device_id: &str) -> Result<(), ControlError> {
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or(ControlError::UnknownDevice)?;
        device.capabilities = None;
        Ok(())
    }

    pub fn mark_all_offline(&mut self) {
        for device in self.devices.values_mut() {
            device.capabilities = None;
        }
    }

    pub fn enrollment_challenge() -> [u8; 32] {
        let mut challenge = [0_u8; 32];
        OsRng.fill_bytes(&mut challenge);
        challenge
    }

    pub fn enroll(
        &mut self,
        public_key: &[u8],
        challenge: &[u8],
        proof: &[u8],
    ) -> Result<String, ControlError> {
        let key_bytes: [u8; 32] = public_key
            .try_into()
            .map_err(|_| ControlError::InvalidDeviceIdentity)?;
        let verifying_key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| ControlError::InvalidDeviceIdentity)?;
        let sig_bytes: [u8; 64] = proof
            .try_into()
            .map_err(|_| ControlError::InvalidDeviceIdentity)?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(challenge, &signature)
            .map_err(|_| ControlError::InvalidEnrollmentProof)?;

        let device_id = format!("dev_{}", hex(&key_bytes));
        self.devices
            .entry(device_id.clone())
            .or_insert(EnrolledDevice {
                verifying_key,
                generation: 0,
                capabilities: None,
            });
        Ok(device_id)
    }

    pub fn revoke_device(&mut self, device_id: &str) {
        self.revoked.insert(device_id.to_owned());
    }

    pub fn verify_device_signature(
        &self,
        device_id: &str,
        message: &[u8],
        proof: &[u8],
    ) -> Result<(), ControlError> {
        if self.revoked.contains(device_id) {
            return Err(ControlError::DeviceRevoked);
        }
        let device = self
            .devices
            .get(device_id)
            .ok_or(ControlError::UnknownDevice)?;
        let sig_bytes: [u8; 64] = proof
            .try_into()
            .map_err(|_| ControlError::InvalidDeviceSignature)?;
        let signature = Signature::from_bytes(&sig_bytes);
        device
            .verifying_key
            .verify(message, &signature)
            .map_err(|_| ControlError::InvalidDeviceSignature)
    }

    pub fn rotate_device_key(
        &mut self,
        device_id: &str,
        new_public_key: &[u8],
        rotation_message: &[u8],
        old_proof: &[u8],
        new_proof: &[u8],
    ) -> Result<(), ControlError> {
        if self.revoked.contains(device_id) {
            return Err(ControlError::DeviceRevoked);
        }
        let new_key_bytes: [u8; 32] = new_public_key
            .try_into()
            .map_err(|_| ControlError::InvalidDeviceIdentity)?;
        let new_verifying_key = VerifyingKey::from_bytes(&new_key_bytes)
            .map_err(|_| ControlError::InvalidDeviceIdentity)?;
        let old_sig_bytes: [u8; 64] = old_proof
            .try_into()
            .map_err(|_| ControlError::InvalidDeviceSignature)?;
        let new_sig_bytes: [u8; 64] = new_proof
            .try_into()
            .map_err(|_| ControlError::InvalidDeviceSignature)?;
        let old_signature = Signature::from_bytes(&old_sig_bytes);
        let new_signature = Signature::from_bytes(&new_sig_bytes);
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or(ControlError::UnknownDevice)?;
        device
            .verifying_key
            .verify(rotation_message, &old_signature)
            .map_err(|_| ControlError::InvalidDeviceRotationProof)?;
        new_verifying_key
            .verify(rotation_message, &new_signature)
            .map_err(|_| ControlError::InvalidDeviceRotationProof)?;
        device.verifying_key = new_verifying_key;
        device.generation = device.generation.saturating_add(1).max(1);
        device.capabilities = None;
        Ok(())
    }

    pub fn connect(
        &mut self,
        device_id: &str,
        capabilities: CapabilityAdvertisement,
    ) -> Result<DeviceSession, ControlError> {
        if self.revoked.contains(device_id) {
            return Err(ControlError::DeviceRevoked);
        }
        if capabilities.capability_schema_version != CAPABILITY_SCHEMA_VERSION {
            return Err(ControlError::UnsupportedCapabilitySchema {
                got: capabilities.capability_schema_version,
            });
        }
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or(ControlError::UnknownDevice)?;
        // Touch the key so the registry cannot accidentally become a plain name registry.
        let _cryptographic_identity = device.verifying_key.to_bytes();
        device.generation = device.generation.saturating_add(1).max(1);
        device.capabilities = Some(capabilities.clone());
        Ok(DeviceSession {
            device_id: device_id.to_owned(),
            generation: device.generation,
            capabilities,
        })
    }

    pub fn current_session(&self, device_id: &str) -> Result<DeviceSession, ControlError> {
        let device = self
            .devices
            .get(device_id)
            .ok_or(ControlError::UnknownDevice)?;
        let capabilities = device
            .capabilities
            .clone()
            .ok_or(ControlError::DeviceOffline)?;
        Ok(DeviceSession {
            device_id: device_id.to_owned(),
            generation: device.generation,
            capabilities,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantPayload {
    pub schema_version: u16,
    pub issuer_key_id: String,
    pub grant_id: String,
    pub device_id: String,
    pub capability: CapabilityClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_capability: Option<DeviceCapability>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantToken {
    pub payload: GrantPayload,
    pub signature: Vec<u8>,
}

#[derive(Clone)]
pub struct GrantAuthority {
    signing_key: SigningKey,
}

impl GrantAuthority {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_secret_key_bytes(secret_key: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&secret_key),
        }
    }

    pub(crate) fn secret_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn verifier(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn key_id(&self) -> String {
        verifying_key_id(&self.verifier())
    }

    pub fn issue(
        &self,
        device_id: &str,
        capability: CapabilityClass,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<GrantToken, ControlError> {
        if ttl_ms == 0 || ttl_ms > MAX_GRANT_LIFETIME_MS {
            return Err(ControlError::InvalidGrantLifetime);
        }
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(ControlError::InvalidGrantLifetime)?;
        let mut random = [0_u8; 16];
        OsRng.fill_bytes(&mut random);
        let payload = GrantPayload {
            schema_version: CONTROL_SCHEMA_VERSION,
            issuer_key_id: self.key_id(),
            grant_id: format!("grant_{}", hex(&random)),
            device_id: device_id.to_owned(),
            capability,
            device_capability: None,
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let bytes = canonical_grant_bytes(&payload)?;
        let signature = self.signing_key.sign(&bytes).to_bytes().to_vec();
        Ok(GrantToken { payload, signature })
    }

    pub fn issue_for_device_capability(
        &self,
        device_id: &str,
        capability: DeviceCapability,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<GrantToken, ControlError> {
        if ttl_ms == 0 || ttl_ms > MAX_GRANT_LIFETIME_MS {
            return Err(ControlError::InvalidGrantLifetime);
        }
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(ControlError::InvalidGrantLifetime)?;
        let mut random = [0_u8; 16];
        OsRng.fill_bytes(&mut random);
        let payload = GrantPayload {
            schema_version: CONTROL_SCHEMA_VERSION,
            issuer_key_id: self.key_id(),
            grant_id: format!("grant_{}", hex(&random)),
            device_id: device_id.to_owned(),
            capability: capability.class(),
            device_capability: Some(capability),
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let bytes = canonical_grant_bytes(&payload)?;
        let signature = self.signing_key.sign(&bytes).to_bytes().to_vec();
        Ok(GrantToken { payload, signature })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedGrantSnapshot {
    pub grant_id: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantLedgerSnapshot {
    pub schema_version: u16,
    pub verifier_keys: Vec<[u8; 32]>,
    pub consumed_grants: Vec<ConsumedGrantSnapshot>,
    pub revoked_grant_ids: Vec<String>,
}

#[derive(Debug)]
pub struct GrantLedger {
    verifiers: HashMap<String, VerifyingKey>,
    consumed: HashMap<String, u64>,
    revoked: HashSet<String>,
}

impl GrantLedger {
    pub fn new(verifier: VerifyingKey) -> Self {
        let mut verifiers = HashMap::new();
        verifiers.insert(verifying_key_id(&verifier), verifier);
        Self {
            verifiers,
            consumed: HashMap::new(),
            revoked: HashSet::new(),
        }
    }

    pub fn snapshot(&self) -> GrantLedgerSnapshot {
        let mut verifier_keys: Vec<_> = self
            .verifiers
            .values()
            .map(VerifyingKey::to_bytes)
            .collect();
        verifier_keys.sort();
        let mut consumed_grants: Vec<_> = self
            .consumed
            .iter()
            .map(|(grant_id, expires_at_ms)| ConsumedGrantSnapshot {
                grant_id: grant_id.clone(),
                expires_at_ms: *expires_at_ms,
            })
            .collect();
        consumed_grants.sort_by(|left, right| left.grant_id.cmp(&right.grant_id));
        let mut revoked_grant_ids: Vec<_> = self.revoked.iter().cloned().collect();
        revoked_grant_ids.sort();
        GrantLedgerSnapshot {
            schema_version: GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION,
            verifier_keys,
            consumed_grants,
            revoked_grant_ids,
        }
    }

    pub fn from_snapshot(snapshot: GrantLedgerSnapshot) -> Result<Self, ControlError> {
        if snapshot.schema_version != GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION {
            return Err(ControlError::UnsupportedControlSchema {
                got: snapshot.schema_version,
            });
        }
        if snapshot.verifier_keys.is_empty() {
            return Err(ControlError::InvalidGrantLedgerSnapshot);
        }
        let mut verifiers = HashMap::new();
        for key_bytes in snapshot.verifier_keys {
            let verifier = VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| ControlError::InvalidGrantLedgerSnapshot)?;
            verifiers.insert(verifying_key_id(&verifier), verifier);
        }
        let mut consumed = HashMap::new();
        for entry in snapshot.consumed_grants {
            if entry.grant_id.trim().is_empty()
                || entry.expires_at_ms == 0
                || consumed
                    .insert(entry.grant_id, entry.expires_at_ms)
                    .is_some()
            {
                return Err(ControlError::InvalidGrantLedgerSnapshot);
            }
        }
        Ok(Self {
            verifiers,
            consumed,
            revoked: snapshot.revoked_grant_ids.into_iter().collect(),
        })
    }

    /// Restore the exact historical persisted ledger shapes that shipped from
    /// v0.2.0 onward. The ledger fields did not change across control schemas
    /// 2..=7; only the mistakenly coupled schema tag changed. Replay/revocation
    /// entries are preserved exactly and unknown/prototype/future formats fail
    /// closed.
    pub(crate) fn from_persisted_snapshot(
        mut snapshot: GrantLedgerSnapshot,
    ) -> Result<Self, ControlError> {
        match snapshot.schema_version {
            GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION => Self::from_snapshot(snapshot),
            2..=6 => {
                snapshot.schema_version = GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION;
                Self::from_snapshot(snapshot)
            }
            got => Err(ControlError::UnsupportedControlSchema { got }),
        }
    }

    pub fn trust_verifier(&mut self, verifier: VerifyingKey) -> String {
        let key_id = verifying_key_id(&verifier);
        self.verifiers.insert(key_id.clone(), verifier);
        key_id
    }

    pub fn retire_verifier(&mut self, key_id: &str) -> bool {
        self.verifiers.remove(key_id).is_some()
    }

    pub fn revoke(&mut self, grant_id: &str) {
        self.revoked.insert(grant_id.to_owned());
    }

    pub fn authorize_once(
        &mut self,
        token: &GrantToken,
        device_id: &str,
        required: CapabilityClass,
        now_ms: u64,
    ) -> Result<(), ControlError> {
        self.validate_unconsumed_grant(token, device_id, now_ms)?;
        let payload = &token.payload;
        if payload.capability != required {
            return Err(ControlError::CapabilityDenied {
                granted: payload.capability,
                required,
            });
        }
        self.consume(payload);
        Ok(())
    }

    pub fn authorize_device_capability_once(
        &mut self,
        token: &GrantToken,
        device_id: &str,
        required: DeviceCapability,
        now_ms: u64,
    ) -> Result<(), ControlError> {
        self.validate_unconsumed_grant(token, device_id, now_ms)?;
        let payload = &token.payload;
        if payload.capability != required.class() {
            return Err(ControlError::CapabilityDenied {
                granted: payload.capability,
                required: required.class(),
            });
        }
        if payload.device_capability != Some(required) {
            return Err(ControlError::DeviceCapabilityGrantMismatch {
                granted: payload.device_capability,
                required,
            });
        }
        self.consume(payload);
        Ok(())
    }

    fn validate_unconsumed_grant(
        &mut self,
        token: &GrantToken,
        device_id: &str,
        now_ms: u64,
    ) -> Result<(), ControlError> {
        self.verify_signature(token)?;
        let payload = &token.payload;
        if payload.schema_version != CONTROL_SCHEMA_VERSION {
            return Err(ControlError::UnsupportedControlSchema {
                got: payload.schema_version,
            });
        }
        if payload.device_id != device_id {
            return Err(ControlError::GrantDeviceMismatch);
        }
        let lifetime = payload
            .expires_at_ms
            .checked_sub(payload.issued_at_ms)
            .ok_or(ControlError::InvalidGrantLifetime)?;
        if lifetime == 0 || lifetime > MAX_GRANT_LIFETIME_MS {
            return Err(ControlError::InvalidGrantLifetime);
        }
        self.consumed
            .retain(|_, expires_at_ms| *expires_at_ms > now_ms);
        if now_ms < payload.issued_at_ms {
            return Err(ControlError::GrantNotYetValid);
        }
        if now_ms >= payload.expires_at_ms {
            return Err(ControlError::GrantExpired);
        }
        if self.revoked.contains(&payload.grant_id) {
            return Err(ControlError::GrantRevoked);
        }
        if self.consumed.contains_key(&payload.grant_id) {
            return Err(ControlError::GrantReplay);
        }
        Ok(())
    }

    fn consume(&mut self, payload: &GrantPayload) {
        self.consumed
            .insert(payload.grant_id.clone(), payload.expires_at_ms);
    }

    fn verify_signature(&self, token: &GrantToken) -> Result<(), ControlError> {
        let sig_bytes: [u8; 64] = token
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ControlError::InvalidGrantSignature)?;
        let signature = Signature::from_bytes(&sig_bytes);
        let bytes = canonical_grant_bytes(&token.payload)?;
        let verifier = self
            .verifiers
            .get(&token.payload.issuer_key_id)
            .ok_or(ControlError::UnknownGrantSigningKey)?;
        verifier
            .verify(&bytes, &signature)
            .map_err(|_| ControlError::InvalidGrantSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub schema_version: u16,
    pub device_id: String,
    pub device_generation: u64,
    pub capability_revision: u64,
    pub operation_id: String,
    pub command: DeviceCommand,
}

impl CommandEnvelope {
    pub fn required_class(&self) -> CapabilityClass {
        self.command.class()
    }
}

pub fn validate_command_session(
    command: &CommandEnvelope,
    session: &DeviceSession,
) -> Result<(), ControlError> {
    if command.schema_version != CONTROL_SCHEMA_VERSION {
        return Err(ControlError::UnsupportedControlSchema {
            got: command.schema_version,
        });
    }
    if command.device_id != session.device_id {
        return Err(ControlError::CommandDeviceMismatch);
    }
    if command.device_generation != session.generation {
        return Err(ControlError::StaleDeviceGeneration {
            expected: session.generation,
            got: command.device_generation,
        });
    }
    if command.capability_revision != session.capabilities.revision {
        return Err(ControlError::StaleCapabilityRevision {
            expected: session.capabilities.revision,
            got: command.capability_revision,
        });
    }
    let required_capability = command.command.capability();
    if !session.capabilities.supports(required_capability) {
        return Err(ControlError::UnsupportedDeviceCapability(
            required_capability,
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceErrorCode {
    InvalidRequest,
    PermissionDenied,
    NotFound,
    IoFailure,
    InternalFailure,
    BackendOutcomeIndeterminate,
    ExecutionBudgetExceeded,
    MutationAuthorityUnavailable,
    HandoffAuthoritySuspended,
    HandoffRuntimeUnavailable,
    HandoffVerificationUnavailable,
    EnvironmentKeyDenied,
    InvalidEnvironment,
    TooManyEnvironmentEntries,
    WorkingDirectoryDenied,
    WorkingDirectoryInvalid,
    InvalidTimeout,
    InvalidProgram,
    ProgramDenied,
    TooManyArguments,
    ProcessSpawnFailed,
    WorkspacePreconditionFailed,
    WorkspacePayloadTooLarge,
    BrowserRouteUnavailable,
    BrowserRequiresSetup,
    BrowserBindingAmbiguous,
    BrowserBindingStale,
    BrowserWrongTargetRefused,
    BrowserTabRequired,
    BrowserTabNotFound,
    BrowserRefStale,
    BrowserInputTrustUnavailable,
    BrowserEndpointOwnerMismatch,
    BrowserConsentRequired,
    BrowserConsentRevoked,
    BrowserReconnectExhausted,
    BrowserInputIncomplete,
    BrowserActionUnavailable,
    BrowserOriginOutsideScope,
    BrowserRefused,
}

impl DeviceErrorCode {
    pub const fn safe_code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::IoFailure => "io_failure",
            Self::InternalFailure => "internal_failure",
            Self::BackendOutcomeIndeterminate => "backend_outcome_indeterminate",
            Self::ExecutionBudgetExceeded => "execution_budget_exceeded",
            Self::MutationAuthorityUnavailable => "mutation_authority_unavailable",
            Self::HandoffAuthoritySuspended => "handoff_authority_suspended",
            Self::HandoffRuntimeUnavailable => "handoff_runtime_unavailable",
            Self::HandoffVerificationUnavailable => "handoff_verification_unavailable",
            Self::EnvironmentKeyDenied => "environment_key_denied",
            Self::InvalidEnvironment => "invalid_environment",
            Self::TooManyEnvironmentEntries => "too_many_environment_entries",
            Self::WorkingDirectoryDenied => "working_directory_denied",
            Self::WorkingDirectoryInvalid => "working_directory_invalid",
            Self::InvalidTimeout => "invalid_timeout",
            Self::InvalidProgram => "invalid_program",
            Self::ProgramDenied => "program_denied",
            Self::TooManyArguments => "too_many_arguments",
            Self::ProcessSpawnFailed => "process_spawn_failed",
            Self::WorkspacePreconditionFailed => "workspace_precondition_failed",
            Self::WorkspacePayloadTooLarge => "workspace_payload_too_large",
            Self::BrowserRouteUnavailable => "browser_route_unavailable",
            Self::BrowserRequiresSetup => "browser_requires_setup",
            Self::BrowserBindingAmbiguous => "browser_binding_ambiguous",
            Self::BrowserBindingStale => "browser_binding_stale",
            Self::BrowserWrongTargetRefused => "browser_wrong_target_refused",
            Self::BrowserTabRequired => "browser_tab_required",
            Self::BrowserTabNotFound => "browser_tab_not_found",
            Self::BrowserRefStale => "browser_ref_stale",
            Self::BrowserInputTrustUnavailable => "browser_input_trust_unavailable",
            Self::BrowserEndpointOwnerMismatch => "browser_endpoint_owner_mismatch",
            Self::BrowserConsentRequired => "browser_consent_required",
            Self::BrowserConsentRevoked => "browser_consent_revoked",
            Self::BrowserReconnectExhausted => "browser_reconnect_exhausted",
            Self::BrowserInputIncomplete => "browser_input_incomplete",
            Self::BrowserActionUnavailable => "browser_action_unavailable",
            Self::BrowserOriginOutsideScope => "browser_origin_outside_scope",
            Self::BrowserRefused => "browser_refused",
        }
    }

    pub const fn is_browser_refusal(self) -> bool {
        matches!(
            self,
            Self::BrowserRouteUnavailable
                | Self::BrowserRequiresSetup
                | Self::BrowserBindingAmbiguous
                | Self::BrowserBindingStale
                | Self::BrowserWrongTargetRefused
                | Self::BrowserTabRequired
                | Self::BrowserTabNotFound
                | Self::BrowserRefStale
                | Self::BrowserInputTrustUnavailable
                | Self::BrowserEndpointOwnerMismatch
                | Self::BrowserConsentRequired
                | Self::BrowserConsentRevoked
                | Self::BrowserReconnectExhausted
                | Self::BrowserInputIncomplete
                | Self::BrowserActionUnavailable
                | Self::BrowserOriginOutsideScope
                | Self::BrowserRefused
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceResult {
    Applications {
        count: u64,
    },
    ScreenGeometry {
        width_points: u32,
        height_points: u32,
        scale_factor_milli: u32,
    },
    Screenshot {
        data_base64: String,
        mime_type: String,
        width_pixels: u32,
        height_pixels: u32,
    },
    PointerClickCompleted,
    PointerDragCompleted,
    TypeTextCompleted,
    ApplicationTerminated {
        process_id: u32,
    },
    WindowActivated {
        process_id: u32,
        window_id: Option<u64>,
        process_activated: bool,
        exact_window_verified: Option<bool>,
    },
    WindowFrameSet {
        process_id: u32,
        window_id: u64,
        bounds: UiRect,
    },
    MenuInvoked,
    KeyboardInputCompleted,
    ScrollCompleted,
    ClipboardState {
        types: Vec<String>,
        text: Option<String>,
    },
    ClipboardWritten {
        types: Vec<String>,
    },
    PointerPosition {
        x_points: i32,
        y_points: i32,
    },
    PointerMoveCompleted,
    UiValueSet,
    RegionCaptured {
        image: UiImage,
    },
    InteractionScopeExpanded,
    Process {
        output: ProcessOutput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_refs: Option<Box<ProcessOutputRefs>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_output_locators: Option<Box<AgentProcessOutputLocators>>,
    },
    ManagedJobStarted {
        agent_locator: String,
        status: crate::v2_managed_job::ManagedJobStatus,
    },
    ManagedJobStatus {
        status: crate::v2_managed_job::ManagedJobStatus,
    },
    ManagedJobOutput {
        stream: ProcessOutputStream,
        range: crate::v2_managed_job::ManagedJobOutputRange,
    },
    ManagedJobRenewed {
        status: crate::v2_managed_job::ManagedJobStatus,
    },
    ManagedJobStopped {
        status: crate::v2_managed_job::ManagedJobStatus,
    },
    PlaywrightTestStarted {
        agent_locator: String,
        status: crate::v2_playwright_sandbox::PlaywrightTestStatus,
    },
    PlaywrightTestStatus {
        status: crate::v2_playwright_sandbox::PlaywrightTestStatus,
    },
    PlaywrightTestOutput {
        stream: ProcessOutputStream,
        range: crate::v2_managed_job::ManagedJobOutputRange,
    },
    PlaywrightTestStopped {
        status: crate::v2_playwright_sandbox::PlaywrightTestStatus,
    },
    Shell {
        output: ProcessOutput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_refs: Option<Box<ProcessOutputRefs>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_output_locators: Option<Box<AgentProcessOutputLocators>>,
    },
    ProcessOutputRange {
        bytes: Vec<u8>,
        stream: ProcessOutputStream,
        source_operation_id: String,
        offset: u64,
        next_offset: u64,
        total_bytes: u64,
        eof: bool,
    },
    FileContents {
        bytes: Vec<u8>,
        truncated: bool,
        offset: u64,
        next_offset: Option<u64>,
    },
    StorageCapacity {
        state_available_bytes: Option<u64>,
        temp_available_bytes: Option<u64>,
    },
    DirectoryEntries {
        entries: Vec<DirectoryEntry>,
        truncated: bool,
        after: Option<String>,
        next_cursor: Option<String>,
    },
    WorkspaceFileWritten {
        bytes_written: u64,
        content_sha256: String,
        created: bool,
    },
    Windows {
        windows: Vec<WindowInfo>,
        truncated: bool,
    },
    ApplicationLaunched {
        process_id: u32,
        identifier: Option<String>,
        name: String,
        process_running: bool,
        window_ready: bool,
        windows: Vec<WindowInfo>,
        windows_truncated: bool,
    },
    WindowSnapshot {
        snapshot_ref: String,
        process_id: u32,
        window_id: u64,
        elements: Vec<UiElement>,
        elements_complete: bool,
        screenshot: Option<UiImage>,
    },
    UiStateVerification {
        status: VerificationStatus,
        stable: bool,
        samples: u32,
        predicates: Vec<UiPredicateResult>,
        screenshot: Option<UiImage>,
    },
    BrowserUploadStaged {
        backend_file_handle: String,
        bytes: u64,
    },
    Browser {
        result: BrowserBackendResult,
    },
    Error {
        code: DeviceErrorCode,
    },
}

impl DeviceResult {
    pub(crate) fn matches_command(&self, command: &DeviceCommand) -> bool {
        if let (Self::Browser { result }, DeviceCommand::Browser { command }) = (self, command) {
            return result.matches_command(command);
        }
        if let (
            Self::ProcessOutputRange {
                bytes,
                stream: result_stream,
                source_operation_id: result_source_operation_id,
                offset: result_offset,
                next_offset,
                total_bytes,
                eof,
            },
            DeviceCommand::ReadProcessOutput {
                source_operation_id,
                stream,
                offset,
                max_bytes,
                ..
            },
        ) = (self, command)
        {
            let len = match u64::try_from(bytes.len()) {
                Ok(len) => len,
                Err(_) => return false,
            };
            let expected_next = match result_offset.checked_add(len) {
                Some(next) => next,
                None => return false,
            };
            return result_stream == stream
                && result_source_operation_id == source_operation_id
                && result_offset == offset
                && len <= *max_bytes
                && *next_offset == expected_next
                && *next_offset <= *total_bytes
                && *eof == (*next_offset >= *total_bytes);
        }
        if let (
            Self::FileContents {
                bytes,
                truncated,
                offset: result_offset,
                next_offset,
            },
            DeviceCommand::ReadFile {
                offset, max_bytes, ..
            },
        ) = (self, command)
        {
            let within_requested_limit = max_bytes
                .map(|limit| u64::try_from(bytes.len()).is_ok_and(|len| len <= limit))
                .unwrap_or(true);
            let expected_next = if *truncated {
                u64::try_from(bytes.len())
                    .ok()
                    .and_then(|len| result_offset.checked_add(len))
            } else {
                None
            };
            return result_offset == offset
                && within_requested_limit
                && *next_offset == expected_next;
        }
        if let (
            Self::DirectoryEntries {
                entries,
                truncated,
                after: result_after,
                next_cursor,
            },
            DeviceCommand::ListDirectory { after, .. },
        ) = (self, command)
        {
            let strictly_sorted = entries.windows(2).all(|pair| pair[0].name < pair[1].name);
            let after_bound_valid = result_after
                .as_ref()
                .map(|cursor| entries.iter().all(|entry| entry.name > *cursor))
                .unwrap_or(true);
            let cursor_shape_valid = if *truncated {
                !entries.is_empty()
                    && next_cursor.as_ref() == entries.last().map(|entry| &entry.name)
            } else {
                next_cursor.is_none()
            };
            return result_after == after
                && strictly_sorted
                && after_bound_valid
                && cursor_shape_valid;
        }
        if let (
            Self::WorkspaceFileWritten {
                bytes_written,
                content_sha256: result_sha256,
                created,
            },
            DeviceCommand::WriteWorkspaceFile {
                expected_bytes,
                content_sha256,
                precondition,
                ..
            },
        ) = (self, command)
        {
            let expected_created =
                matches!(precondition, WorkspaceWritePrecondition::ExpectedAbsent);
            return bytes_written == expected_bytes
                && result_sha256 == content_sha256
                && *created == expected_created;
        }
        matches!(
            (self, command),
            (Self::Applications { .. }, DeviceCommand::ListApplications)
                | (Self::ScreenGeometry { .. }, DeviceCommand::ScreenGeometry)
                | (Self::Screenshot { .. }, DeviceCommand::Screenshot)
                | (
                    Self::Screenshot { .. },
                    DeviceCommand::ScreenshotContextual { .. }
                )
                | (
                    Self::PointerClickCompleted,
                    DeviceCommand::PointerClick { .. } | DeviceCommand::PointerClickAdvanced { .. }
                )
                | (
                    Self::PointerDragCompleted,
                    DeviceCommand::PointerDrag { .. } | DeviceCommand::PointerDragAdvanced { .. }
                )
                | (
                    Self::TypeTextCompleted,
                    DeviceCommand::TypeText { .. } | DeviceCommand::TypeTextAdvanced { .. }
                )
                | (Self::StorageCapacity { .. }, DeviceCommand::StorageCapacity)
                | (Self::Process { .. }, DeviceCommand::ExecuteProcess { .. })
                | (Self::Shell { .. }, DeviceCommand::Shell { .. })
                | (
                    Self::ProcessOutputRange { .. },
                    DeviceCommand::ReadProcessOutput { .. }
                )
                | (Self::Windows { .. }, DeviceCommand::ListWindows { .. })
                | (
                    Self::ApplicationLaunched { .. },
                    DeviceCommand::LaunchApplication { .. }
                )
                | (
                    Self::WindowSnapshot { .. },
                    DeviceCommand::InspectWindow { .. }
                )
                | (
                    Self::WindowSnapshot { .. },
                    DeviceCommand::InspectWindowContextual { .. }
                )
                | (
                    Self::UiStateVerification { .. },
                    DeviceCommand::VerifyUiState { .. }
                )
                | (
                    Self::UiStateVerification { .. },
                    DeviceCommand::VerifyUiStateContextual { .. }
                )
                | (
                    Self::ApplicationTerminated { .. },
                    DeviceCommand::TerminateApplication { .. }
                )
                | (
                    Self::WindowActivated { .. },
                    DeviceCommand::ActivateWindow { .. }
                )
                | (
                    Self::WindowFrameSet { .. },
                    DeviceCommand::SetWindowFrame { .. }
                )
                | (Self::MenuInvoked, DeviceCommand::InvokeMenu { .. })
                | (
                    Self::KeyboardInputCompleted,
                    DeviceCommand::KeyboardInput { .. }
                )
                | (Self::ScrollCompleted, DeviceCommand::Scroll { .. })
                | (
                    Self::ClipboardState { .. },
                    DeviceCommand::ClipboardRead { .. }
                )
                | (
                    Self::ClipboardWritten { .. },
                    DeviceCommand::ClipboardWrite { .. }
                )
                | (
                    Self::PointerPosition { .. },
                    DeviceCommand::PointerPosition { .. }
                )
                | (
                    Self::PointerMoveCompleted,
                    DeviceCommand::MovePointer { .. }
                )
                | (Self::UiValueSet, DeviceCommand::SetUiValue { .. })
                | (
                    Self::RegionCaptured { .. },
                    DeviceCommand::CaptureRegion { .. }
                )
                | (
                    Self::InteractionScopeExpanded,
                    DeviceCommand::ExpandInteractionScope { .. }
                )
                | (
                    Self::BrowserUploadStaged { .. },
                    DeviceCommand::StageBrowserUploadFile { .. }
                )
                | (Self::Error { .. }, _)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResultEnvelope {
    pub schema_version: u16,
    pub device_id: String,
    pub device_generation: u64,
    pub capability_revision: u64,
    pub operation_id: String,
    pub result: DeviceResult,
}

pub fn validate_command_result(
    command: &CommandEnvelope,
    result: &CommandResultEnvelope,
) -> Result<(), ControlError> {
    if result.schema_version != CONTROL_SCHEMA_VERSION {
        return Err(ControlError::UnsupportedControlSchema {
            got: result.schema_version,
        });
    }
    if result.device_id != command.device_id {
        return Err(ControlError::ResultDeviceMismatch);
    }
    if result.device_generation != command.device_generation {
        return Err(ControlError::ResultGenerationMismatch);
    }
    if result.capability_revision != command.capability_revision {
        return Err(ControlError::ResultCapabilityRevisionMismatch);
    }
    if result.operation_id != command.operation_id {
        return Err(ControlError::ResultOperationMismatch);
    }
    if !result.result.matches_command(&command.command) {
        return Err(ControlError::ResultTypeMismatch);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationLease {
    pub device_id: String,
    pub operation_id: String,
    pub device_generation: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Default)]
pub struct LeaseManager {
    leases: HashMap<String, OperationLease>,
}

impl LeaseManager {
    pub fn acquire(
        &mut self,
        device_id: &str,
        operation_id: &str,
        device_generation: u64,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<OperationLease, ControlError> {
        if ttl_ms == 0 {
            return Err(ControlError::InvalidLeaseLifetime);
        }
        if let Some(existing) = self.leases.get(device_id) {
            if existing.expires_at_ms > now_ms {
                if existing.operation_id == operation_id
                    && existing.device_generation == device_generation
                {
                    return Ok(existing.clone());
                }
                return Err(ControlError::LeaseConflict {
                    owner_operation_id: existing.operation_id.clone(),
                    owner_generation: existing.device_generation,
                });
            }
        }
        let lease = OperationLease {
            device_id: device_id.to_owned(),
            operation_id: operation_id.to_owned(),
            device_generation,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        };
        self.leases.insert(device_id.to_owned(), lease.clone());
        Ok(lease)
    }

    pub fn release(
        &mut self,
        device_id: &str,
        operation_id: &str,
        device_generation: u64,
    ) -> Result<(), ControlError> {
        let existing = self
            .leases
            .get(device_id)
            .ok_or(ControlError::LeaseNotFound)?;
        if existing.operation_id != operation_id || existing.device_generation != device_generation
        {
            return Err(ControlError::LeaseOwnershipMismatch);
        }
        self.leases.remove(device_id);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOutcome {
    Allowed,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditReason {
    GrantValidBackendCompleted,
    ObserveGrantCannotAuthorizeInteract,
    GrantReplayRejected,
    GrantRevokedRejected,
    GrantExpiredRejected,
    LeaseConflictAfterReconnect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvidence {
    pub event_id: String,
    pub occurred_at_ms: u64,
    pub device_id: String,
    pub device_generation: u64,
    pub grant_id: Option<String>,
    pub operation_id: Option<String>,
    pub capability: Option<CapabilityClass>,
    pub outcome: PolicyOutcome,
    pub reason: AuditReason,
}

#[derive(Debug, Default)]
pub struct AuditLog {
    events: Vec<AuditEvidence>,
}

impl AuditLog {
    pub fn record(&mut self, mut evidence: AuditEvidence) {
        if evidence.event_id.is_empty() {
            let mut random = [0_u8; 12];
            OsRng.fill_bytes(&mut random);
            evidence.event_id = format!("audit_{}", hex(&random));
        }
        self.events.push(evidence);
    }

    pub fn events(&self) -> &[AuditEvidence] {
        &self.events
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlError {
    InvalidDeviceIdentity,
    InvalidEnrollmentProof,
    InvalidDeviceSignature,
    InvalidDeviceRotationProof,
    InvalidRegistrySnapshot,
    UnknownDevice,
    DeviceRevoked,
    DeviceOffline,
    UnsupportedCapabilitySchema {
        got: u16,
    },
    UnsupportedControlSchema {
        got: u16,
    },
    InvalidGrantLifetime,
    InvalidGrantSignature,
    UnknownGrantSigningKey,
    InvalidGrantLedgerSnapshot,
    GrantDeviceMismatch,
    GrantNotYetValid,
    GrantExpired,
    GrantRevoked,
    GrantReplay,
    CapabilityDenied {
        granted: CapabilityClass,
        required: CapabilityClass,
    },
    DeviceCapabilityGrantMismatch {
        granted: Option<DeviceCapability>,
        required: DeviceCapability,
    },
    CommandDeviceMismatch,
    StaleDeviceGeneration {
        expected: u64,
        got: u64,
    },
    StaleCapabilityRevision {
        expected: u64,
        got: u64,
    },
    UnsupportedDeviceCapability(DeviceCapability),
    ResultDeviceMismatch,
    ResultGenerationMismatch,
    ResultCapabilityRevisionMismatch,
    ResultOperationMismatch,
    ResultTypeMismatch,
    InvalidLeaseLifetime,
    LeaseConflict {
        owner_operation_id: String,
        owner_generation: u64,
    },
    LeaseNotFound,
    LeaseOwnershipMismatch,
    Serialization,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ControlError {}

fn canonical_grant_bytes(payload: &GrantPayload) -> Result<Vec<u8>, ControlError> {
    serde_json::to_vec(payload).map_err(|_| ControlError::Serialization)
}

pub fn verify_grant_token_with_verifier(
    token: &GrantToken,
    verifier: &VerifyingKey,
) -> Result<(), ControlError> {
    if token.payload.issuer_key_id != verifying_key_id(verifier) {
        return Err(ControlError::UnknownGrantSigningKey);
    }
    let sig_bytes: [u8; 64] = token
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ControlError::InvalidGrantSignature)?;
    let signature = Signature::from_bytes(&sig_bytes);
    let bytes = canonical_grant_bytes(&token.payload)?;
    verifier
        .verify(&bytes, &signature)
        .map_err(|_| ControlError::InvalidGrantSignature)
}

pub fn verifying_key_id(verifier: &VerifyingKey) -> String {
    format!("key_{}", hex(&verifier.to_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(TABLE[(byte >> 4) as usize] as char);
        output.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_browser::BrowserInputRoute;
    use crate::v2_browser_runtime::{BrowserBackendClickTarget, BrowserMutationEffect};

    fn capabilities(revision: u64) -> CapabilityAdvertisement {
        CapabilityAdvertisement {
            backend: "cua".into(),
            backend_version: "0.19.3".into(),
            platform: "darwin-arm64".into(),
            capability_schema_version: CAPABILITY_SCHEMA_VERSION,
            revision,
            supported: vec![
                DeviceCapability::ListApplications,
                DeviceCapability::ScreenGeometry,
                DeviceCapability::PointerClick,
            ],
        }
    }

    fn enrolled() -> (DeviceRegistry, DeviceIdentity, String) {
        let identity = DeviceIdentity::generate();
        let challenge = DeviceRegistry::enrollment_challenge();
        let proof = identity.enrollment_proof(&challenge);
        let mut registry = DeviceRegistry::default();
        let device_id = registry
            .enroll(&identity.public_key(), &challenge, &proof)
            .unwrap();
        (registry, identity, device_id)
    }

    #[test]
    fn verification_contract_rejects_false_success_across_command_variants() {
        for contextual in [false, true] {
            let predicates = vec![UiPredicate::WindowExists { exists: true }];
            let command = if contextual {
                DeviceCommand::VerifyUiStateContextual {
                    context_id: "ctx_0123456789abcdef0123456789abcdef".into(),
                    process_id: 1,
                    window_id: 2,
                    predicates,
                    timeout_ms: 500,
                    stable_samples: 2,
                    include_screenshot: false,
                }
            } else {
                DeviceCommand::VerifyUiState {
                    process_id: 1,
                    window_id: 2,
                    predicates,
                    timeout_ms: 500,
                    stable_samples: 2,
                    include_screenshot: false,
                }
            };
            let contract = command.ui_verification_contract().unwrap();
            for (stable, samples, predicate_status, expected) in [
                (
                    true,
                    2,
                    VerificationStatus::Satisfied,
                    VerificationStatus::Satisfied,
                ),
                (
                    false,
                    2,
                    VerificationStatus::Satisfied,
                    VerificationStatus::Unknown,
                ),
                (
                    true,
                    1,
                    VerificationStatus::Satisfied,
                    VerificationStatus::Unknown,
                ),
                (
                    true,
                    2,
                    VerificationStatus::Unsatisfied,
                    VerificationStatus::Unknown,
                ),
                (
                    true,
                    2,
                    VerificationStatus::Unknown,
                    VerificationStatus::Unknown,
                ),
            ] {
                let mut result = DeviceResult::UiStateVerification {
                    status: VerificationStatus::Satisfied,
                    stable,
                    samples,
                    predicates: vec![UiPredicateResult {
                        status: predicate_status,
                        unknown_reason: None,
                    }],
                    screenshot: None,
                };
                assert_eq!(contract.status(&result), Some(expected));
                assert_eq!(
                    contract.satisfied(&result),
                    expected == VerificationStatus::Satisfied
                );
                assert!(contract.normalize(&mut result));
                assert!(
                    matches!(result, DeviceResult::UiStateVerification { status, .. } if status == expected)
                );
                assert!(contract.normalize(&mut result)); // idempotent
            }
            let mut missing = DeviceResult::UiStateVerification {
                status: VerificationStatus::Satisfied,
                stable: true,
                samples: 2,
                predicates: vec![],
                screenshot: None,
            };
            assert!(!contract.normalize(&mut missing));
            assert!(!contract.satisfied(&missing));
            assert!(!contract.satisfied(&DeviceResult::PointerClickCompleted));
        }
    }

    #[test]
    fn enrollment_requires_proof_of_private_key() {
        let identity = DeviceIdentity::generate();
        let attacker = DeviceIdentity::generate();
        let challenge = DeviceRegistry::enrollment_challenge();
        let bad_proof = attacker.enrollment_proof(&challenge);
        let mut registry = DeviceRegistry::default();
        assert_eq!(
            registry.enroll(&identity.public_key(), &challenge, &bad_proof),
            Err(ControlError::InvalidEnrollmentProof)
        );
    }

    #[test]
    fn observe_grant_cannot_authorize_interact_and_is_one_shot() {
        let (mut registry, _identity, device_id) = enrolled();
        let session = registry.connect(&device_id, capabilities(7)).unwrap();
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let token = authority
            .issue(&device_id, CapabilityClass::Observe, 1_000, 30_000)
            .unwrap();

        let interact = CommandEnvelope {
            schema_version: CONTROL_SCHEMA_VERSION,
            device_id: device_id.clone(),
            device_generation: session.generation,
            capability_revision: 7,
            operation_id: "op-interact".into(),
            command: DeviceCommand::PointerClick {
                x: 10,
                y: 20,
                button: PointerButton::Left,
            },
        };
        validate_command_session(&interact, &session).unwrap();
        assert!(matches!(
            ledger.authorize_once(&token, &device_id, interact.required_class(), 1_001),
            Err(ControlError::CapabilityDenied { .. })
        ));

        let observe = CommandEnvelope {
            command: DeviceCommand::ListApplications,
            operation_id: "op-observe".into(),
            ..interact
        };
        ledger
            .authorize_once(&token, &device_id, observe.required_class(), 1_002)
            .unwrap();
        assert_eq!(
            ledger.authorize_once(&token, &device_id, observe.required_class(), 1_003),
            Err(ControlError::GrantReplay)
        );
    }

    #[test]
    fn unknown_grant_signing_key_and_signature_tampering_are_rejected() {
        let (_registry, _identity, device_id) = enrolled();
        let authority = GrantAuthority::generate();
        let attacker = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let forged = attacker
            .issue(&device_id, CapabilityClass::Observe, 1_000, 30_000)
            .unwrap();
        assert_eq!(
            ledger.authorize_once(&forged, &device_id, CapabilityClass::Observe, 1_001),
            Err(ControlError::UnknownGrantSigningKey)
        );

        let mut tampered = authority
            .issue(&device_id, CapabilityClass::Observe, 1_000, 30_000)
            .unwrap();
        tampered.signature[0] ^= 0x01;
        assert_eq!(
            ledger.authorize_once(&tampered, &device_id, CapabilityClass::Observe, 1_001),
            Err(ControlError::InvalidGrantSignature)
        );
    }

    #[test]
    fn grant_lifetime_is_bounded_and_expired_consumption_tombstones_are_pruned() {
        let authority = GrantAuthority::generate();
        assert_eq!(
            authority.issue(
                "dev",
                CapabilityClass::Observe,
                1_000,
                MAX_GRANT_LIFETIME_MS + 1,
            ),
            Err(ControlError::InvalidGrantLifetime)
        );

        let mut ledger = GrantLedger::new(authority.verifier());
        let first = authority
            .issue("dev", CapabilityClass::Observe, 1_000, 10)
            .unwrap();
        ledger
            .authorize_once(&first, "dev", CapabilityClass::Observe, 1_001)
            .unwrap();
        assert_eq!(ledger.snapshot().consumed_grants.len(), 1);

        let second = authority
            .issue("dev", CapabilityClass::Observe, 1_020, 10)
            .unwrap();
        ledger
            .authorize_once(&second, "dev", CapabilityClass::Observe, 1_020)
            .unwrap();
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.consumed_grants.len(), 1);
        assert_eq!(
            snapshot.consumed_grants[0].grant_id,
            second.payload.grant_id
        );
    }

    #[test]
    fn screenshot_is_observe_and_type_text_is_interact() {
        assert_eq!(
            DeviceCapability::Screenshot.class(),
            CapabilityClass::Observe
        );
        assert_eq!(
            DeviceCapability::TypeText.class(),
            CapabilityClass::Interact
        );
        assert_eq!(
            DeviceCommand::Screenshot.capability(),
            DeviceCapability::Screenshot
        );
        assert_eq!(
            DeviceCommand::TypeText { text: "x".into() }.capability(),
            DeviceCapability::TypeText
        );
    }

    #[test]
    fn process_policy_codes_have_closed_safe_wire_names() {
        let cases = [
            (
                DeviceErrorCode::WorkingDirectoryDenied,
                "working_directory_denied",
            ),
            (
                DeviceErrorCode::WorkingDirectoryInvalid,
                "working_directory_invalid",
            ),
            (DeviceErrorCode::InvalidTimeout, "invalid_timeout"),
            (DeviceErrorCode::InvalidProgram, "invalid_program"),
            (DeviceErrorCode::ProgramDenied, "program_denied"),
            (DeviceErrorCode::TooManyArguments, "too_many_arguments"),
            (DeviceErrorCode::ProcessSpawnFailed, "process_spawn_failed"),
        ];
        for (code, wire) in cases {
            assert_eq!(code.safe_code(), wire);
            assert_eq!(serde_json::to_value(code).unwrap(), serde_json::json!(wire));
        }
    }

    #[test]
    fn browser_refusal_codes_have_closed_safe_wire_names() {
        let cases = [
            (
                DeviceErrorCode::BrowserRouteUnavailable,
                "browser_route_unavailable",
            ),
            (
                DeviceErrorCode::BrowserRequiresSetup,
                "browser_requires_setup",
            ),
            (
                DeviceErrorCode::BrowserBindingAmbiguous,
                "browser_binding_ambiguous",
            ),
            (
                DeviceErrorCode::BrowserBindingStale,
                "browser_binding_stale",
            ),
            (
                DeviceErrorCode::BrowserWrongTargetRefused,
                "browser_wrong_target_refused",
            ),
            (DeviceErrorCode::BrowserTabRequired, "browser_tab_required"),
            (DeviceErrorCode::BrowserTabNotFound, "browser_tab_not_found"),
            (DeviceErrorCode::BrowserRefStale, "browser_ref_stale"),
            (
                DeviceErrorCode::BrowserInputTrustUnavailable,
                "browser_input_trust_unavailable",
            ),
            (
                DeviceErrorCode::BrowserEndpointOwnerMismatch,
                "browser_endpoint_owner_mismatch",
            ),
            (
                DeviceErrorCode::BrowserConsentRequired,
                "browser_consent_required",
            ),
            (
                DeviceErrorCode::BrowserConsentRevoked,
                "browser_consent_revoked",
            ),
            (
                DeviceErrorCode::BrowserReconnectExhausted,
                "browser_reconnect_exhausted",
            ),
            (
                DeviceErrorCode::BrowserInputIncomplete,
                "browser_input_incomplete",
            ),
            (
                DeviceErrorCode::BrowserActionUnavailable,
                "browser_action_unavailable",
            ),
            (
                DeviceErrorCode::BrowserOriginOutsideScope,
                "browser_origin_outside_scope",
            ),
            (DeviceErrorCode::BrowserRefused, "browser_refused"),
        ];
        for (code, wire) in cases {
            assert!(code.is_browser_refusal());
            assert_eq!(code.safe_code(), wire);
            assert_eq!(serde_json::to_value(code).unwrap(), serde_json::json!(wire));
        }
        assert!(!DeviceErrorCode::InternalFailure.is_browser_refusal());
    }

    #[test]
    fn browser_commands_map_to_exact_capabilities_and_result_types() {
        let inspect = DeviceCommand::Browser {
            command: BrowserBackendCommand::Bind {
                context_id: "ctx_0123456789abcdef0123456789abcdef".into(),
                process_id: 1,
                window_id: 2,
            },
        };
        assert_eq!(inspect.capability(), DeviceCapability::BrowserInspect);
        assert_eq!(inspect.class(), CapabilityClass::Observe);

        let click_command = BrowserBackendCommand::Click {
            context_id: "ctx_0123456789abcdef0123456789abcdef".into(),
            backend_target_id: "target".into(),
            backend_tab_id: "tab".into(),
            target: BrowserBackendClickTarget::Element {
                backend_element_ref: "p1:1".into(),
            },
            input_route: BrowserInputRoute::DomEvent,
        };
        let click = DeviceCommand::Browser {
            command: click_command.clone(),
        };
        assert_eq!(click.capability(), DeviceCapability::BrowserClick);
        assert_eq!(click.class(), CapabilityClass::Interact);
        assert!(
            DeviceResult::Browser {
                result: BrowserBackendResult::ClickCompleted {
                    effect: BrowserMutationEffect::Unverifiable,
                },
            }
            .matches_command(&click)
        );
        assert!(
            !DeviceResult::Browser {
                result: BrowserBackendResult::TypeCompleted,
            }
            .matches_command(&click)
        );

        assert_eq!(
            DeviceCapability::BrowserUploadFile.class(),
            CapabilityClass::Dangerous
        );
        assert_eq!(
            DeviceCapability::BrowserDownload.class(),
            CapabilityClass::Dangerous
        );
    }

    #[test]
    fn filesystem_results_bind_requested_range_and_cursor() {
        let read = DeviceCommand::ReadFile {
            path: "/workspace/log.txt".into(),
            offset: 8,
            max_bytes: Some(6),
        };
        assert!(
            DeviceResult::FileContents {
                bytes: b"abcdef".to_vec(),
                truncated: true,
                offset: 8,
                next_offset: Some(14),
            }
            .matches_command(&read)
        );
        assert!(
            !DeviceResult::FileContents {
                bytes: b"abcdef".to_vec(),
                truncated: true,
                offset: 0,
                next_offset: Some(6),
            }
            .matches_command(&read)
        );

        let list = DeviceCommand::ListDirectory {
            path: "/workspace".into(),
            after: Some("m.txt".into()),
        };
        let entries = vec![DirectoryEntry {
            name: "z.txt".into(),
            kind: DirectoryEntryKind::File,
        }];
        assert!(
            DeviceResult::DirectoryEntries {
                entries: entries.clone(),
                truncated: false,
                after: Some("m.txt".into()),
                next_cursor: None,
            }
            .matches_command(&list)
        );
        assert!(
            !DeviceResult::DirectoryEntries {
                entries,
                truncated: false,
                after: None,
                next_cursor: None,
            }
            .matches_command(&list)
        );
    }

    #[test]
    fn exact_screenshot_grant_does_not_authorize_type_text() {
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let screenshot = authority
            .issue_for_device_capability("dev", DeviceCapability::Screenshot, 1_000, 30_000)
            .unwrap();
        assert!(matches!(
            ledger.authorize_device_capability_once(
                &screenshot,
                "dev",
                DeviceCapability::ScreenGeometry,
                1_001,
            ),
            Err(ControlError::DeviceCapabilityGrantMismatch { .. })
        ));
        assert!(matches!(
            ledger.authorize_device_capability_once(
                &screenshot,
                "dev",
                DeviceCapability::TypeText,
                1_001,
            ),
            Err(ControlError::CapabilityDenied { .. })
        ));
    }

    #[test]
    fn exact_device_capability_grants_do_not_accept_class_only_tokens() {
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let class_only = authority
            .issue("dev", CapabilityClass::Dangerous, 1_000, 30_000)
            .unwrap();
        assert!(matches!(
            ledger.authorize_device_capability_once(
                &class_only,
                "dev",
                DeviceCapability::ExecuteProcess,
                1_001
            ),
            Err(ControlError::DeviceCapabilityGrantMismatch { .. })
        ));

        let exact = authority
            .issue_for_device_capability("dev", DeviceCapability::ExecuteProcess, 1_000, 30_000)
            .unwrap();
        ledger
            .authorize_device_capability_once(
                &exact,
                "dev",
                DeviceCapability::ExecuteProcess,
                1_001,
            )
            .unwrap();

        let process_for_shell = authority
            .issue_for_device_capability("dev", DeviceCapability::ExecuteProcess, 1_000, 30_000)
            .unwrap();
        assert!(matches!(
            ledger.authorize_device_capability_once(
                &process_for_shell,
                "dev",
                DeviceCapability::Shell,
                1_001,
            ),
            Err(ControlError::DeviceCapabilityGrantMismatch { .. })
        ));
    }

    #[test]
    fn workspace_mutation_exact_grant_rejects_class_only_and_other_dangerous_capability() {
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());

        let class_only = authority
            .issue("dev", CapabilityClass::Dangerous, 1_000, 30_000)
            .unwrap();
        assert!(matches!(
            ledger.authorize_device_capability_once(
                &class_only,
                "dev",
                DeviceCapability::WriteWorkspaceFile,
                1_001,
            ),
            Err(ControlError::DeviceCapabilityGrantMismatch { .. })
        ));

        let shell = authority
            .issue_for_device_capability("dev", DeviceCapability::Shell, 1_000, 30_000)
            .unwrap();
        assert!(matches!(
            ledger.authorize_device_capability_once(
                &shell,
                "dev",
                DeviceCapability::WriteWorkspaceFile,
                1_001,
            ),
            Err(ControlError::DeviceCapabilityGrantMismatch { .. })
        ));

        let exact = authority
            .issue_for_device_capability("dev", DeviceCapability::WriteWorkspaceFile, 1_000, 30_000)
            .unwrap();
        ledger
            .authorize_device_capability_once(
                &exact,
                "dev",
                DeviceCapability::WriteWorkspaceFile,
                1_001,
            )
            .unwrap();
    }

    #[test]
    fn workspace_mutation_debug_redacts_path_and_payload() {
        let command = DeviceCommand::WriteWorkspaceFile {
            path: WorkspaceWritePath::after_contract_validation(
                "/private/workspace/secret.txt".into(),
            ),
            data_base64: WorkspaceWritePayload::after_contract_validation(
                "c2Vuc2l0aXZlLXBheWxvYWQ=".into(),
            ),
            expected_bytes: 17,
            content_sha256: "f".repeat(64),
            precondition: WorkspaceWritePrecondition::ExpectedAbsent,
        };
        let debug = format!("{command:?}");
        assert!(!debug.contains("/private/workspace/secret.txt"));
        assert!(!debug.contains("c2Vuc2l0aXZlLXBheWxvYWQ="));
        assert!(debug.contains("WorkspaceWritePath([redacted])"));
        assert!(debug.contains("WorkspaceWritePayload([redacted])"));
    }

    #[test]
    fn workspace_mutation_result_binds_bytes_hash_and_create_mode() {
        let command = DeviceCommand::WriteWorkspaceFile {
            path: WorkspaceWritePath::after_contract_validation("/workspace/note.txt".into()),
            data_base64: WorkspaceWritePayload::after_contract_validation("bmV3".into()),
            expected_bytes: 3,
            content_sha256: "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437"
                .into(),
            precondition: WorkspaceWritePrecondition::ExpectedAbsent,
        };
        assert!(
            DeviceResult::WorkspaceFileWritten {
                bytes_written: 3,
                content_sha256: "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437"
                    .into(),
                created: true,
            }
            .matches_command(&command)
        );
        assert!(
            !DeviceResult::WorkspaceFileWritten {
                bytes_written: 3,
                content_sha256: "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437"
                    .into(),
                created: false,
            }
            .matches_command(&command)
        );
        assert!(
            !DeviceResult::WorkspaceFileWritten {
                bytes_written: 2,
                content_sha256: "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437"
                    .into(),
                created: true,
            }
            .matches_command(&command)
        );
    }

    #[test]
    fn expired_and_revoked_grants_fail_closed() {
        let (_registry, _identity, device_id) = enrolled();
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let expired = authority
            .issue(&device_id, CapabilityClass::Observe, 10, 5)
            .unwrap();
        assert_eq!(
            ledger.authorize_once(&expired, &device_id, CapabilityClass::Observe, 15),
            Err(ControlError::GrantExpired)
        );

        let revoked = authority
            .issue(&device_id, CapabilityClass::Observe, 20, 10_000)
            .unwrap();
        ledger.revoke(&revoked.payload.grant_id);
        assert_eq!(
            ledger.authorize_once(&revoked, &device_id, CapabilityClass::Observe, 21),
            Err(ControlError::GrantRevoked)
        );
    }

    #[test]
    fn reconnect_does_not_transfer_an_in_flight_lease() {
        let (mut registry, _identity, device_id) = enrolled();
        let first = registry.connect(&device_id, capabilities(1)).unwrap();
        let mut leases = LeaseManager::default();
        leases
            .acquire(&device_id, "op-1", first.generation, 1_000, 10_000)
            .unwrap();

        let second = registry.connect(&device_id, capabilities(1)).unwrap();
        assert!(second.generation > first.generation);
        assert!(matches!(
            leases.acquire(&device_id, "op-2", second.generation, 1_001, 10_000),
            Err(ControlError::LeaseConflict { owner_generation, .. }) if owner_generation == first.generation
        ));
        assert_eq!(
            leases.release(&device_id, "op-1", second.generation),
            Err(ControlError::LeaseOwnershipMismatch)
        );

        leases
            .acquire(&device_id, "op-2", second.generation, 11_001, 10_000)
            .unwrap();
    }

    #[test]
    fn older_control_and_capability_schemas_fail_closed_during_rolling_upgrade() {
        let (mut registry, _identity, device_id) = enrolled();
        let old_capability_schema = CAPABILITY_SCHEMA_VERSION - 1;
        let mut old_capabilities = capabilities(8);
        old_capabilities.capability_schema_version = old_capability_schema;
        assert_eq!(
            registry.connect(&device_id, old_capabilities),
            Err(ControlError::UnsupportedCapabilitySchema {
                got: old_capability_schema
            })
        );

        let session = registry.connect(&device_id, capabilities(9)).unwrap();
        let old_control_schema = CONTROL_SCHEMA_VERSION - 1;
        let old_command = CommandEnvelope {
            schema_version: old_control_schema,
            device_id,
            device_generation: session.generation,
            capability_revision: session.capabilities.revision,
            operation_id: "op-old-schema".into(),
            command: DeviceCommand::ListApplications,
        };
        assert_eq!(
            validate_command_session(&old_command, &session),
            Err(ControlError::UnsupportedControlSchema {
                got: old_control_schema
            })
        );
    }

    #[test]
    fn stale_generation_and_capability_revision_are_rejected() {
        let (mut registry, _identity, device_id) = enrolled();
        let first = registry.connect(&device_id, capabilities(9)).unwrap();
        let second = registry.connect(&device_id, capabilities(10)).unwrap();

        let stale_generation = CommandEnvelope {
            schema_version: CONTROL_SCHEMA_VERSION,
            device_id: device_id.clone(),
            device_generation: first.generation,
            capability_revision: second.capabilities.revision,
            operation_id: "op-stale-generation".into(),
            command: DeviceCommand::ListApplications,
        };
        assert!(matches!(
            validate_command_session(&stale_generation, &second),
            Err(ControlError::StaleDeviceGeneration { .. })
        ));

        let stale_revision = CommandEnvelope {
            device_generation: second.generation,
            capability_revision: 9,
            operation_id: "op-stale-revision".into(),
            ..stale_generation
        };
        assert!(matches!(
            validate_command_session(&stale_revision, &second),
            Err(ControlError::StaleCapabilityRevision { .. })
        ));
    }

    #[test]
    fn contextual_observation_results_match_their_contextual_commands() {
        let context_id = "ctx_0123456789abcdef0123456789abcdef".to_owned();
        assert!(
            DeviceResult::Screenshot {
                data_base64: "AA==".into(),
                mime_type: "image/png".into(),
                width_pixels: 1,
                height_pixels: 1,
            }
            .matches_command(&DeviceCommand::ScreenshotContextual {
                context_id: context_id.clone(),
            })
        );
        assert!(
            DeviceResult::WindowSnapshot {
                snapshot_ref: "s".into(),
                process_id: 1,
                window_id: 2,
                elements: vec![],
                elements_complete: true,
                screenshot: None,
            }
            .matches_command(&DeviceCommand::InspectWindowContextual {
                context_id: context_id.clone(),
                process_id: 1,
                window_id: 2,
                query: None,
                max_elements: 1,
                max_depth: 1,
                include_screenshot: false,
            })
        );
        assert!(
            DeviceResult::UiStateVerification {
                status: VerificationStatus::Satisfied,
                stable: true,
                samples: 1,
                predicates: vec![],
                screenshot: None,
            }
            .matches_command(&DeviceCommand::VerifyUiStateContextual {
                context_id,
                process_id: 1,
                window_id: 2,
                predicates: vec![],
                timeout_ms: 0,
                stable_samples: 1,
                include_screenshot: false,
            })
        );
    }

    #[test]
    fn desktop_parity_results_match_only_their_exact_new_commands() {
        let context_id = "ctx_0123456789abcdef0123456789abcdef".to_owned();
        assert!(
            DeviceResult::UiValueSet.matches_command(&DeviceCommand::SetUiValue {
                context_id: context_id.clone(),
                process_id: 1,
                window_id: 2,
                element_ref: "ref_0123456789abcdef0123456789abcdef".into(),
                value: "x".into(),
            })
        );
        assert!(
            DeviceResult::RegionCaptured {
                image: UiImage {
                    data_base64: "/9j/2Q==".into(),
                    mime_type: "image/jpeg".into(),
                    width_pixels: 1,
                    height_pixels: 1,
                },
            }
            .matches_command(&DeviceCommand::CaptureRegion {
                context_id: Some(context_id.clone()),
                process_id: 1,
                window_id: 2,
                bounds: UiRect {
                    x: 0,
                    y: 0,
                    width: 1,
                    height: 1,
                },
            })
        );
        assert!(DeviceResult::InteractionScopeExpanded.matches_command(
            &DeviceCommand::ExpandInteractionScope {
                context_id,
                reason: "test".into(),
            }
        ));
        assert!(!DeviceResult::InteractionScopeExpanded.matches_command(
            &DeviceCommand::SetUiValue {
                context_id: "ctx_0123456789abcdef0123456789abcdef".into(),
                process_id: 1,
                window_id: 2,
                element_ref: "ref_0123456789abcdef0123456789abcdef".into(),
                value: "x".into(),
            }
        ));
    }

    #[test]
    fn typed_results_must_match_the_command_envelope() {
        let command = CommandEnvelope {
            schema_version: CONTROL_SCHEMA_VERSION,
            device_id: "dev-test".into(),
            device_generation: 3,
            capability_revision: 9,
            operation_id: "op-test".into(),
            command: DeviceCommand::ListApplications,
        };
        let result = CommandResultEnvelope {
            schema_version: CONTROL_SCHEMA_VERSION,
            device_id: command.device_id.clone(),
            device_generation: command.device_generation,
            capability_revision: command.capability_revision,
            operation_id: command.operation_id.clone(),
            result: DeviceResult::Applications { count: 7 },
        };
        validate_command_result(&command, &result).unwrap();

        let mismatched = CommandResultEnvelope {
            result: DeviceResult::PointerClickCompleted,
            ..result
        };
        assert_eq!(
            validate_command_result(&command, &mismatched),
            Err(ControlError::ResultTypeMismatch)
        );
    }

    #[test]
    fn registry_snapshot_round_trip_preserves_generation_capabilities_and_revocation() {
        let (mut registry, _identity, device_id) = enrolled();
        registry.connect(&device_id, capabilities(5)).unwrap();
        let other = DeviceIdentity::generate();
        let challenge = DeviceRegistry::enrollment_challenge();
        let proof = other.enrollment_proof(&challenge);
        let other_id = registry
            .enroll(&other.public_key(), &challenge, &proof)
            .unwrap();
        registry.revoke_device(&other_id);
        let restored = DeviceRegistry::from_snapshot(registry.snapshot()).unwrap();
        assert_eq!(restored.current_session(&device_id).unwrap().generation, 1);
        assert_eq!(
            restored
                .current_session(&device_id)
                .unwrap()
                .capabilities
                .revision,
            5
        );
        assert_eq!(
            restored.verify_device_signature(&other_id, b"x", &other.sign_message(b"x")),
            Err(ControlError::DeviceRevoked)
        );
    }

    #[test]
    fn persisted_registry_migrates_v0_2_and_post_release_snapshots_without_widening() {
        let (mut registry, _identity, device_id) = enrolled();
        registry.connect(&device_id, capabilities(5)).unwrap();
        let current = registry.snapshot();

        for (legacy_schema, legacy_capability_schema) in [
            (2, 2),
            (3, 3),
            (4, 4),
            (5, 4),
            (6, 4),
            (7, 5),
            (8, 6),
            (8, 7),
        ] {
            let mut legacy = current.clone();
            legacy.schema_version = legacy_schema;
            legacy.devices[0]
                .capabilities
                .as_mut()
                .unwrap()
                .capability_schema_version = legacy_capability_schema;

            let restored = DeviceRegistry::from_persisted_snapshot(legacy).unwrap();
            let migrated = restored.snapshot();
            assert_eq!(
                migrated.schema_version,
                DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION
            );
            assert_eq!(migrated.devices[0].device_id, current.devices[0].device_id);
            assert_eq!(
                migrated.devices[0].verifying_key,
                current.devices[0].verifying_key
            );
            assert_eq!(
                migrated.devices[0].generation,
                current.devices[0].generation
            );
            assert_eq!(migrated.devices[0].capabilities, None);
        }

        let mut mismatched = current.clone();
        mismatched.schema_version = 2;
        assert_eq!(
            DeviceRegistry::from_persisted_snapshot(mismatched).unwrap_err(),
            ControlError::InvalidRegistrySnapshot
        );

        let mut unsupported = current;
        unsupported.schema_version = 1;
        unsupported.devices[0]
            .capabilities
            .as_mut()
            .unwrap()
            .capability_schema_version = 1;
        assert_eq!(
            DeviceRegistry::from_persisted_snapshot(unsupported).unwrap_err(),
            ControlError::UnsupportedControlSchema { got: 1 }
        );
    }

    #[test]
    fn grant_ledger_snapshot_preserves_consumed_and_revoked_replay_state() {
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let consumed = authority
            .issue("dev", CapabilityClass::Observe, 10, 100)
            .unwrap();
        ledger
            .authorize_once(&consumed, "dev", CapabilityClass::Observe, 11)
            .unwrap();
        let revoked = authority
            .issue("dev", CapabilityClass::Observe, 10, 100)
            .unwrap();
        ledger.revoke(&revoked.payload.grant_id);
        let mut restored = GrantLedger::from_snapshot(ledger.snapshot()).unwrap();
        assert_eq!(
            restored.authorize_once(&consumed, "dev", CapabilityClass::Observe, 12),
            Err(ControlError::GrantReplay)
        );
        assert_eq!(
            restored.authorize_once(&revoked, "dev", CapabilityClass::Observe, 12),
            Err(ControlError::GrantRevoked)
        );
    }

    #[test]
    fn persisted_grant_ledger_migrates_v0_2_and_post_release_replay_state() {
        let authority = GrantAuthority::generate();
        let mut ledger = GrantLedger::new(authority.verifier());
        let consumed = authority
            .issue("dev", CapabilityClass::Observe, 10, 100)
            .unwrap();
        ledger
            .authorize_once(&consumed, "dev", CapabilityClass::Observe, 11)
            .unwrap();
        let revoked = authority
            .issue("dev", CapabilityClass::Observe, 10, 100)
            .unwrap();
        ledger.revoke(&revoked.payload.grant_id);
        let current = ledger.snapshot();

        for legacy_schema in [2, 3, 4, 5, 6] {
            let mut legacy = current.clone();
            legacy.schema_version = legacy_schema;
            let mut restored = GrantLedger::from_persisted_snapshot(legacy).unwrap();
            assert_eq!(
                restored.snapshot().schema_version,
                GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION
            );
            assert_eq!(
                restored.authorize_once(&consumed, "dev", CapabilityClass::Observe, 12),
                Err(ControlError::GrantReplay)
            );
            assert_eq!(
                restored.authorize_once(&revoked, "dev", CapabilityClass::Observe, 12),
                Err(ControlError::GrantRevoked)
            );
        }

        let mut unsupported = current;
        unsupported.schema_version = 1;
        assert_eq!(
            GrantLedger::from_persisted_snapshot(unsupported).unwrap_err(),
            ControlError::UnsupportedControlSchema { got: 1 }
        );
    }

    #[test]
    fn audit_evidence_has_no_raw_command_or_result_fields() {
        let mut log = AuditLog::default();
        log.record(AuditEvidence {
            event_id: String::new(),
            occurred_at_ms: 1,
            device_id: "dev-test".into(),
            device_generation: 2,
            grant_id: Some("grant-test".into()),
            operation_id: Some("op-test".into()),
            capability: Some(CapabilityClass::Observe),
            outcome: PolicyOutcome::Allowed,
            reason: AuditReason::GrantValidBackendCompleted,
        });
        let value = serde_json::to_value(&log.events()[0]).unwrap();
        assert!(value.get("arguments").is_none());
        assert!(value.get("result").is_none());
        assert!(value.get("screenshot").is_none());
    }
}

#[cfg(test)]
mod storage_capacity_contract_tests {
    use super::*;

    #[test]
    fn storage_capacity_is_typed_read_only_and_results_are_bound() {
        let command = DeviceCommand::StorageCapacity;
        assert_eq!(command.class(), CapabilityClass::Observe);
        assert!(command.is_read_only());
        assert!(command.capability().is_recovery_evidence_read_only());
        let result = DeviceResult::StorageCapacity {
            state_available_bytes: Some(0),
            temp_available_bytes: None,
        };
        assert!(result.matches_command(&command));
        assert!(!result.matches_command(&DeviceCommand::ScreenGeometry));
        assert!(
            !DeviceResult::ScreenGeometry {
                width_points: 1,
                height_points: 1,
                scale_factor_milli: 1000
            }
            .matches_command(&command)
        );
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({
                "type": "storage_capacity", "state_available_bytes": 0, "temp_available_bytes": null
            })
        );
    }
}
