//! Ephemeral V2 workflow state for stateful Computer Use backends.
//!
//! An interaction context is deliberately separate from transport sessions,
//! execution ownership, capability grants, and the durable safety ledger. It
//! binds backend workflow state to one authenticated principal, stable device,
//! Agent generation, and capability revision. Generation/revision drift fails
//! closed and must never resurrect a backend session or scoped handle.

use crate::v2_m0_trust::AuthenticatedClientPrincipal;
use rand::{RngCore, rngs::OsRng};
use std::collections::HashMap;
use std::fmt;

pub const DEFAULT_MAX_CONTEXTS_PER_OWNER: usize = 8;
pub const DEFAULT_CONTEXT_IDLE_TIMEOUT_MS: u64 = 15 * 60 * 1000;
pub const DEFAULT_CONTEXT_MAX_LIFETIME_MS: u64 = 2 * 60 * 60 * 1000;
pub const DEFAULT_MAX_REFS_PER_CONTEXT: usize = 2_048;
pub const MAX_BACKEND_REF_BYTES: usize = 4 * 1024;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct InteractionContextId(String);

impl InteractionContextId {
    pub fn parse(value: &str) -> Result<Self, InteractionContextError> {
        const PREFIX: &str = "ctx_";
        const RANDOM_HEX_LEN: usize = 32;
        let Some(hex) = value.strip_prefix(PREFIX) else {
            return Err(InteractionContextError::InvalidIdentifier);
        };
        if hex.len() != RANDOM_HEX_LEN
            || !hex
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(InteractionContextError::InvalidIdentifier);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for InteractionContextId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InteractionContextId([redacted])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionScope {
    WindowScoped,
    DesktopScoped,
}

#[derive(Clone, PartialEq, Eq)]
pub struct InteractionContextBinding {
    pub id: InteractionContextId,
    pub issuer: String,
    pub subject: String,
    pub device_id: String,
    pub device_generation: u64,
    pub capability_revision: u64,
    pub scope: InteractionScope,
    pub created_at_ms: u64,
    pub last_used_at_ms: u64,
}

impl fmt::Debug for InteractionContextBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InteractionContextBinding")
            .field("id", &self.id)
            .field("principal", &"[redacted]")
            .field("device_id", &self.device_id)
            .field("device_generation", &self.device_generation)
            .field("capability_revision", &self.capability_revision)
            .field("scope", &self.scope)
            .field("created_at_ms", &self.created_at_ms)
            .field("last_used_at_ms", &self.last_used_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InteractionContextLimits {
    pub max_contexts_per_owner: usize,
    pub idle_timeout_ms: u64,
    pub max_lifetime_ms: u64,
}

impl Default for InteractionContextLimits {
    fn default() -> Self {
        Self {
            max_contexts_per_owner: DEFAULT_MAX_CONTEXTS_PER_OWNER,
            idle_timeout_ms: DEFAULT_CONTEXT_IDLE_TIMEOUT_MS,
            max_lifetime_ms: DEFAULT_CONTEXT_MAX_LIFETIME_MS,
        }
    }
}

impl InteractionContextLimits {
    pub fn validate(self) -> Result<Self, InteractionContextError> {
        if self.max_contexts_per_owner == 0
            || self.idle_timeout_ms == 0
            || self.max_lifetime_ms == 0
            || self.idle_timeout_ms > self.max_lifetime_ms
        {
            return Err(InteractionContextError::InvalidLimits);
        }
        Ok(self)
    }
}

pub struct InteractionContextManager {
    limits: InteractionContextLimits,
    contexts: HashMap<String, InteractionContextBinding>,
}

impl InteractionContextManager {
    pub fn new(limits: InteractionContextLimits) -> Result<Self, InteractionContextError> {
        Ok(Self {
            limits: limits.validate()?,
            contexts: HashMap::new(),
        })
    }

    pub fn open(
        &mut self,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
        device_generation: u64,
        capability_revision: u64,
        now_ms: u64,
    ) -> Result<InteractionContextBinding, InteractionContextError> {
        if principal.issuer.trim().is_empty()
            || principal.subject.trim().is_empty()
            || device_id.trim().is_empty()
            || device_generation == 0
            || capability_revision == 0
        {
            return Err(InteractionContextError::InvalidBinding);
        }
        self.prune(now_ms);
        let owner_count = self
            .contexts
            .values()
            .filter(|context| {
                context.issuer == principal.issuer
                    && context.subject == principal.subject
                    && context.device_id == device_id
            })
            .count();
        if owner_count >= self.limits.max_contexts_per_owner {
            return Err(InteractionContextError::ContextLimitExceeded);
        }

        for _ in 0..4 {
            let id = random_id("ctx_");
            if self.contexts.contains_key(&id) {
                continue;
            }
            let context = InteractionContextBinding {
                id: InteractionContextId(id.clone()),
                issuer: principal.issuer.clone(),
                subject: principal.subject.clone(),
                device_id: device_id.to_owned(),
                device_generation,
                capability_revision,
                scope: InteractionScope::WindowScoped,
                created_at_ms: now_ms,
                last_used_at_ms: now_ms,
            };
            self.contexts.insert(id, context.clone());
            return Ok(context);
        }
        Err(InteractionContextError::IdentifierCollision)
    }

    /// Check without deleting or touching state at the inbox boundary.
    pub fn validate(
        &self,
        id: &InteractionContextId,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
        device_generation: u64,
        capability_revision: u64,
        now_ms: u64,
    ) -> Result<&InteractionContextBinding, InteractionContextError> {
        let context = self
            .contexts
            .get(id.as_str())
            .ok_or(InteractionContextError::UnknownContext)?;
        if is_expired(context, self.limits, now_ms) {
            return Err(InteractionContextError::Expired);
        }
        if context.issuer != principal.issuer || context.subject != principal.subject {
            return Err(InteractionContextError::PrincipalMismatch);
        }
        if context.device_id != device_id {
            return Err(InteractionContextError::DeviceMismatch);
        }
        if context.device_generation != device_generation {
            return Err(InteractionContextError::GenerationMismatch);
        }
        if context.capability_revision != capability_revision {
            return Err(InteractionContextError::CapabilityRevisionMismatch);
        }
        Ok(context)
    }

    pub fn validate_and_touch(
        &mut self,
        id: &InteractionContextId,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
        device_generation: u64,
        capability_revision: u64,
        now_ms: u64,
    ) -> Result<InteractionContextBinding, InteractionContextError> {
        if let Err(error) = self.validate(
            id,
            principal,
            device_id,
            device_generation,
            capability_revision,
            now_ms,
        ) {
            if matches!(
                error,
                InteractionContextError::Expired
                    | InteractionContextError::GenerationMismatch
                    | InteractionContextError::CapabilityRevisionMismatch
            ) {
                self.contexts.remove(id.as_str());
            }
            return Err(error);
        }
        let context = self
            .contexts
            .get_mut(id.as_str())
            .expect("validated context remains present");
        context.last_used_at_ms = now_ms;
        Ok(context.clone())
    }

    /// Monotonic scope expansion after the caller has separately passed the
    /// CUMG authorization/approval boundary for desktop-scoped execution.
    pub fn expand_to_desktop_after_authorization(
        &mut self,
        id: &InteractionContextId,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
        device_generation: u64,
        capability_revision: u64,
        now_ms: u64,
    ) -> Result<InteractionContextBinding, InteractionContextError> {
        let validated = self.validate_and_touch(
            id,
            principal,
            device_id,
            device_generation,
            capability_revision,
            now_ms,
        )?;
        let context = self
            .contexts
            .get_mut(validated.id.as_str())
            .expect("validated context remains present");
        context.scope = InteractionScope::DesktopScoped;
        Ok(context.clone())
    }

    pub fn close(
        &mut self,
        id: &InteractionContextId,
        principal: &AuthenticatedClientPrincipal,
        device_id: &str,
    ) -> Result<(), InteractionContextError> {
        let Some(context) = self.contexts.get(id.as_str()) else {
            return Err(InteractionContextError::UnknownContext);
        };
        if context.issuer != principal.issuer || context.subject != principal.subject {
            return Err(InteractionContextError::PrincipalMismatch);
        }
        if context.device_id != device_id {
            return Err(InteractionContextError::DeviceMismatch);
        }
        self.contexts.remove(id.as_str());
        Ok(())
    }

    pub fn invalidate_device_generation(
        &mut self,
        device_id: &str,
        current_generation: u64,
    ) -> Vec<InteractionContextId> {
        let removed: Vec<_> = self
            .contexts
            .iter()
            .filter(|(_, context)| {
                context.device_id == device_id && context.device_generation != current_generation
            })
            .map(|(id, _)| InteractionContextId(id.clone()))
            .collect();
        self.contexts.retain(|_, context| {
            context.device_id != device_id || context.device_generation == current_generation
        });
        removed
    }

    pub fn invalidate_capability_revision(
        &mut self,
        device_id: &str,
        current_revision: u64,
    ) -> Vec<InteractionContextId> {
        let removed: Vec<_> = self
            .contexts
            .iter()
            .filter(|(_, context)| {
                context.device_id == device_id && context.capability_revision != current_revision
            })
            .map(|(id, _)| InteractionContextId(id.clone()))
            .collect();
        self.contexts.retain(|_, context| {
            context.device_id != device_id || context.capability_revision == current_revision
        });
        removed
    }

    pub fn prune(&mut self, now_ms: u64) -> Vec<InteractionContextId> {
        let limits = self.limits;
        let expired: Vec<_> = self
            .contexts
            .iter()
            .filter(|(_, context)| is_expired(context, limits, now_ms))
            .map(|(id, _)| InteractionContextId(id.clone()))
            .collect();
        for id in &expired {
            self.contexts.remove(id.as_str());
        }
        expired
    }

    pub fn len(&self) -> usize {
        self.contexts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.contexts.is_empty()
    }
}

fn is_expired(
    context: &InteractionContextBinding,
    limits: InteractionContextLimits,
    now_ms: u64,
) -> bool {
    now_ms.saturating_sub(context.created_at_ms) > limits.max_lifetime_ms
        || now_ms.saturating_sub(context.last_used_at_ms) > limits.idle_timeout_ms
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopedRefKind {
    Snapshot,
    Element,
    BrowserTarget,
    BrowserTab,
    BrowserElement,
    UploadFile,
    DownloadFile,
}

#[derive(Clone)]
struct ScopedBackendRef {
    public_ref: String,
    context_id: String,
    device_id: String,
    device_generation: u64,
    capability_revision: u64,
    kind: ScopedRefKind,
    window_target: Option<(u32, u64)>,
    backend_ref: String,
}

impl fmt::Debug for ScopedBackendRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedBackendRef")
            .field("public_ref", &"[redacted]")
            .field("context_id", &"[redacted]")
            .field("device_id", &self.device_id)
            .field("device_generation", &self.device_generation)
            .field("capability_revision", &self.capability_revision)
            .field("kind", &self.kind)
            .field("backend_ref", &"[redacted]")
            .finish()
    }
}

pub struct ScopedBackendRefRegistry {
    max_refs_per_context: usize,
    refs: HashMap<String, ScopedBackendRef>,
}

impl ScopedBackendRefRegistry {
    pub fn new(max_refs_per_context: usize) -> Result<Self, ScopedRefError> {
        if max_refs_per_context == 0 {
            return Err(ScopedRefError::InvalidLimit);
        }
        Ok(Self {
            max_refs_per_context,
            refs: HashMap::new(),
        })
    }

    pub fn mint(
        &mut self,
        context: &InteractionContextBinding,
        kind: ScopedRefKind,
        backend_ref: &str,
    ) -> Result<String, ScopedRefError> {
        Ok(self.mint_many(context, &[(kind, backend_ref)])?.remove(0))
    }

    /// Unbound carrier refs (browser staging, etc.) never grant native UI
    /// authority. Native snapshots/elements must use the exact-window path.
    pub fn mint_many(
        &mut self,
        context: &InteractionContextBinding,
        requested: &[(ScopedRefKind, &str)],
    ) -> Result<Vec<String>, ScopedRefError> {
        self.mint_batch(context, None, requested, &[])
    }

    /// All-or-nothing window snapshot allocation and retirement. A previous
    /// compact baseline may belong to another window of the SAME context;
    /// the retirement list is internal, never supplied by the caller.
    pub fn mint_window_batch(
        &mut self,
        context: &InteractionContextBinding,
        target: (u32, u64),
        requested: &[(ScopedRefKind, &str)],
        retired: &[String],
    ) -> Result<Vec<String>, ScopedRefError> {
        if target.0 == 0 || target.1 == 0 || context.scope != InteractionScope::WindowScoped {
            return Err(ScopedRefError::WindowTargetMismatch);
        }
        self.mint_batch(context, Some(target), requested, retired)
    }

    fn mint_batch(
        &mut self,
        context: &InteractionContextBinding,
        target: Option<(u32, u64)>,
        requested: &[(ScopedRefKind, &str)],
        retired: &[String],
    ) -> Result<Vec<String>, ScopedRefError> {
        if requested.iter().any(|(kind, _)| {
            matches!(kind, ScopedRefKind::Snapshot | ScopedRefKind::Element) != target.is_some()
        }) {
            return Err(ScopedRefError::WindowTargetMismatch);
        }
        let mut retiring = std::collections::HashSet::new();
        for id in retired {
            if let Some(reference) = self.refs.get(id) {
                if !matches!(
                    reference.kind,
                    ScopedRefKind::Snapshot | ScopedRefKind::Element
                ) {
                    return Err(ScopedRefError::KindMismatch);
                }
                self.resolve_bound(id, context, reference.kind, reference.window_target)?;
                retiring.insert(id.as_str());
            }
        }
        if requested
            .iter()
            .any(|(_, raw)| raw.is_empty() || raw.len() > MAX_BACKEND_REF_BYTES)
        {
            return Err(ScopedRefError::InvalidBackendRef);
        }
        let count = self
            .refs
            .values()
            .filter(|reference| reference.context_id == context.id.as_str())
            .count();
        if requested.len()
            > self
                .max_refs_per_context
                .saturating_sub(count.saturating_sub(retiring.len()))
        {
            return Err(ScopedRefError::RefLimitExceeded);
        }
        let mut pending = HashMap::with_capacity(requested.len());
        let mut public_refs = Vec::with_capacity(requested.len());
        for &(kind, backend_ref) in requested {
            let public_ref = (0..4)
                .map(|_| random_id("ref_"))
                .find(|id| !self.refs.contains_key(id) && !pending.contains_key(id))
                .ok_or(ScopedRefError::IdentifierCollision)?;
            pending.insert(
                public_ref.clone(),
                ScopedBackendRef {
                    public_ref: public_ref.clone(),
                    context_id: context.id.as_str().to_owned(),
                    device_id: context.device_id.clone(),
                    device_generation: context.device_generation,
                    capability_revision: context.capability_revision,
                    kind,
                    window_target: target,
                    backend_ref: backend_ref.to_owned(),
                },
            );
            public_refs.push(public_ref);
        }
        for id in retiring {
            self.refs.remove(id);
        }
        self.refs.extend(pending);
        Ok(public_refs)
    }

    pub fn resolve_many(
        &self,
        public_refs: &[String],
        context: &InteractionContextBinding,
        expected_kind: ScopedRefKind,
    ) -> Result<Vec<String>, ScopedRefError> {
        public_refs
            .iter()
            .map(|id| self.resolve(id, context, expected_kind).map(str::to_owned))
            .collect()
    }

    pub fn consume_many(
        &mut self,
        public_refs: &[String],
        context: &InteractionContextBinding,
        expected_kind: ScopedRefKind,
    ) -> Result<Vec<String>, ScopedRefError> {
        let backend_refs = self.resolve_many(public_refs, context, expected_kind)?;
        self.discard_resolved_refs(public_refs);
        Ok(backend_refs)
    }

    /// Used only under the same interaction guard after successful
    /// resolve_many and inbox insertion. No additional fallible work.
    pub(crate) fn discard_resolved_refs(&mut self, public_refs: &[String]) {
        for public_ref in public_refs {
            self.refs.remove(public_ref);
        }
    }

    pub fn resolve(
        &self,
        public_ref: &str,
        context: &InteractionContextBinding,
        expected_kind: ScopedRefKind,
    ) -> Result<&str, ScopedRefError> {
        self.resolve_bound(public_ref, context, expected_kind, None)
    }

    pub fn resolve_window(
        &self,
        public_ref: &str,
        context: &InteractionContextBinding,
        expected_kind: ScopedRefKind,
        target: (u32, u64),
    ) -> Result<&str, ScopedRefError> {
        if !matches!(
            expected_kind,
            ScopedRefKind::Snapshot | ScopedRefKind::Element
        ) || context.scope != InteractionScope::WindowScoped
        {
            return Err(ScopedRefError::WindowTargetMismatch);
        }
        self.resolve_bound(public_ref, context, expected_kind, Some(target))
    }

    /// This registry belongs to one northbound device service. A device
    /// mutation may affect windows owned by other contexts; carrier refs
    /// do not convey UI observation authority and must remain untouched.
    pub(crate) fn retire_native_observations(&mut self) {
        self.refs
            .retain(|_, reference| reference.window_target.is_none());
    }

    /// Scope expansion retires all native refs, not just a compact baseline.
    pub fn invalidate_window_refs(&mut self, context_id: &InteractionContextId) {
        self.refs.retain(|_, reference| {
            reference.context_id != context_id.as_str() || reference.window_target.is_none()
        });
    }

    fn resolve_bound(
        &self,
        public_ref: &str,
        context: &InteractionContextBinding,
        expected_kind: ScopedRefKind,
        target: Option<(u32, u64)>,
    ) -> Result<&str, ScopedRefError> {
        let reference = self
            .refs
            .get(public_ref)
            .ok_or(ScopedRefError::UnknownRef)?;
        if reference.public_ref != public_ref
            || reference.context_id != context.id.as_str()
            || reference.device_id != context.device_id
        {
            return Err(ScopedRefError::ContextMismatch);
        }
        if reference.device_generation != context.device_generation {
            return Err(ScopedRefError::GenerationMismatch);
        }
        if reference.capability_revision != context.capability_revision {
            return Err(ScopedRefError::CapabilityRevisionMismatch);
        }
        if reference.kind != expected_kind {
            return Err(ScopedRefError::KindMismatch);
        }
        if reference.window_target != target {
            return Err(ScopedRefError::WindowTargetMismatch);
        }
        Ok(reference.backend_ref.as_str())
    }

    pub fn invalidate_context(&mut self, context_id: &InteractionContextId) {
        self.refs
            .retain(|_, reference| reference.context_id != context_id.as_str());
    }

    pub fn invalidate_device_generation(&mut self, device_id: &str, current_generation: u64) {
        self.refs.retain(|_, reference| {
            reference.device_id != device_id || reference.device_generation == current_generation
        });
    }

    pub fn invalidate_capability_revision(&mut self, device_id: &str, current_revision: u64) {
        self.refs.retain(|_, reference| {
            reference.device_id != device_id || reference.capability_revision == current_revision
        });
    }

    pub fn len(&self) -> usize {
        self.refs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.refs.is_empty()
    }
}

fn random_id(prefix: &str) -> String {
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    let mut output = String::with_capacity(prefix.len() + random.len() * 2);
    output.push_str(prefix);
    for byte in random {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionContextError {
    InvalidLimits,
    InvalidBinding,
    InvalidIdentifier,
    ContextLimitExceeded,
    IdentifierCollision,
    UnknownContext,
    Expired,
    PrincipalMismatch,
    DeviceMismatch,
    GenerationMismatch,
    CapabilityRevisionMismatch,
}

impl fmt::Display for InteractionContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for InteractionContextError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedRefError {
    InvalidLimit,
    InvalidBackendRef,
    RefLimitExceeded,
    IdentifierCollision,
    UnknownRef,
    ContextMismatch,
    GenerationMismatch,
    CapabilityRevisionMismatch,
    KindMismatch,
    WindowTargetMismatch,
}

impl fmt::Display for ScopedRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ScopedRefError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(subject: &str) -> AuthenticatedClientPrincipal {
        AuthenticatedClientPrincipal {
            issuer: "https://issuer.example".into(),
            subject: subject.into(),
        }
    }

    fn manager() -> InteractionContextManager {
        InteractionContextManager::new(InteractionContextLimits {
            max_contexts_per_owner: 2,
            idle_timeout_ms: 100,
            max_lifetime_ms: 1_000,
        })
        .unwrap()
    }

    #[test]
    fn native_refs_require_exact_window_and_scope_without_affecting_carriers() {
        let mut contexts = manager();
        let owner = principal("alice");
        let binding = contexts.open(&owner, "device", 1, 2, 0).unwrap();
        let mut refs = ScopedBackendRefRegistry::new(8).unwrap();
        assert_eq!(
            refs.mint(&binding, ScopedRefKind::Element, "native"),
            Err(ScopedRefError::WindowTargetMismatch)
        );
        assert_eq!(
            refs.mint_window_batch(&binding, (0, 3), &[(ScopedRefKind::Element, "native")], &[]),
            Err(ScopedRefError::WindowTargetMismatch)
        );
        assert_eq!(
            refs.mint_window_batch(
                &binding,
                (2, 3),
                &[(ScopedRefKind::UploadFile, "file")],
                &[]
            ),
            Err(ScopedRefError::WindowTargetMismatch)
        );
        let window = refs
            .mint_window_batch(
                &binding,
                (2, 3),
                &[
                    (ScopedRefKind::Snapshot, "snapshot"),
                    (ScopedRefKind::Element, "native"),
                ],
                &[],
            )
            .unwrap();
        let carrier = refs
            .mint(&binding, ScopedRefKind::UploadFile, "file")
            .unwrap();
        assert_eq!(
            refs.resolve_window(&window[1], &binding, ScopedRefKind::Element, (2, 3)),
            Ok("native")
        );
        for wrong in [(3, 3), (2, 4), (0, 3)] {
            assert_eq!(
                refs.resolve_window(&window[1], &binding, ScopedRefKind::Element, wrong),
                Err(ScopedRefError::WindowTargetMismatch)
            );
        }
        assert_eq!(
            refs.resolve(&window[1], &binding, ScopedRefKind::Element),
            Err(ScopedRefError::WindowTargetMismatch)
        );
        assert!(
            refs.consume_many(&[window[1].clone()], &binding, ScopedRefKind::Element)
                .is_err()
        );
        let mut desktop = binding.clone();
        desktop.scope = InteractionScope::DesktopScoped;
        assert!(
            refs.resolve_window(&window[1], &desktop, ScopedRefKind::Element, (2, 3))
                .is_err()
        );
        assert!(
            refs.mint_window_batch(&desktop, (2, 3), &[(ScopedRefKind::Element, "native")], &[])
                .is_err()
        );
        refs.invalidate_window_refs(&binding.id);
        assert!(
            refs.resolve_window(&window[1], &binding, ScopedRefKind::Element, (2, 3))
                .is_err()
        );
        assert!(
            refs.resolve_window(&window[0], &binding, ScopedRefKind::Snapshot, (2, 3))
                .is_err()
        );
        assert_eq!(
            refs.resolve(&carrier, &binding, ScopedRefKind::UploadFile),
            Ok("file")
        );
    }

    #[test]
    fn rotating_snapshot_batch_keeps_quota_and_other_refs() {
        let mut manager =
            InteractionContextManager::new(InteractionContextLimits::default()).unwrap();
        let context = manager
            .open(&principal("alice"), "device", 1, 1, 1)
            .unwrap();
        let other = manager.open(&principal("bob"), "device", 1, 1, 1).unwrap();
        let mut refs = ScopedBackendRefRegistry::new(3).unwrap();
        let keep = refs
            .mint_window_batch(&context, (1, 2), &[(ScopedRefKind::Element, "legacy")], &[])
            .unwrap()
            .remove(0);
        let foreign = refs
            .mint_window_batch(&other, (1, 2), &[(ScopedRefKind::Element, "foreign")], &[])
            .unwrap()
            .remove(0);
        let batch = [
            (ScopedRefKind::Snapshot, "snapshot"),
            (ScopedRefKind::Element, "element"),
        ];
        let mut current = refs
            .mint_window_batch(&context, (1, 2), &batch, &[])
            .unwrap();
        for _ in 0..20 {
            let next = refs
                .mint_window_batch(&context, (1, 2), &batch, &current)
                .unwrap();
            assert!(
                refs.resolve_window(&current[1], &context, ScopedRefKind::Element, (1, 2))
                    .is_err()
            );
            assert_eq!(refs.len(), 4);
            current = next;
        }
        assert!(
            refs.mint_window_batch(&context, (1, 2), &[(ScopedRefKind::Element, "")], &current)
                .is_err()
        );
        assert!(
            refs.mint_window_batch(&context, (1, 2), &batch, std::slice::from_ref(&foreign))
                .is_err()
        );
        assert_eq!(
            refs.resolve_window(&current[1], &context, ScopedRefKind::Element, (1, 2))
                .unwrap(),
            "element"
        );
        assert_eq!(
            refs.resolve_window(&keep, &context, ScopedRefKind::Element, (1, 2))
                .unwrap(),
            "legacy"
        );
        assert_eq!(
            refs.resolve_window(&foreign, &other, ScopedRefKind::Element, (1, 2))
                .unwrap(),
            "foreign"
        );
    }

    #[test]
    fn snapshot_batch_allocation_is_atomic_and_preserves_existing_refs() {
        let context = manager()
            .open(&principal("alice"), "device", 1, 1, 1)
            .unwrap();
        let mut refs = ScopedBackendRefRegistry::new(3).unwrap();
        let existing = refs
            .mint_window_batch(
                &context,
                (1, 2),
                &[(ScopedRefKind::Element, "existing")],
                &[],
            )
            .unwrap()
            .remove(0);
        assert_eq!(
            refs.mint_window_batch(
                &context,
                (1, 2),
                &[
                    (ScopedRefKind::Snapshot, "snapshot"),
                    (ScopedRefKind::Element, ""),
                ],
                &[]
            ),
            Err(ScopedRefError::InvalidBackendRef)
        );
        assert_eq!(refs.len(), 1);
        assert_eq!(
            refs.mint_window_batch(
                &context,
                (1, 2),
                &[
                    (ScopedRefKind::Snapshot, "snapshot"),
                    (ScopedRefKind::Element, "one"),
                    (ScopedRefKind::Element, "two"),
                ],
                &[]
            ),
            Err(ScopedRefError::RefLimitExceeded)
        );
        assert_eq!(refs.len(), 1);
        let batch = refs
            .mint_window_batch(
                &context,
                (1, 2),
                &[
                    (ScopedRefKind::Snapshot, "snapshot"),
                    (ScopedRefKind::Element, "one"),
                ],
                &[],
            )
            .unwrap();
        assert_eq!(refs.len(), 3);
        assert_eq!(
            refs.resolve_window(&batch[0], &context, ScopedRefKind::Snapshot, (1, 2))
                .unwrap(),
            "snapshot"
        );
        assert_eq!(
            refs.resolve_window(&batch[1], &context, ScopedRefKind::Element, (1, 2))
                .unwrap(),
            "one"
        );
        assert_eq!(
            refs.resolve_window(&existing, &context, ScopedRefKind::Element, (1, 2))
                .unwrap(),
            "existing"
        );
    }

    #[test]
    fn opaque_context_identifier_parser_is_strict() {
        let valid = "ctx_0123456789abcdef0123456789abcdef";
        assert_eq!(InteractionContextId::parse(valid).unwrap().as_str(), valid);
        for invalid in [
            "",
            "ctx_",
            "CTX_0123456789abcdef0123456789abcdef",
            "ctx_0123456789ABCDEF0123456789abcdef",
            "ctx_0123456789abcdef0123456789abcdeg",
            "ctx_0123456789abcdef0123456789abcdef00",
        ] {
            assert_eq!(
                InteractionContextId::parse(invalid),
                Err(InteractionContextError::InvalidIdentifier)
            );
        }
    }

    #[test]
    fn context_is_exactly_bound_and_not_a_bearer_authorization_credential() {
        let alice = principal("alice");
        let bob = principal("bob");
        let mut contexts = manager();
        let context = contexts.open(&alice, "dev-a", 7, 3, 10).unwrap();

        assert_eq!(
            contexts.validate_and_touch(&context.id, &bob, "dev-a", 7, 3, 20),
            Err(InteractionContextError::PrincipalMismatch)
        );
        assert_eq!(
            contexts.validate_and_touch(&context.id, &alice, "dev-b", 7, 3, 20),
            Err(InteractionContextError::DeviceMismatch)
        );
        assert!(
            contexts
                .validate_and_touch(&context.id, &alice, "dev-a", 7, 3, 20)
                .is_ok()
        );
    }

    #[test]
    fn generation_or_capability_revision_drift_invalidates_context_fail_closed() {
        let alice = principal("alice");
        let mut contexts = manager();
        let generation_context = contexts.open(&alice, "dev-a", 7, 3, 0).unwrap();
        assert_eq!(
            contexts.validate_and_touch(&generation_context.id, &alice, "dev-a", 8, 3, 1),
            Err(InteractionContextError::GenerationMismatch)
        );
        assert_eq!(
            contexts.validate_and_touch(&generation_context.id, &alice, "dev-a", 7, 3, 2),
            Err(InteractionContextError::UnknownContext)
        );

        let revision_context = contexts.open(&alice, "dev-a", 8, 3, 3).unwrap();
        assert_eq!(
            contexts.validate_and_touch(&revision_context.id, &alice, "dev-a", 8, 4, 4),
            Err(InteractionContextError::CapabilityRevisionMismatch)
        );
        assert!(contexts.is_empty());
    }

    #[test]
    fn idle_absolute_expiry_and_per_owner_limits_are_bounded() {
        let alice = principal("alice");
        let mut contexts = manager();
        let first = contexts.open(&alice, "dev-a", 1, 1, 0).unwrap();
        let _second = contexts.open(&alice, "dev-a", 1, 1, 0).unwrap();
        assert_eq!(
            contexts.open(&alice, "dev-a", 1, 1, 0),
            Err(InteractionContextError::ContextLimitExceeded)
        );
        assert_eq!(
            contexts.validate_and_touch(&first.id, &alice, "dev-a", 1, 1, 101),
            Err(InteractionContextError::Expired)
        );

        let fresh = contexts.open(&alice, "dev-a", 1, 1, 200).unwrap();
        assert!(
            contexts
                .validate_and_touch(&fresh.id, &alice, "dev-a", 1, 1, 250)
                .is_ok()
        );
        assert_eq!(
            contexts.validate_and_touch(&fresh.id, &alice, "dev-a", 1, 1, 1_201),
            Err(InteractionContextError::Expired)
        );
    }

    #[test]
    fn desktop_scope_expansion_is_explicit_monotonic_and_context_local() {
        let alice = principal("alice");
        let mut contexts = manager();
        let first = contexts.open(&alice, "dev-a", 1, 1, 0).unwrap();
        let second = contexts.open(&alice, "dev-a", 1, 1, 0).unwrap();
        assert_eq!(first.scope, InteractionScope::WindowScoped);

        let expanded = contexts
            .expand_to_desktop_after_authorization(&first.id, &alice, "dev-a", 1, 1, 1)
            .unwrap();
        assert_eq!(expanded.scope, InteractionScope::DesktopScoped);
        assert_eq!(
            contexts
                .validate_and_touch(&first.id, &alice, "dev-a", 1, 1, 2)
                .unwrap()
                .scope,
            InteractionScope::DesktopScoped
        );
        assert_eq!(
            contexts
                .validate_and_touch(&second.id, &alice, "dev-a", 1, 1, 2)
                .unwrap()
                .scope,
            InteractionScope::WindowScoped
        );
    }

    #[test]
    fn scoped_backend_refs_cannot_cross_context_generation_revision_or_kind() {
        let alice = principal("alice");
        let mut contexts = manager();
        let first = contexts.open(&alice, "dev-a", 4, 9, 0).unwrap();
        let second = contexts.open(&alice, "dev-a", 4, 9, 0).unwrap();
        let mut refs = ScopedBackendRefRegistry::new(4).unwrap();
        let public_ref = refs
            .mint_window_batch(
                &first,
                (1, 2),
                &[(ScopedRefKind::Element, "backend-element-secret")],
                &[],
            )
            .unwrap()
            .remove(0);

        assert_eq!(
            refs.resolve_window(&public_ref, &second, ScopedRefKind::Element, (1, 2)),
            Err(ScopedRefError::ContextMismatch)
        );
        assert_eq!(
            refs.resolve_window(&public_ref, &first, ScopedRefKind::Snapshot, (1, 2)),
            Err(ScopedRefError::KindMismatch)
        );

        let mut wrong_generation = first.clone();
        wrong_generation.device_generation += 1;
        assert_eq!(
            refs.resolve_window(
                &public_ref,
                &wrong_generation,
                ScopedRefKind::Element,
                (1, 2)
            ),
            Err(ScopedRefError::GenerationMismatch)
        );
        let mut wrong_revision = first.clone();
        wrong_revision.capability_revision += 1;
        assert_eq!(
            refs.resolve_window(&public_ref, &wrong_revision, ScopedRefKind::Element, (1, 2)),
            Err(ScopedRefError::CapabilityRevisionMismatch)
        );
        assert_eq!(
            refs.resolve_window(&public_ref, &first, ScopedRefKind::Element, (1, 2)),
            Ok("backend-element-secret")
        );
    }

    #[test]
    fn scoped_ref_consume_many_is_atomic_and_single_use() {
        let alice = principal("alice");
        let mut contexts = manager();
        let context = contexts.open(&alice, "dev-a", 4, 9, 0).unwrap();
        let mut refs = ScopedBackendRefRegistry::new(4).unwrap();
        let first = refs
            .mint(&context, ScopedRefKind::UploadFile, "backend-upload-one")
            .unwrap();
        let second = refs
            .mint(&context, ScopedRefKind::UploadFile, "backend-upload-two")
            .unwrap();

        assert!(
            refs.consume_many(
                &[first.clone(), "ref_missing".into()],
                &context,
                ScopedRefKind::UploadFile
            )
            .is_err()
        );
        assert_eq!(
            refs.resolve(&first, &context, ScopedRefKind::UploadFile),
            Ok("backend-upload-one")
        );

        assert_eq!(
            refs.consume_many(
                &[first.clone(), second.clone()],
                &context,
                ScopedRefKind::UploadFile
            )
            .unwrap(),
            vec![
                "backend-upload-one".to_owned(),
                "backend-upload-two".to_owned()
            ]
        );
        assert!(matches!(
            refs.resolve(&first, &context, ScopedRefKind::UploadFile),
            Err(ScopedRefError::UnknownRef)
        ));
        assert!(matches!(
            refs.resolve(&second, &context, ScopedRefKind::UploadFile),
            Err(ScopedRefError::UnknownRef)
        ));
    }

    #[test]
    fn prune_reports_expired_context_ids_for_scoped_ref_cleanup() {
        let alice = principal("alice");
        let mut contexts = manager();
        let context = contexts.open(&alice, "dev-a", 4, 9, 0).unwrap();
        let expired = contexts.prune(101);
        assert_eq!(expired, vec![context.id]);
        assert!(contexts.is_empty());
    }

    #[test]
    fn generation_invalidation_drops_contexts_and_refs_without_replay_or_rebinding() {
        let alice = principal("alice");
        let mut contexts = manager();
        let context = contexts.open(&alice, "dev-a", 4, 9, 0).unwrap();
        let mut refs = ScopedBackendRefRegistry::new(4).unwrap();
        let _ = refs
            .mint(&context, ScopedRefKind::BrowserTab, "backend-tab")
            .unwrap();
        contexts.invalidate_device_generation("dev-a", 5);
        refs.invalidate_device_generation("dev-a", 5);
        assert!(contexts.is_empty());
        assert!(refs.is_empty());
    }

    #[test]
    fn repeated_context_close_and_ref_cleanup_do_not_accumulate_registry_state() {
        let alice = principal("alice");
        let mut contexts = manager();
        let mut refs = ScopedBackendRefRegistry::new(8).unwrap();

        for index in 0..1_000_u64 {
            let now_ms = index.saturating_mul(2);
            let context = contexts.open(&alice, "dev-a", 4, 9, now_ms).unwrap();
            for ref_index in 0..8 {
                refs.mint_window_batch(
                    &context,
                    (1, 2),
                    &[(
                        ScopedRefKind::Element,
                        &format!("backend-element-{index}-{ref_index}"),
                    )],
                    &[],
                )
                .unwrap();
            }
            assert_eq!(refs.len(), 8);
            contexts.close(&context.id, &alice, "dev-a").unwrap();
            refs.invalidate_context(&context.id);
            assert!(contexts.is_empty());
            assert!(refs.is_empty());
        }
    }

    #[test]
    fn debug_output_redacts_context_principal_and_backend_ref_material() {
        let alice = principal("alice-secret-subject");
        let mut contexts = manager();
        let context = contexts.open(&alice, "dev-a", 4, 9, 0).unwrap();
        let context_debug = format!("{context:?}");
        assert!(!context_debug.contains(context.id.as_str()));
        assert!(!context_debug.contains("alice-secret-subject"));

        let mut refs = ScopedBackendRefRegistry::new(4).unwrap();
        let public_ref = refs
            .mint_window_batch(
                &context,
                (1, 2),
                &[(ScopedRefKind::Element, "backend-secret-ref")],
                &[],
            )
            .unwrap()
            .remove(0);
        let ref_debug = format!("{:?}", refs.refs.get(&public_ref).unwrap());
        assert!(!ref_debug.contains(&public_ref));
        assert!(!ref_debug.contains("backend-secret-ref"));
    }
}
