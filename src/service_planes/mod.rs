//! Dialkey-scoped service planes — the isolation boundary for service-to-service traffic.
//!
//! ## The idea
//!
//! A **plane** is a set of services that may talk to each other and to nothing else. Billing
//! services reach billing services (and the metric/event collection that feeds billing).
//! Telemetry reaches only what it must scrape. Ops reaches infrastructure. A service does not
//! get to address a plane it is not in.
//!
//! The enforcement is **capability-based, not filter-based**, and it is a property of
//! `transport::dialkey` rather than anything this crate invents:
//!
//! - A dialkey is a shared secret. `dialkey::keypair(dialkey)` derives an Ed25519 keypair from
//!   it deterministically, and pkarr records are published/resolved under
//!   `"{service}.{public_key}"`.
//! - Therefore **the dialkey IS the namespace**. A process holding only the billing dialkey
//!   cannot derive the telemetry keypair, so it cannot resolve a telemetry peer, cannot publish
//!   into the telemetry namespace, and cannot name a telemetry queue. Not "is denied" — *cannot
//!   express*.
//!
//! That is strictly stronger than a network ACL: an ACL is a rule that can be misconfigured to
//! permit; absence of a key is not a rule at all. It is also why this crate is small — the hard
//! part is already done one layer down. What is added here is the **policy**: which planes exist,
//! how a plane is scoped per tenant and per application, and how a plane is turned off.
//!
//! ## Scoping inside a plane
//!
//! Sharing a plane is not sharing data. Two tenants both in the billing plane must not read each
//! other's events, and two applications of one tenant must not read each other's. Every queue key
//! this crate mints is namespaced `{plane}:{tenant}:{app}` and there is no API that produces an
//! unscoped one — see [`PlaneRegistry::queue_key`] and the tests that pin it.
//!
//! ## Off by default, on by configuration
//!
//! A plane with no dialkey configured is **off**: [`PlaneRegistry::queue_key`] and
//! [`PlaneRegistry::dialkey`] refuse. Absence is the disable switch, so "turned off" and "has no
//! credential" are the same state — there is no way to be enabled-but-keyless, or keyed-but-
//! silently-disabled. [`PlaneRegistry::disable`] removes the key at runtime.
//!
//! ## What this crate deliberately does NOT do
//!
//! It does not push to a queue. It decides identity, scope, and whether a plane is on.
//! [`PlaneRegistry::resolve_peer`] resolves through `transport::dialkey` only after obtaining
//! the requested plane's capability; the queue is
//! `bedrock::sangdb`'s RESP `RPUSH`/`BRPOP` keyed by [`PlaneRegistry::queue_key`].

#![forbid(unsafe_code)]

use crate as transport;
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeMap;

/// An isolation plane. Each has its own dialkey and therefore its own pkarr namespace and its
/// own queues; a holder of one plane's dialkey cannot address another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Plane {
    /// Billing: invoicing, subscriptions, and the usage metric/event collection that feeds them.
    /// Deliberately narrow — this plane exists so billing can be reached by metering and by
    /// nothing else.
    Billing,
    /// Logging / monitoring / metrics scraping.
    Telemetry,
    /// Infrastructure operations — provisioning, inventory, drift.
    Ops,
    /// Notifications: the transactional email + notification routing service (RFC 0009). The
    /// plane is its own because notification traffic is tenant-facing data and must not be
    /// addressable from a process that only holds a billing or ops key.
    Notify,
}

impl Plane {
    /// Every plane, for callers that need to iterate configuration.
    pub const ALL: [Plane; 4] = [Plane::Billing, Plane::Telemetry, Plane::Ops, Plane::Notify];

    /// The pkarr service label advertised for this plane. These match
    /// `transport::dialkey`'s own constants (`_billing._tcp`, `_opsfold._tcp`) so a
    /// service published by `meteroid_sidecar` resolves without translation.
    #[must_use]
    pub fn service(self) -> &'static str {
        match self {
            Plane::Billing => "_billing._tcp",
            Plane::Telemetry => "_telemetry._tcp",
            Plane::Ops => "_opsfold._tcp",
            Plane::Notify => "_notify._tcp",
        }
    }

    /// Short stable token used in queue keys and env-var names. Never change these — they are
    /// on the wire and in operator configuration.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Plane::Billing => "billing",
            Plane::Telemetry => "telemetry",
            Plane::Ops => "ops",
            Plane::Notify => "notify",
        }
    }

    /// The environment variable carrying this plane's dialkey. Unset ⇒ the plane is off.
    #[must_use]
    pub fn dialkey_env(self) -> &'static str {
        match self {
            Plane::Billing => "TASCLOUD_BILLING_DIALKEY",
            Plane::Telemetry => "TASCLOUD_TELEMETRY_DIALKEY",
            Plane::Ops => "TASCLOUD_OPS_DIALKEY",
            Plane::Notify => "TASCLOUD_NOTIFY_DIALKEY",
        }
    }
}

/// Who, inside a plane, a queue belongs to. There is no "global" variant on purpose: a plane is
/// shared, the data inside it is not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    tenant: String,
    app: Option<String>,
}

impl Scope {
    /// Scope to one tenant, spanning that tenant's applications.
    ///
    /// # Errors
    /// [`PlaneError::EmptyScope`] if `tenant` is empty — an empty component would collapse two
    /// different scopes onto one key.
    pub fn tenant(tenant: impl Into<String>) -> Result<Self, PlaneError> {
        let tenant = tenant.into();
        if tenant.trim().is_empty() {
            return Err(PlaneError::EmptyScope("tenant"));
        }
        Ok(Self { tenant, app: None })
    }

    /// Scope to one application of one tenant.
    ///
    /// # Errors
    /// [`PlaneError::EmptyScope`] if either component is empty;
    /// [`PlaneError::ReservedAppScope`] if `app` is the tenant-wide sentinel `_`.
    pub fn app(tenant: impl Into<String>, app: impl Into<String>) -> Result<Self, PlaneError> {
        let base = Self::tenant(tenant)?;
        let app = app.into();
        if app.trim().is_empty() {
            return Err(PlaneError::EmptyScope("app"));
        }
        if app == "_" {
            return Err(PlaneError::ReservedAppScope);
        }
        Ok(Self {
            app: Some(app),
            ..base
        })
    }

    /// The tenant this scope belongs to.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant
    }
}

/// Why a plane operation was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PlaneError {
    /// No dialkey is configured for this plane, so it is off. This is the ONLY disabled state —
    /// there is no enabled-but-keyless plane.
    PlaneDisabled(Plane),
    /// A scope component was empty; two distinct scopes would otherwise collide on one key.
    EmptyScope(&'static str),
    /// `_` names the tenant-wide queue, never an application.
    ReservedAppScope,
    /// A scope component contained the key separator and could forge another scope's key.
    SeparatorInScope {
        component: &'static str,
        value: String,
    },
}

impl std::fmt::Display for PlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PlaneDisabled(p) => write!(
                f,
                "the {} plane is off: no dialkey configured ({}). A plane without a dialkey cannot \
                 resolve peers, publish, or name a queue — set the dialkey to enable it.",
                p.token(),
                p.dialkey_env()
            ),
            Self::ReservedAppScope => write!(f, "app scope '_' is reserved for tenant-wide queues"),
            Self::EmptyScope(c) => write!(
                f,
                "scope component '{c}' is empty — an empty component would collapse two different \
                 tenants/applications onto the same queue key"
            ),
            Self::SeparatorInScope { component, value } => write!(
                f,
                "scope component '{component}' contains the ':' separator ('{value}') — this could \
                 forge another tenant's queue key, so it is refused rather than escaped"
            ),
        }
    }
}

impl std::error::Error for PlaneError {}

/// The planes this process is a member of. A plane is present here only if a dialkey was
/// supplied for it.
#[derive(Default)]
pub struct PlaneRegistry {
    keys: BTreeMap<Plane, SecretString>,
}

impl std::fmt::Debug for PlaneRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the dialkeys — they are the capability itself.
        f.debug_struct("PlaneRegistry")
            .field(
                "enabled",
                &self
                    .enabled_planes()
                    .iter()
                    .map(|p| p.token())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl PlaneRegistry {
    /// An empty registry — every plane off.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Read every plane's dialkey from the environment. A plane whose variable is unset or blank
    /// stays off, which is why this never fails: "not configured" is a valid, safe state.
    #[must_use]
    pub fn from_env() -> Self {
        let mut registry = Self::new();
        for plane in Plane::ALL {
            if let Ok(raw) = std::env::var(plane.dialkey_env()) {
                if !raw.trim().is_empty() {
                    registry = registry.with(plane, raw);
                }
            }
        }
        registry
    }

    /// Enable `plane` with `dialkey`. Chainable.
    #[must_use]
    pub fn with(mut self, plane: Plane, dialkey: impl Into<String>) -> Self {
        self.keys.insert(plane, SecretString::from(dialkey.into()));
        self
    }

    /// Turn a plane off at runtime by dropping its key. Returns whether it had been on.
    ///
    /// This is the "off on demand" switch: it removes the capability rather than setting a flag,
    /// so a later call cannot accidentally re-enable by reading a stale boolean.
    pub fn disable(&mut self, plane: Plane) -> bool {
        self.keys.remove(&plane).is_some()
    }

    /// Whether this process is in `plane`.
    #[must_use]
    pub fn is_enabled(&self, plane: Plane) -> bool {
        self.keys.contains_key(&plane)
    }

    /// Every enabled plane, ascending.
    #[must_use]
    pub fn enabled_planes(&self) -> Vec<Plane> {
        self.keys.keys().copied().collect()
    }

    /// This process's dialkey for `plane` — the input to
    /// `transport::dialkey::{keypair, resolve, publish}`.
    ///
    /// # Errors
    /// [`PlaneError::PlaneDisabled`] if the plane is off.
    pub fn dialkey(&self, plane: Plane) -> Result<&SecretString, PlaneError> {
        self.keys
            .get(&plane)
            .ok_or(PlaneError::PlaneDisabled(plane))
    }

    /// Resolve a peer using only the requested plane's configured capability.
    ///
    /// # Errors
    /// [`PlaneError::PlaneDisabled`] before any network request if the plane is off.
    pub async fn resolve_peer<C: transport::dialkey::DialkeyTransport>(
        &self,
        plane: Plane,
        client: &C,
    ) -> Result<Option<transport::dialkey::DialkeyService>, PlaneError> {
        // MUTANT scope_removed: skip the capability check and borrow whatever key is configured.
        // Compiled only by `RUSTFLAGS=--cfg=mutant_scope_removed` in a test build; the property
        // checker in `discovery_properties` must fail on it.
        #[cfg(all(test, mutant_scope_removed))]
        let key = self
            .keys
            .get(&plane)
            .or_else(|| self.keys.values().next())
            .ok_or(PlaneError::PlaneDisabled(plane))?
            .expose_secret();
        #[cfg(not(all(test, mutant_scope_removed)))]
        let key = expose_dialkey(self, plane)?;
        // MUTANT wrong_namespace: derive the namespace from the key plus the plane label instead of
        // the key alone, so the lookup lands in a namespace nobody published under.
        #[cfg(all(test, mutant_wrong_namespace))]
        let key = &format!("{key}:{}", plane.token());
        Ok(transport::dialkey::resolve(client, key, plane.service()).await)
    }

    /// The queue key for `scope` within `plane` — `"{plane}:{tenant}:{app}"`, or
    /// `"{plane}:{tenant}:_"` when the scope spans a tenant's applications.
    ///
    /// This is the only way to name a queue. There is deliberately no unscoped variant: sharing a
    /// plane is not sharing data, so a caller cannot accidentally mint a key that two tenants
    /// would both read.
    ///
    /// # Errors
    /// [`PlaneError::PlaneDisabled`] if the plane is off — a disabled plane has no queues.
    /// [`PlaneError::SeparatorInScope`] if a component contains `':'`, which could forge another
    /// scope's key. Refused rather than escaped: escaping invites a decoder that disagrees.
    pub fn queue_key(&self, plane: Plane, scope: &Scope) -> Result<String, PlaneError> {
        if !self.is_enabled(plane) {
            return Err(PlaneError::PlaneDisabled(plane));
        }
        if scope.tenant.contains(':') {
            return Err(PlaneError::SeparatorInScope {
                component: "tenant",
                value: scope.tenant.clone(),
            });
        }
        let app = match &scope.app {
            Some(a) if a.contains(':') => {
                return Err(PlaneError::SeparatorInScope {
                    component: "app",
                    value: a.clone(),
                })
            }
            Some(a) => a.as_str(),
            None => "_",
        };
        Ok(format!("{}:{}:{}", plane.token(), scope.tenant, app))
    }

    /// Whether this process may address `plane` at all. Equivalent to [`Self::is_enabled`], named
    /// for the call sites that read as an authorization question.
    #[must_use]
    pub fn may_address(&self, plane: Plane) -> bool {
        self.is_enabled(plane)
    }
}

/// Convenience: the dialkey string for `plane`, exposed for a `transport::dialkey` call.
///
/// # Errors
/// [`PlaneError::PlaneDisabled`] if the plane is off.
pub fn expose_dialkey(registry: &PlaneRegistry, plane: Plane) -> Result<&str, PlaneError> {
    Ok(registry.dialkey(plane)?.expose_secret())
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Derived binding dialkeys — the blanket provisioning pattern.
 * ─────────────────────────────────────────────────────────────────────────── */

/// Derive a child dialkey from a parent dialkey and a purpose.
///
/// **This is byte-identical to `derive_secret` in `bedrock`'s `meteroid_sidecar` and
/// `flexprice_sidecar`** (`to_hex(sha256("{parent}:{purpose}")[..16])`) — deliberately, because
/// the publishing side computes the key with that function and the consuming side computes it
/// with this one. If they ever diverge, nothing resolves and the failure looks like a network
/// problem rather than a key mismatch.
///
/// *(Those two sidecars each carry their own private copy of this function. It belongs in
/// `bedrock` as one shared primitive — noted rather than silently forked a third time.)*
///
/// ## Why derivation instead of allocation
///
/// Both ends compute the same key from data they already hold, so there is **no allocator, no
/// registry, and no coordination round-trip** — which is what makes on-demand binding cheap
/// enough to be the default. Add a binding and the key exists; drop it and the consumer can no
/// longer derive it. Rotating a parent revokes every child under it at once.
#[must_use]
pub fn derive_dialkey(parent: &str, purpose: &str) -> SecretString {
    let mut input = String::with_capacity(parent.len() + 1 + purpose.len());
    input.push_str(parent);
    input.push(':');
    input.push_str(purpose);
    let digest = crate::prim::sha256(input.as_bytes());
    SecretString::from(
        digest[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
}

/// A declared dependency: "this application requires a `service`, bound under `binding`".
///
/// Mirrors `hosting_core::recipe_v2::RequiresEntry`'s `binding` field so an `AppRecipe`'s
/// `requires:` block maps straight onto a dialkey — a recipe that says it needs a Postgres gets
/// one addressable without a connection string ever appearing in configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    binding: String,
    service: String,
}

impl Binding {
    /// Declare a binding. `binding` is the name the consumer knows it by (`"db"`); `service` is
    /// the kind required (`"postgres"`).
    ///
    /// # Errors
    /// [`PlaneError::EmptyScope`] if either is empty; [`PlaneError::SeparatorInScope`] if either
    /// contains `':'` — the derivation path is colon-joined, so a colon could forge another
    /// binding's key.
    pub fn new(binding: impl Into<String>, service: impl Into<String>) -> Result<Self, PlaneError> {
        let binding = binding.into();
        let service = service.into();
        for (component, value) in [("binding", &binding), ("service", &service)] {
            if value.trim().is_empty() {
                return Err(PlaneError::EmptyScope(component));
            }
            if value.contains(':') {
                return Err(PlaneError::SeparatorInScope {
                    component,
                    value: value.clone(),
                });
            }
        }
        Ok(Self { binding, service })
    }

    /// The consumer-facing name (`requires.<binding>.<field>` in recipe template scope).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.binding
    }

    /// The required service kind (`"postgres"`).
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl PlaneRegistry {
    /// The dialkey for one application's binding — the key BOTH the consumer and the provisioned
    /// resource derive, so neither needs the other's address or a shared connection string.
    ///
    /// Derivation path: `plane-dialkey : tenant : app : binding : service`. Every isolation
    /// boundary is in the path, so:
    /// - two tenants requiring `postgres as db` get different keys,
    /// - two applications of one tenant get different keys,
    /// - the same app's `db` and `cache` bindings get different keys,
    /// - and a process without the plane's dialkey cannot derive any of them.
    ///
    /// To attach a resource on demand: derive this key and have the resource publish under it.
    /// To detach: stop publishing / drop the binding — the consumer keeps deriving a key nothing
    /// answers on. To revoke everything for a plane at once: rotate the plane dialkey.
    ///
    /// # Errors
    /// [`PlaneError::PlaneDisabled`] if the plane is off; scope/binding validation errors as per
    /// [`Scope`] and [`Binding`].
    pub fn binding_dialkey(
        &self,
        plane: Plane,
        scope: &Scope,
        binding: &Binding,
    ) -> Result<SecretString, PlaneError> {
        // Reuse queue_key's validation so the two can never disagree about what a legal scope is.
        let scoped = self.queue_key(plane, scope)?;
        let parent = self.dialkey(plane)?;
        Ok(derive_dialkey(
            parent.expose_secret(),
            &format!("{scoped}:{}:{}", binding.binding, binding.service),
        ))
    }
}

#[cfg(all(test, feature = "native"))]
mod discovery_properties;

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "test code: Result-unwrap assertions on deterministic fixtures"
    )]
    use super::*;

    #[test]
    fn tenant_sentinel_is_not_an_application() {
        assert_eq!(Scope::app("acme", "_"), Err(PlaneError::ReservedAppScope));
        let r = billing_only();
        assert_eq!(
            r.queue_key(Plane::Billing, &Scope::tenant("acme").unwrap())
                .unwrap(),
            "billing:acme:_"
        );
        for app in ["checkout", "_app", "__", " _ "] {
            assert_ne!(
                r.queue_key(Plane::Billing, &Scope::app("acme", app).unwrap())
                    .unwrap(),
                "billing:acme:_"
            );
        }
    }

    #[test]
    fn binding_bytes_match_legacy_golden() {
        let key = billing_only()
            .binding_dialkey(
                Plane::Billing,
                &Scope::app("acme", "checkout").unwrap(),
                &Binding::new("db", "postgres").unwrap(),
            )
            .unwrap();
        assert_eq!(key.expose_secret(), "2d61f7181aca8957c55d08286b942949");
    }

    fn billing_only() -> PlaneRegistry {
        PlaneRegistry::new().with(Plane::Billing, "billing-dialkey-secret")
    }

    #[test]
    fn a_plane_without_a_dialkey_is_off_and_has_no_queues() {
        let r = billing_only();
        assert!(r.is_enabled(Plane::Billing));
        assert!(!r.is_enabled(Plane::Telemetry));
        let scope = Scope::tenant("acme").unwrap();
        assert_eq!(
            r.queue_key(Plane::Telemetry, &scope).unwrap_err(),
            PlaneError::PlaneDisabled(Plane::Telemetry)
        );
        assert_eq!(
            r.dialkey(Plane::Telemetry).unwrap_err(),
            PlaneError::PlaneDisabled(Plane::Telemetry)
        );
    }

    #[test]
    fn a_billing_only_process_cannot_name_a_telemetry_queue() {
        // The whole point: holding one plane's key grants nothing in another. Not "denied by
        // policy" — there is no key to derive the other namespace from.
        let r = billing_only();
        let scope = Scope::app("acme", "checkout").unwrap();
        assert!(r.queue_key(Plane::Billing, &scope).is_ok());
        assert!(r.queue_key(Plane::Telemetry, &scope).is_err());
        assert!(r.queue_key(Plane::Ops, &scope).is_err());
    }

    #[test]
    fn two_tenants_never_share_a_queue_key() {
        let r = billing_only();
        let a = r
            .queue_key(Plane::Billing, &Scope::tenant("acme").unwrap())
            .unwrap();
        let b = r
            .queue_key(Plane::Billing, &Scope::tenant("globex").unwrap())
            .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn two_apps_of_one_tenant_never_share_a_queue_key() {
        let r = billing_only();
        let a = r
            .queue_key(Plane::Billing, &Scope::app("acme", "checkout").unwrap())
            .unwrap();
        let b = r
            .queue_key(Plane::Billing, &Scope::app("acme", "portal").unwrap())
            .unwrap();
        assert_ne!(a, b);
        // …and neither collides with the tenant-wide scope.
        let wide = r
            .queue_key(Plane::Billing, &Scope::tenant("acme").unwrap())
            .unwrap();
        assert_ne!(a, wide);
        assert_ne!(b, wide);
    }

    #[test]
    fn the_same_scope_in_two_planes_is_two_different_queues() {
        let r = PlaneRegistry::new()
            .with(Plane::Billing, "k1")
            .with(Plane::Telemetry, "k2");
        let scope = Scope::app("acme", "checkout").unwrap();
        assert_ne!(
            r.queue_key(Plane::Billing, &scope).unwrap(),
            r.queue_key(Plane::Telemetry, &scope).unwrap()
        );
    }

    #[test]
    fn a_colon_in_a_scope_is_refused_not_escaped() {
        // "acme:x" as a tenant could otherwise forge tenant "acme", app "x".
        let r = billing_only();
        let forged = Scope::tenant("acme:checkout").unwrap();
        assert!(matches!(
            r.queue_key(Plane::Billing, &forged).unwrap_err(),
            PlaneError::SeparatorInScope {
                component: "tenant",
                ..
            }
        ));
    }

    #[test]
    fn an_empty_scope_component_is_rejected_at_construction() {
        assert_eq!(
            Scope::tenant("").unwrap_err(),
            PlaneError::EmptyScope("tenant")
        );
        assert_eq!(
            Scope::tenant("   ").unwrap_err(),
            PlaneError::EmptyScope("tenant")
        );
        assert_eq!(
            Scope::app("acme", "").unwrap_err(),
            PlaneError::EmptyScope("app")
        );
    }

    #[test]
    fn disable_turns_a_plane_off_on_demand() {
        let mut r = billing_only();
        let scope = Scope::tenant("acme").unwrap();
        assert!(r.queue_key(Plane::Billing, &scope).is_ok());
        assert!(r.disable(Plane::Billing), "was on, so disable reports true");
        assert!(
            !r.disable(Plane::Billing),
            "already off, so the second call reports false"
        );
        assert!(
            r.queue_key(Plane::Billing, &scope).is_err(),
            "off means no queues"
        );
        assert!(
            r.dialkey(Plane::Billing).is_err(),
            "off means no capability"
        );
    }

    #[test]
    fn plane_service_labels_match_bedrocks_own_constants() {
        // These are what `transport::dialkey` publishes; a mismatch means a service
        // advertised by meteroid_sidecar would never be found.
        assert_eq!(Plane::Billing.service(), "_billing._tcp");
        assert_eq!(Plane::Ops.service(), "_opsfold._tcp");
        assert_eq!(Plane::Notify.service(), "_notify._tcp");
        assert_eq!(Plane::Notify.token(), "notify");
        assert_eq!(Plane::Notify.dialkey_env(), "TASCLOUD_NOTIFY_DIALKEY");
    }

    #[test]
    fn the_debug_impl_never_leaks_a_dialkey() {
        let r = billing_only();
        let rendered = format!("{r:?}");
        assert!(
            !rendered.contains("billing-dialkey-secret"),
            "a dialkey IS the capability; do not log the value even on assertion failure"
        );
        assert!(
            rendered.contains("billing"),
            "the enabled plane names must remain visible"
        );
    }

    /* ── derived binding dialkeys ─────────────────────────────────────────── */

    #[test]
    fn derive_dialkey_matches_bedrocks_own_sidecar_algorithm() {
        // Pinned against the algorithm in bedrock's meteroid_sidecar/flexprice_sidecar:
        // to_hex(sha256("{parent}:{purpose}")[..16]). If this drifts, a key derived here stops
        // matching the one the publishing sidecar computed and every resolve silently fails.
        let expected = {
            let digest = apeiron::map::hashtrinity::crypto::sha256(b"parent-key:some-purpose");
            digest[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            derive_dialkey("parent-key", "some-purpose").expose_secret(),
            expected
        );
        // 16 bytes rendered hex.
        assert_eq!(expected.len(), 32);
    }

    #[test]
    fn derivation_is_deterministic_so_both_ends_agree_without_coordination() {
        // The whole reason this needs no allocator: consumer and resource compute it separately.
        let a = derive_dialkey("p", "x");
        let b = derive_dialkey("p", "x");
        assert_eq!(a.expose_secret(), b.expose_secret());
    }

    #[test]
    fn a_binding_key_differs_per_tenant_per_app_and_per_binding() {
        let r = billing_only();
        let db = Binding::new("db", "postgres").unwrap();
        let cache = Binding::new("cache", "valkey").unwrap();

        let acme_checkout_db = r
            .binding_dialkey(
                Plane::Billing,
                &Scope::app("acme", "checkout").unwrap(),
                &db,
            )
            .unwrap();
        let acme_portal_db = r
            .binding_dialkey(Plane::Billing, &Scope::app("acme", "portal").unwrap(), &db)
            .unwrap();
        let globex_checkout_db = r
            .binding_dialkey(
                Plane::Billing,
                &Scope::app("globex", "checkout").unwrap(),
                &db,
            )
            .unwrap();
        let acme_checkout_cache = r
            .binding_dialkey(
                Plane::Billing,
                &Scope::app("acme", "checkout").unwrap(),
                &cache,
            )
            .unwrap();

        let all = [
            acme_checkout_db.expose_secret(),
            acme_portal_db.expose_secret(),
            globex_checkout_db.expose_secret(),
            acme_checkout_cache.expose_secret(),
        ];
        for (i, x) in all.iter().enumerate() {
            for (j, y) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(x, y, "binding keys must differ across tenant/app/binding");
                }
            }
        }
    }

    #[test]
    fn the_same_binding_in_two_planes_derives_two_different_keys() {
        let r = PlaneRegistry::new()
            .with(Plane::Billing, "k1")
            .with(Plane::Telemetry, "k2");
        let db = Binding::new("db", "postgres").unwrap();
        let scope = Scope::app("acme", "checkout").unwrap();
        assert_ne!(
            r.binding_dialkey(Plane::Billing, &scope, &db)
                .unwrap()
                .expose_secret(),
            r.binding_dialkey(Plane::Telemetry, &scope, &db)
                .unwrap()
                .expose_secret()
        );
    }

    #[test]
    fn a_disabled_plane_cannot_derive_a_binding_key_at_all() {
        // Detach-on-demand, and the reason this is capability isolation: no key, no derivation.
        let mut r = billing_only();
        let db = Binding::new("db", "postgres").unwrap();
        let scope = Scope::app("acme", "checkout").unwrap();
        assert!(r.binding_dialkey(Plane::Billing, &scope, &db).is_ok());
        r.disable(Plane::Billing);
        assert_eq!(
            r.binding_dialkey(Plane::Billing, &scope, &db).unwrap_err(),
            PlaneError::PlaneDisabled(Plane::Billing)
        );
    }

    #[test]
    fn rotating_the_plane_dialkey_revokes_every_derived_binding_at_once() {
        let db = Binding::new("db", "postgres").unwrap();
        let scope = Scope::app("acme", "checkout").unwrap();
        let before = PlaneRegistry::new()
            .with(Plane::Billing, "old-plane-key")
            .binding_dialkey(Plane::Billing, &scope, &db)
            .unwrap();
        let after = PlaneRegistry::new()
            .with(Plane::Billing, "new-plane-key")
            .binding_dialkey(Plane::Billing, &scope, &db)
            .unwrap();
        assert_ne!(before.expose_secret(), after.expose_secret());
    }

    #[test]
    fn a_colon_in_a_binding_is_refused_so_it_cannot_forge_another_binding() {
        // The derivation path is colon-joined; "db:postgres" as a binding name could otherwise
        // collide with binding "db" of service "postgres".
        assert!(matches!(
            Binding::new("db:postgres", "postgres").unwrap_err(),
            PlaneError::SeparatorInScope {
                component: "binding",
                ..
            }
        ));
        assert_eq!(
            Binding::new("", "postgres").unwrap_err(),
            PlaneError::EmptyScope("binding")
        );
        assert_eq!(
            Binding::new("db", "").unwrap_err(),
            PlaneError::EmptyScope("service")
        );
    }

    #[test]
    fn from_env_treats_blank_as_off() {
        // A blank env var is an operator half-configuring; treating it as ON with an empty key
        // would derive a well-known keypair from "" — every deployment sharing one namespace.
        std::env::set_var(Plane::Ops.dialkey_env(), "   ");
        let r = PlaneRegistry::from_env();
        assert!(!r.is_enabled(Plane::Ops));
        std::env::remove_var(Plane::Ops.dialkey_env());
    }
}
