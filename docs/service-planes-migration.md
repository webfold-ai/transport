# Service planes: one implementation in Transport

Operately: `item-140-consolidate-into-Fh0jArskax0dLbxzwWdIso` (Orca item 140).

Source baselines verified against main:
- Transport `d2d46ec40281f4f5ad330197d125ff325d3bbcf0`.
- Standalone `webfold-ai/service-planes` `53c2ffa5fc1aa64e8a3cb0885dbfd7fa8d4a8d42`.
- Hosting `Tasmanian-Cloud/hosting-runtime` `18d02b7b202bcefa2031322db804ff9ef999cd4b`.

`transport::service_planes` is a module of the existing library, not a workspace
crate or compatibility shim. The hosting implementation supplies `resolve_peer`
and the signed-DNS discovery property tests absent from the standalone copy.
All standalone policy/binding tests survive. Discovery uses Transport's existing
`dialkey::resolve`, identity derivation, signed packets and native relay client.
Binding derivation uses `prim::sha256` (both native and fallback backends), keeping
the first 16 digest bytes in lowercase hex. No hosting dependency or fixture is
introduced: synthetic loopback relay fixtures now live with the owning module.

## Consumer change

```rust
use transport::service_planes::{Binding, Plane, PlaneRegistry, Scope};
```

Remove the `service-planes` dependency and pin a published Transport commit
containing this module. Do not depend on a local checkout or on a new shim crate.
The module is available without default features; signed native-relay tests require
`native`. The four planes, service labels, env variable names, secret types,
redacted debug output, off-by-absence policy, queue layout and binding derivation
are unchanged for valid inputs. A missing capability fails before discovery I/O.

## Reserved application `_`

The previous constructors allowed `Scope::app(tenant, "_")`, which named exactly
the same queue and binding namespace as `Scope::tenant(tenant)`. New application
scopes equal to `_` are now rejected with `PlaneError::ReservedAppScope`.
This is deliberately not an escaping or wire-format change. Tenant-wide scopes
still end in `:_`; other valid app names retain their bytes (including whitespace,
which has never been trimmed except to test emptiness).

Static searches of the three baseline source trees found no literal use of
`Scope::app(..., "_")`; this is not an inventory of deployed dynamic configuration
or queue contents. No deployed data was read or changed. Before downstream
cutover, operators must inventory application IDs and provisioned bindings for
`_` in their own estate. If present, stop writes for the affected tenant, assign
a nonreserved application ID, derive/reprovision its resources and explicitly
reconcile the shared old tenant queue under owner approval. The old bytes cannot
identify which entries belonged to the app versus the tenant: automatic rename,
automatic drain, or double-read would risk cross-scope delivery. Keep the old
consumer pinned until that migration is approved and verified. Do not migrate
tenant-wide queues or globally rewrite deployed keys.

## Standalone migration notice (prepared, not a retirement announcement)

Service planes move to `webfold-ai/transport`, module `transport::service_planes`.
Replace imports and the dependency as above; preserve environment configuration
and perform the `_` scope inventory before cutover. A migration is complete only
when the actual consumer tests pass against its published pin. Repository aliases
(including historical Ptyktos and Tasmanian-Cloud URLs) must be audited as well as
the canonical standalone URL. Keep standalone history and its current revision
available until every downstream cutover is verified. Do not archive, merge or
change production as part of this source migration.

## Validation status

Local focused build was refused **before compilation** by the unchanged cargo-slot
memory floor (2144 MB available, 4500 MB required; exit 75). Coordinator is arranging
a serial shared-builder handoff; no passing Rust test result is claimed here yet.
Lockfile addition is the existing published secrecy 0.10.3 record; the builder must
verify `--locked` resolution. Final exact heads, test counts and downstream audit
are recorded in the linked PRs and item 140; retirement is not yet ready.
