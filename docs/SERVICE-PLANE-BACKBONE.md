# The service-plane backbone — index

Decision record: [`adr/0001-iroh-openbao-backbone.md`](adr/0001-iroh-openbao-backbone.md) (ADR 0001, accepted by owner direction 28 Dec 2026). Nothing in it is deployed.

## The decision in one paragraph

Machines, services and agents are **iroh endpoints**: an Ed25519 key generated on the device, addressed by its public key, discovered through pkarr (a self-hosted `iroh-dns-server`, private; never n0's servers), carrying QUIC/TLS traffic. A thin **broker** in front of OpenBao admits an endpoint ID only if it is on the allowlist (an enrolment record in OpenBao KV), logs into OpenBao itself by AppRole, and issues dynamic-first credentials for that endpoint ID only; OpenBao is never exposed over iroh. New devices enrol with **NetBird-style setup keys** (hash stored, expiry, usage limit, auto-groups; two caveats: revocation is by endpoint ID on a separate path, auto-groups apply only at enrolment). **Hickory stays in front** for the zone (`tas-dns`), forwarding discovery names to the `iroh-dns-server`. **Varlock** is the consumer-side projection. **om-hosting-controlplane** stays at the centre as the read-only controller: its signed manifest becomes the enrolment input (a setup key per node entry), its `{plane}:{tenant}:{app}` scheme names the broker's groups and the OpenBao policies, endpoint IDs replace dialkey-derived node identity, its receipts are the audit trail. brush for any shell-shaped step inside Rust; Warpgate for SSH access; OpenSSH 10.6 the floor anywhere SSH is used.

## What replaces what

| Today | Under the backbone | ADR |
|---|---|---|
| `transport::dialkey` / `pkarr` / `meshd` (CT 5466) / `meshctl` (never on main) | iroh endpoint IDs + `iroh-dns-server` + `iroh-relay` — sunset | §3.1 |
| `transport::{native, quic, bastion, control, http_client}` | iroh (noq), Warpgate, reqwest — sunset | §3.1 |
| `transport::service_planes` (item 140) | the broker's allowlist; plane names live on as groups and OpenBao policy names — fold | §3.1, §2.5 |
| `transport::edge_proxy` connector phase | iroh relay + hole-punch — fold | §3.1 |
| `crates/tas-lb`, `tas-dns`, `edge-lb` | public L4, authoritative DNS (DNSSEC, DoT/DoQ/DoH), HTTP/SNI edge — keep; dialkey backends become endpoint IDs | §3.1 |
| `crates/mesh-acl-reconciler` | keep while NetBird stays; gains the broker's enrolment store as a target | §3.1, §3.3 |
| `crates/console-ws-proxy` | keep, re-home with the console; its Kleis ticket check becomes a broker call | §3.1 |
| Kleis secrets face, dialkey leasing, seal, Vault-masquerade wire, OIDC face, `.kvlog` store | OpenBao — sunset | §3.2 |
| Kleis API-key face + relation graph | `webfold-ai/kleis`, carved out of iotadb (only if the product owner keeps it) | §3.2 |
| NetBird (CT 110 / CT 129) | stays as the overlay until Option B exists, if ever | §3.3, §2.4 |
| OpenSSH 9.6p1 on the build box; other hosts unmeasured | OpenSSH ≥ 10.6 on every SSH-terminating host of the backbone | §2.7 |

## Slices

1. Broker slice 1 — `/home/ctown/orca/repos/iroh-broker` (skeleton: `broker`, `broker-proto`; setup-key redemption, allowlist, KV and dynamic issue; in-process iroh tests against a fake OpenBao). Not deployed.
2. Option A — self-hosted `iroh-dns-server` + `iroh-relay` (item 970 IaC fixed); move telos-bridge and oxynote off `meshd`; retire `meshd` and the `meshctl` runbooks.
3. First real consumers — a scoped `iroh-broker` AppRole on `openbao-staging-144`; first dynamic secret (PKI) over iroh; auto-unseal decided; the controller mints setup keys from its manifest and reads broker evidence into receipts.
4. Kleis — move the 0sec console MCP values and Proxmox tokens; carve out or sunset.
5. transport sunset — remove the dialkey stack; keep what the five crates need; v0.6.0.
6. Option B — only if overlay IPs are truly needed; otherwise NetBird stays.

## Related records

- `docs/service-planes-migration.md` (item 140): where `transport::service_planes` came from and the `_` scope reservation the broker keeps.
- `docs/hosting-edge-lift.md`: the one-home record for the five crates.
- `Tasmanian-Cloud/hosting-runtime` `deploy/service-identity/` (item 818): the AppRole + Varlock + `LoadCredential` consumer layer the first enrolled consumers run.
- `Tasmanian-Cloud/om-hosting-controlplane`: the controller (read-only), `DIALKEY-RECIPE.md`, the live receipt.
