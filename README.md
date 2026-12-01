# transport

![transport](assets/social-card.png)

A Rust library of network building blocks: TCP, TLS, DNS, signed peer keys, gossip and edge routing, in small modules you can take one at a time.

## Status

Research preview, version 0.4.0 (`publish = false`; not on crates.io, use it by git revision). Some features are unfinished; the limits are listed under "Scope and non-goals". `docs/hosting-edge-lift.md` records the test counts for the connectivity services. This README change did not build or run anything (not verified).

## What it does

Most projects use `tokio` and `rustls` (or `hyper` and `reqwest`) and write the rest themselves: a resolver, a connection pool, discovery, and a way to know who the peer is. This crate supplies those parts as separate modules.

The identity part is the dial key. A dial key is an Ed25519 signature over the target's key and address. It travels in the record that names the service. You verify the signature before you connect, so a peer cannot present a key you did not ask for. `peer_id(dialkey)` returns the public key (since 0.2.0; before that it returned the secret seed, see `CHANGELOG.md`).

The `native` feature adds the tokio and rustls adapters and is on by default. With `--no-default-features` those adapters are off, but shared dependencies remain. Every module is small, so you can use `dialkey` without the mesh or `dns` without gossip.

| You need | Module |
|---|---|
| a resolver with caching and a search policy | `dns`, `signed_dns`, `mesh_dns`, `edge_dns`, `dns_health`, `zone_sync` |
| to know who a peer is | `dialkey` |
| publish and subscribe discovery | `gossip`, `discovery`, `pkarr`, `pkarr_relay` |
| TLS, certificates and ACME | `tls_hello`, `certkey`, `x509`, `pem`, `ca_trust`, `ca_policy`, `ca_resilience`, `ct_monitor`, `acme`, `acme_renew`, `quic` (packet codec only) |
| an edge reverse proxy | `edge`, `edge_proxy`, `edge_verify`, `edge_dns` |
| a bastion or control channel | `bastion`, `control` |
| an HTTP client | `http_client`, `http_types` |
| helpers | `base32`, `entropy`, `prim`, `latency`, `provision`, `federation`, `sync`, `native` |

### `meshd`

`meshd` is one process that runs a key-record relay and an authoritative DNS zone, so services can publish and find each other by dial key with no third party:

```text
service  --dialkey::publish-->  meshd :6881   (PUT /<key>, GET /<key>)
anything --DNS---------------->  meshd :5353   _billing._tcp.<key>.mesh.internal  SRV / TXT, <key>.mesh.internal  A
```

Services find it with `PKARR_RELAYS=http://meshd:6881`. Configuration is by environment variables, documented at the top of [`src/bin/meshd.rs`](src/bin/meshd.rs). The relay stores a record only if it is signed by the key in its URL. Sequence numbers only go up, and an older record gets `409`. Body size and key count are limited. Publishing can be restricted to a list of keys. Records persist across restarts and are re-verified on load.

### Connectivity services

The workspace also holds five service packages: `tas-lb` (TCP and UDP forwarding), `tas-dns` (authoritative DNS with DNSSEC), `edge-lb` (HTTP, tunnel and SNI forwarding), `mesh-acl-reconciler` and `console-ws-proxy`. They are separate packages, so plain `cargo build` builds only the library. Dependencies point one way: a hosting layer may depend on this repository, never the reverse. `verification/no-hosting-runtime.py` checks that rule against the Cargo graph and Nix inputs. See [the lift record](docs/hosting-edge-lift.md).

## Quick start

From `Cargo.toml`, the `Dockerfile` and `docker-compose.meshd.yml`. Not verified.

```sh
cargo build                          # default features: tokio and rustls adapters, HTTP client, relay client
cargo build --no-default-features    # library without the tokio and TLS adapters
cargo build -p tas-lb -p tas-dns -p edge-lb -p mesh-acl-reconciler -p console-ws-proxy
docker build --secret id=gh_token,env=GH_TOKEN -t meshd:local .   # see the Dockerfile
```

As a dependency:

```toml
[dependencies]
transport = { git = "https://github.com/webfold-ai/transport", rev = "<pin>" }
```

| Feature | What it adds |
|---|---|
| `native` (default) | tokio and rustls adapters, the HTTP client, the relay client |
| `runtime-tokio` | the tokio-gated modules (`native`, `gossip`, `quic`) |
| `federation` | the pkarr client |
| `fips` | selects the aws-lc FIPS build (needs Go and CMake). This feature alone is not an application certification. |

## Scope and non-goals

- The relay has no authentication on reads or on `PUT` beyond the signature and the allowlist. The client cannot send credentials, so keep the port on a private interface.
- No Mainline DHT.
- The signed-record protocol is not DNSSEC. `tas-dns` provides DNSSEC separately. Its tests do not show that `meshd` records have a validating DNSSEC chain.
- Not a QUIC relay, a bastion or a VPN. `quic` is a packet and frame codec with no connection state machine (no loss recovery or congestion control). The native transport is TCP with its own authenticated handshake. `meshd` does discovery only and does not forward traffic. The services here do not supply NAT traversal or a complete replacement for a mesh VPN.
- OCI images were not built for the lift. Nix evaluation checked metadata only. No production DNS, firewall or enrolment was changed.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).

## Attribution

The key-record relay follows the public pkarr design. Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

## Security contact

Report vulnerabilities privately through GitHub's "Report a vulnerability" form on this repository. See [`SECURITY.md`](SECURITY.md). Do not open a public issue. This crate parses untrusted network input and handles key material, so findings there are in scope.
