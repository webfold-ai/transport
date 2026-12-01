# meshd on the webfold-mesh guest

`meshd` is the pkarr relay (HTTP, 6881) and the authoritative discovery DNS zone (`mesh.internal`,
5353). LAN only. Nothing here deploys anything; these are the steps for whoever does.

## Image: nix, with the Dockerfile as fallback

`nix build .#meshd-oci-layout` is the primary image: reproducible, no token at build time (git
dependencies are flake inputs pinned to the `Cargo.lock` revs), non-root `65532:65532`, entrypoint
`/bin/meshd`, no shell, no curl, no secrets. The `Dockerfile` (both bases pinned by digest) is only for a
builder without nix; it produces the same user, entrypoint and healthcheck.

`flake.nix` inputs must match `Cargo.lock` revs exactly (the build refuses otherwise). When a dependency
pin moves, update the flake input and run `nix flake lock` in the same change.

## Build (on the build box, never on a laptop)

```sh
~/.claude/bin/box-run <worktree> -- nix build .#meshd-oci-layout --print-out-paths --no-link -L
```

The layout's `index.json` holds the manifest digest, known before any push:

```sh
~/.claude/bin/box-run <worktree> -- cat <out-path>/index.json     # manifests[0].digest = sha256:<digest>
```

Record that digest in the PR / task. The image is referred to everywhere as `meshd@sha256:<digest>`.

## Load and ship

```sh
# on the box: write the layout to a docker archive, then ship it to the guest
nix build .#meshd-oci --out-link meshd-oci && scp ... ; ssh root@<guest> 'docker load < meshd-oci'
```

`docker load` gives the image a local tag; the compose file wants the digest. Read the image id on the
guest with `docker image inspect <tag> --format '{{.Id}}'` and confirm it matches the build record, then
tag it `meshd:<short-digest>` for rollback. (The OCI layout manifest digest and the docker image id
differ; keep both in the record.)

## Deploy (by the operator; not done by this change)

Files on the guest in `/opt/webfold-mesh`: `docker-compose.yml` (this directory's), and
`allowed-keys.txt` (one z-base-32 publish key per line; already there, never committed).

```sh
cd /opt/webfold-mesh
MESHD_IMAGE=<local image reference> MESHD_LAN_ADDR=10.0.63.28 docker compose config   # validate
MESHD_IMAGE=<local image reference> MESHD_LAN_ADDR=10.0.63.28 docker compose up -d
```

Both variables are required (compose fails without them). The relay is published on the LAN address
only; DNS on 127.0.0.1. Hardening: non-root, read-only root, `cap_drop: ALL`, `no-new-privileges`,
256 MB / 128 pids, `/tmp` tmpfs `noexec,nosuid,nodev`, self-probing healthcheck, rotated logs.

## Post-deploy checks (all must pass)

```sh
docker inspect wf-meshd --format '{{.State.Health.Status}}'          # healthy
curl -s -o /dev/null -w '%{http_code}\n' http://10.0.63.28:6881/health   # 200 (relay answers on 6881)
ss -ltn 'sport = :6881'        # bound to 10.0.63.28 only, no 0.0.0.0 / [::]
dig +short @127.0.0.1 -p 5353 <zbase32key>.mesh.internal A     # answers, in zone
dig @127.0.0.1 -p 5353 example.com A | grep -c REFUSED          # 1: outside the zone is REFUSED
dig +tcp @127.0.0.1 -p 5353 <zbase32key>.mesh.internal A        # TCP answers too
docker inspect wf-meshd --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.Config.User}}'
```

Records survive a restart (`docker compose restart`, re-run the in-zone query).

## Rollback

Keep the previous image tagged by digest. To roll back: set `MESHD_IMAGE` to the previous
`meshd@sha256:...` (or its local tag), `docker compose up -d`, repeat the checks. The data volume
`meshd-data` is not touched by an image change.

## Tests

`cargo test --test mesh_deploy` (run on the box) pins the compose and Dockerfile hardening.
`docker compose config` on the box is the compose validation.
