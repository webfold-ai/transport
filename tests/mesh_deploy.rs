//! The mesh guest's deploy files keep their hardening: a regression here is a deploy that would
//! quietly lose a control the running guest relies on. Text checks only (no YAML dependency, no
//! docker); `docker compose config` on the build box is the full validation (deploy/mesh/README.md).

const COMPOSE: &str = include_str!("../deploy/mesh/docker-compose.yml");
const DOCKERFILE: &str = include_str!("../Dockerfile");

/// Non-comment lines, trimmed.
fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn has(text: &str, needle: &str) -> bool {
    lines(text).iter().any(|l| l.contains(needle))
}

#[test]
fn compose_keeps_the_hardening() {
    for need in [
        "read_only: true",
        "cap_drop: [ALL]",
        "no-new-privileges:true",
        "mem_limit: 256m",
        "pids_limit: 128",
        "user: \"65532:65532\"",
        "/tmp:rw,noexec,nosuid,nodev",
    ] {
        assert!(has(COMPOSE, need), "compose lost {need:?}");
    }
    assert!(!has(COMPOSE, "privileged"), "no privileged mode");
    assert!(!has(COMPOSE, "cap_add"), "no added capabilities");
    assert!(!has(COMPOSE, "network_mode"), "no host networking");
}

#[test]
fn ports_are_the_current_ones_and_never_wildcard() {
    let ports: Vec<&str> = lines(COMPOSE)
        .into_iter()
        .filter(|l| l.starts_with("- \"") && l.contains(":5353") || l.contains(":6881:6881"))
        .collect();
    assert_eq!(ports.len(), 3, "relay + DNS udp + DNS tcp: {ports:?}");
    assert!(ports.iter().any(|p| p.contains("${MESHD_LAN_ADDR:?") && p.contains(":6881:6881")));
    assert!(ports.iter().any(|p| p.contains("127.0.0.1:5353:5353/udp")));
    assert!(ports.iter().any(|p| p.contains("127.0.0.1:5353:5353/tcp")));
    // Every published port names a host address; the LAN one has no default that could be a wildcard.
    assert!(!code(COMPOSE).contains("0.0.0.0"), "never a wildcard publish");
    assert!(!code(COMPOSE).contains("MESHD_LAN_ADDR:-"), "no default listen address");
}

#[test]
fn image_has_no_default_tag_and_nothing_secret_is_baked_in() {
    assert!(has(COMPOSE, "image: ${MESHD_IMAGE:?"), "image must be required, by digest");
    assert!(!code(COMPOSE).contains(":latest"));
    // The allowlist is a read-only mount of a file kept on the guest, not part of the image.
    assert!(has(COMPOSE, "./allowed-keys.txt:/etc/meshd/allowed-keys.txt:ro"));
    for l in lines(COMPOSE) {
        let l = l.to_ascii_lowercase();
        assert!(!l.contains("token") && !l.contains("password") && !l.contains("secret"), "{l}");
    }
}

#[test]
fn healthcheck_needs_no_curl() {
    assert!(has(COMPOSE, "/bin/meshd\", \"--healthcheck\""));
    assert!(!code(COMPOSE).contains("curl") && !code(COMPOSE).contains("wget"));
}

#[test]
fn dockerfile_fallback_stays_pinned_and_non_root() {
    let froms: Vec<&str> = lines(DOCKERFILE).into_iter().filter(|l| l.starts_with("FROM ")).collect();
    assert_eq!(froms.len(), 2);
    for f in froms {
        assert!(f.contains("@sha256:"), "base image not pinned by digest: {f}");
    }
    assert!(has(DOCKERFILE, "USER nonroot"));
    assert!(has(DOCKERFILE, "\"--healthcheck\""));
    assert!(!has(DOCKERFILE, "ARG GH_TOKEN") && !has(DOCKERFILE, "ENV GH_TOKEN"));
}

/// The file without comment lines, for "never contains X" checks that comments may legitimately mention.
fn code(text: &str) -> String {
    lines(text).join("\n")
}
