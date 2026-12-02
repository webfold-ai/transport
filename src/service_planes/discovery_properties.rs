//! SYNTHETIC signed-DNS fixtures over a real loopback HTTP relay.
//! The checker exercises the production registry, RelayClient, signature verification,
//! namespace derivation and DNS parsing. Mutations are made to resolve_peer itself,
//! not to a parallel model of its behaviour.

use super::{Plane, PlaneError, PlaneRegistry};
use crate as transport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::dialkey::{build_packet, DialkeyServiceInfo};
use transport::pkarr::RelayClient;
use transport::signed_dns::SignedPacket;

struct FixtureRelay(tokio::task::JoinHandle<()>);

impl Drop for FixtureRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn fixture_relay(packets: Vec<SignedPacket>) -> Result<(RelayClient, FixtureRelay), String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let Ok(n) = stream.read(&mut buf).await else {
                    break;
                };
                if n == 0 || request.len() > 8192 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            let text = String::from_utf8_lossy(&request);
            let path = text.split_whitespace().nth(1).unwrap_or("");
            let packet = packets
                .iter()
                .find(|p| path == format!("/{}", p.public_key().to_z32()));
            let (status, body) = match packet {
                Some(p) => ("200 OK", p.to_relay_bytes()),
                None => ("404 Not Found", Vec::new()),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            if stream.write_all(head.as_bytes()).await.is_ok() {
                let _ = stream.write_all(&body).await;
            }
            let _ = stream.shutdown().await;
        }
    });
    Ok((
        RelayClient::with_relays(vec![format!("http://{address}")]),
        FixtureRelay(task),
    ))
}

/// One checker for the real implementation and both source-level mutants.
/// Positive controls prevent "everything is absent" from satisfying isolation.
async fn check_discovery_scoping() -> Result<(), String> {
    for seed in 0..16_u16 {
        let billing_key = format!("synthetic-billing-{seed}");
        let telemetry_key = format!("synthetic-telemetry-{seed}");
        // Both labels exist in both namespaces: removing the plane capability check
        // must not hide behind a missing telemetry label in the billing namespace.
        let records = |port| {
            vec![
                DialkeyServiceInfo {
                    service: Plane::Billing.service().into(),
                    port,
                    metadata: Default::default(),
                },
                DialkeyServiceInfo {
                    service: Plane::Telemetry.service().into(),
                    port,
                    metadata: Default::default(),
                },
            ]
        };
        let billing_port = 8000 + seed;
        let telemetry_port = 9000 + seed;
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let packets = vec![
            build_packet(&billing_key, ip, &records(billing_port), 1).map_err(|e| e.to_string())?,
            build_packet(&telemetry_key, ip, &records(telemetry_port), 1)
                .map_err(|e| e.to_string())?,
        ];
        let (client, _relay) = fixture_relay(packets).await?;
        let billing_only = PlaneRegistry::new().with(Plane::Billing, billing_key.clone());
        let billing = billing_only
            .resolve_peer(Plane::Billing, &client)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("billing positive control did not resolve")?;
        if billing.peer_addr.port != billing_port
            || billing.peer_addr.peer_id != transport::dialkey::peer_id(&billing_key)
        {
            return Err("billing resolved in the wrong namespace".into());
        }
        match billing_only.resolve_peer(Plane::Telemetry, &client).await {
            Err(PlaneError::PlaneDisabled(Plane::Telemetry)) => {}
            _ => return Err("billing-only process addressed the telemetry plane".into()),
        }
        let both = billing_only.with(Plane::Telemetry, telemetry_key.clone());
        let telemetry = both
            .resolve_peer(Plane::Telemetry, &client)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("telemetry positive control did not resolve")?;
        if telemetry.peer_addr.port != telemetry_port
            || telemetry.peer_addr.peer_id != transport::dialkey::peer_id(&telemetry_key)
            || telemetry.peer_addr.peer_id == billing.peer_addr.peer_id
        {
            return Err("telemetry resolved in the wrong namespace".into());
        }
    }
    Ok(())
}

#[tokio::test]
async fn all_four_signed_namespaces_remain_isolated() -> Result<(), String> {
    let keys = Plane::ALL.map(|plane| format!("synthetic-four-plane-{}", plane.token()));
    let mut packets = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        // Every namespace advertises every label: capability bypass cannot masquerade as absence.
        let records = Plane::ALL.map(|plane| DialkeyServiceInfo {
            service: plane.service().into(),
            port: 10000 + index as u16,
            metadata: Default::default(),
        });
        packets.push(
            build_packet(key, std::net::Ipv4Addr::LOCALHOST.into(), &records, 1)
                .map_err(|e| e.to_string())?,
        );
    }
    let (client, _relay) = fixture_relay(packets).await?;
    for (index, plane) in Plane::ALL.into_iter().enumerate() {
        let registry = PlaneRegistry::new().with(plane, keys[index].clone());
        let peer = registry
            .resolve_peer(plane, &client)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("enabled plane did not resolve")?;
        assert_eq!(
            peer.peer_addr.peer_id,
            transport::dialkey::peer_id(&keys[index])
        );
        assert_eq!(peer.peer_addr.port, 10000 + index as u16);
        for other in Plane::ALL.into_iter().filter(|p| *p != plane) {
            assert!(matches!(registry.resolve_peer(other, &client).await,
                Err(PlaneError::PlaneDisabled(p)) if p == other));
        }
    }
    Ok(())
}

#[tokio::test]
async fn signed_discovery_scoping_property() -> Result<(), String> {
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        check_discovery_scoping(),
    )
    .await
    .map_err(|e| e.to_string())?
}
