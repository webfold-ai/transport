//! `meshctl` - publish or resolve one dialkey service record on a pkarr relay.
//!
//! The dialkey is a shared secret, so it is read from a `0600` file, never from
//! argv (`ps` shows argv). Nothing here prints the dialkey or the derived secret;
//! `publish` prints the public z-base-32 name, `resolve` the verified endpoint.
//!
//! ```text
//! meshctl publish --dialkey-file F --ip 10.7.46.114 --service _kleis._tcp --port 8200 \
//!                  [--meta path=/v1] [--relay http://10.7.46.25:6881]
//! meshctl resolve --dialkey-file F --service _kleis._tcp [--relay ...]
//! meshctl name --dialkey-file F        # the public z-base-32 publish name
//! ```
//!
//! With no `--relay`, `RelayClient::from_env()` reads `PKARR_RELAYS` (the
//! deployment's meshd), falling back to the public relays. Always pass the mesh
//! relay in a private deployment.

use std::collections::HashMap;
use std::net::IpAddr;
use std::process::ExitCode;

use transport::dialkey::{self, DialkeyServiceInfo};
use transport::pkarr::RelayClient;

const USAGE: &str = "usage:\n\
  meshctl publish --dialkey-file F --ip IP --service NAME --port N [--meta k=v]... [--relay URL]...\n\
  meshctl resolve --dialkey-file F --service NAME [--relay URL]...\n\
  meshctl name --dialkey-file F";

fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(D[(b >> 4) as usize] as char);
        out.push(D[(b & 0xf) as usize] as char);
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn meta_json(meta: &HashMap<String, String>) -> String {
    let mut pairs: Vec<String> = meta
        .iter()
        .map(|(k, v)| format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)))
        .collect();
    pairs.sort();
    format!("{{{}}}", pairs.join(","))
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Publish {
        dialkey_file: String,
        ip: IpAddr,
        service: String,
        port: u16,
        meta: Vec<(String, String)>,
        relays: Vec<String>,
    },
    Resolve {
        dialkey_file: String,
        service: String,
        relays: Vec<String>,
    },
    Name {
        dialkey_file: String,
    },
}

fn parse(args: &[String]) -> Result<Command, String> {
    let verb = args.first().ok_or_else(|| USAGE.to_string())?.as_str();
    let mut dialkey_file = None;
    let mut ip = None;
    let mut service = None;
    let mut port = None;
    let mut meta = Vec::new();
    let mut relays = Vec::new();
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--dialkey-file" => dialkey_file = Some(value()?.clone()),
            "--ip" => ip = Some(value()?.parse::<IpAddr>().map_err(|_| "--ip must be an address")?),
            "--service" => service = Some(value()?.clone()),
            "--port" => port = Some(value()?.parse::<u16>().map_err(|_| "--port must be a number")?),
            "--meta" => {
                let kv = value()?;
                let (k, v) = kv.split_once('=').ok_or("--meta must be k=v")?;
                meta.push((k.to_string(), v.to_string()));
            }
            "--relay" => relays.push(value()?.clone()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let dialkey_file = dialkey_file.ok_or("--dialkey-file is required")?;
    if verb == "name" {
        return Ok(Command::Name { dialkey_file });
    }
    let service = service.ok_or("--service is required")?;
    match verb {
        "publish" => Ok(Command::Publish {
            dialkey_file,
            ip: ip.ok_or("--ip is required for publish")?,
            service,
            port: port.ok_or("--port is required for publish")?,
            meta,
            relays,
        }),
        "resolve" => Ok(Command::Resolve { dialkey_file, service, relays }),
        _ => Err(USAGE.to_string()),
    }
}

fn client(relays: &[String]) -> RelayClient {
    if relays.is_empty() {
        RelayClient::from_env()
    } else {
        RelayClient::with_relays(relays.to_vec())
    }
}

fn read_dialkey(path: &str) -> Result<String, String> {
    let value = std::fs::read_to_string(path)
        .map_err(|e| format!("{path}: {e}"))?
        .trim()
        .to_string();
    if value.is_empty() {
        return Err(format!("{path} is empty"));
    }
    Ok(value)
}

fn run(cmd: Command) -> Result<(), String> {
    match cmd {
        Command::Publish { dialkey_file, ip, service, port, meta, relays } => {
            let dialkey = read_dialkey(&dialkey_file)?;
            let metadata: HashMap<String, String> = meta.into_iter().collect();
            let info = DialkeyServiceInfo { service: service.clone(), port, metadata };
            let client = client(&relays);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            rt.block_on(dialkey::publish(&client, &dialkey, ip, &[info]))
                .map_err(|e| format!("publish: {e}"))?;
            println!(
                "{{\"published\":true,\"name\":\"{}\",\"service\":\"{}\",\"port\":{port}}}",
                dialkey::native_keypair(&dialkey).to_z32(),
                json_escape(&service)
            );
            Ok(())
        }
        Command::Name { dialkey_file } => {
            let dialkey = read_dialkey(&dialkey_file)?;
            println!("{}", dialkey::native_keypair(&dialkey).to_z32());
            Ok(())
        }
        Command::Resolve { dialkey_file, service, relays } => {
            let dialkey = read_dialkey(&dialkey_file)?;
            let client = client(&relays);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            match rt.block_on(dialkey::resolve(&client, &dialkey, &service)) {
                Some(s) => {
                    println!(
                        "{{\"service\":\"{}\",\"host\":\"{}\",\"port\":{},\"peer_id\":\"{}\",\"metadata\":{}}}",
                        json_escape(&s.service),
                        json_escape(&s.peer_addr.host),
                        s.peer_addr.port,
                        hex(&s.peer_addr.peer_id),
                        meta_json(&s.metadata)
                    );
                    Ok(())
                }
                None => Err(format!("{} did not resolve under the dialkey", service)),
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("meshctl: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn publish_parses_and_requires_its_pieces() {
        let c = parse(&a(&[
            "publish", "--dialkey-file", "k", "--ip", "10.7.46.114", "--service", "_kleis._tcp",
            "--port", "8200", "--meta", "path=/v1", "--relay", "http://10.7.46.25:6881",
        ]))
        .unwrap();
        assert_eq!(
            c,
            Command::Publish {
                dialkey_file: "k".into(),
                ip: "10.7.46.114".parse().unwrap(),
                service: "_kleis._tcp".into(),
                port: 8200,
                meta: vec![("path".into(), "/v1".into())],
                relays: vec!["http://10.7.46.25:6881".into()],
            }
        );
        assert!(parse(&a(&["publish", "--dialkey-file", "k", "--service", "s", "--port", "1"])).is_err());
        assert!(parse(&a(&["publish", "--dialkey-file", "k", "--ip", "nope", "--service", "s", "--port", "1"])).is_err());
    }

    #[test]
    fn resolve_takes_no_address() {
        assert_eq!(
            parse(&a(&["resolve", "--dialkey-file", "k", "--service", "s"])).unwrap(),
            Command::Resolve { dialkey_file: "k".into(), service: "s".into(), relays: vec![] }
        );
        assert!(parse(&a(&["resolve", "--dialkey-file", "k"])).is_err());
        assert!(parse(&a(&["frobnicate"])).is_err());
        assert_eq!(
            parse(&a(&["name", "--dialkey-file", "k"])).unwrap(),
            Command::Name { dialkey_file: "k".into() }
        );
    }

    #[test]
    fn hex_is_lowercase_pairs() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }
}
