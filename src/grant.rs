//! T5: the grant record per `(agent, host, capability)`.
//!
//! The dial keys in [`crate::dialkey`] carry an identity, not a permission: a
//! dialkey has no capability, scope, expiry or revocation field. The two
//! grant-shaped seams the architecture doc names are the bastion's per-peer
//! table ([`crate::bastion`]: `grant(port, peer, label, ttl)`, `revoke`,
//! `is_allowed` - default deny, TTL, in memory, keyed by port and peer) and the
//! service-plane derivation ([`crate::service_planes`]: rotating a parent
//! revokes every child at once). Neither is keyed by agent or host.
//!
//! This module is that missing record, and nothing more: a grant is a value
//! with an agent, a host, a capability, an issuer, an epoch and an expiry. It
//! carries **no credential material** - the secret a grant is about is
//! delivered by the existing slot and issuance path, never by the record. The
//! table is the resolver: [`GrantTable::resolve`] is default deny, enforces the
//! expiry and the current epoch, and a revocation is the record's removal plus
//! the [`Revocation`] row that says when and at which epoch it happened.
//!
//! Issuance is a publish and resolution is a resolve in the mesh sense; this
//! module owns the record and the table's semantics, while the publish/resolve
//! transport is [`crate::dialkey`]'s. A record is one canonical line
//! ([`GrantRecord::encode`]) so two hosts comparing grants compare bytes, and
//! its [`GrantRecord::digest`] is the rotation identity: a rotated grant has a
//! different digest.

use std::collections::BTreeMap;

use crate::prim::sha256;

/// The record format this module writes and the only one it reads.
pub const GRANT_FORMAT: u32 = 1;

/// Separator of the canonical wire form. A field carrying it is refused, so a
/// record cannot be ambiguous.
const SEP: char = '|';

/// One grant's identity: what it is for. A grant is per agent, per host, per
/// capability - never per agent alone.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantKey {
    /// The principal the grant is issued to (a lane, a bot, an operator).
    pub agent: String,
    /// The host the capability is exercised on.
    pub host: String,
    /// What may be done, e.g. `box-login`, `node-root`, `fleet-agent`.
    pub capability: String,
}

impl GrantKey {
    pub fn new(
        agent: impl Into<String>,
        host: impl Into<String>,
        capability: impl Into<String>,
    ) -> Self {
        Self {
            agent: agent.into(),
            host: host.into(),
            capability: capability.into(),
        }
    }
}

/// One grant record, as issued.
///
/// `epoch` is the table epoch it was issued under: a later epoch refuses it
/// (rotation is revoke-everything-at-once, the service-plane mechanism). `lane`
/// is the lane the issuer acted for, when the issuer is a lane; it is
/// provenance, not authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    pub format: u32,
    pub grant_id: String,
    pub key: GrantKey,
    pub issuer: String,
    pub lane: Option<String>,
    pub epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl GrantRecord {
    /// The canonical one-line wire form. Every field is checked by
    /// [`GrantRecord::decode`]; the record carries ids, names and epochs, never
    /// a credential value.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}{SEP}{}{SEP}{}{SEP}{}{SEP}{}{SEP}{}{SEP}{}{SEP}{}{SEP}{}{SEP}{}",
            self.format,
            self.grant_id,
            self.key.agent,
            self.key.host,
            self.key.capability,
            self.issuer,
            self.lane.as_deref().unwrap_or(""),
            self.epoch,
            self.issued_at,
            self.expires_at,
        )
    }

    /// Read the one-line form, refusing anything this module did not write.
    pub fn decode(line: &str) -> Result<Self, GrantError> {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let fields: Vec<&str> = line.split(SEP).collect();
        if fields.len() != 10 {
            return Err(GrantError::Malformed("a grant is ten fields"));
        }
        let format: u32 = fields[0]
            .parse()
            .map_err(|_| GrantError::Malformed("format is not a number"))?;
        if format != GRANT_FORMAT {
            return Err(GrantError::UnknownFormat(format));
        }
        let number = |s: &str, what: &'static str| -> Result<u64, GrantError> {
            s.parse().map_err(|_| GrantError::Malformed(what))
        };
        let record = Self {
            format,
            grant_id: fields[1].to_owned(),
            key: GrantKey::new(fields[2], fields[3], fields[4]),
            issuer: fields[5].to_owned(),
            lane: (!fields[6].is_empty()).then(|| fields[6].to_owned()),
            epoch: number(fields[7], "epoch is not a number")?,
            issued_at: number(fields[8], "issued_at is not a number")?,
            expires_at: number(fields[9], "expires_at is not a number")?,
        };
        record.validate()?;
        Ok(record)
    }

    /// The record's identity digest: two grants with the same digest are the
    /// same grant; a rotation (a new epoch, a new id) changes it.
    #[must_use]
    pub fn digest(&self) -> String {
        let digest = sha256(self.encode().as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A record is well formed when every identity field is present, none
    /// carries the separator or a line break, and the expiry is after the issue.
    pub fn validate(&self) -> Result<(), GrantError> {
        if self.format != GRANT_FORMAT {
            return Err(GrantError::UnknownFormat(self.format));
        }
        for (name, value) in [
            ("grant_id", self.grant_id.as_str()),
            ("agent", self.key.agent.as_str()),
            ("host", self.key.host.as_str()),
            ("capability", self.key.capability.as_str()),
            ("issuer", self.issuer.as_str()),
        ] {
            check_field(name, value)?;
        }
        if let Some(lane) = &self.lane {
            check_field("lane", lane)?;
        }
        if self.expires_at <= self.issued_at {
            return Err(GrantError::Malformed("expires_at is not after issued_at"));
        }
        Ok(())
    }

    #[must_use]
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

fn check_field(name: &'static str, value: &str) -> Result<(), GrantError> {
    if value.is_empty() {
        return Err(GrantError::Empty(name));
    }
    if value.contains(SEP) || value.contains('\n') || value.contains('\r') {
        return Err(GrantError::Malformed(name));
    }
    Ok(())
}

/// A revocation row: the grant that was withdrawn, its key, the epoch it was
/// issued under and when it was withdrawn. It outlives the record so a reader
/// can still say *why* a lane stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub grant_id: String,
    pub key: GrantKey,
    pub epoch: u64,
    pub revoked_at: u64,
}

/// Why a grant operation was refused. Every variant names the fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    Empty(&'static str),
    Malformed(&'static str),
    UnknownFormat(u32),
    /// No record for the key.
    NoGrant,
    /// The record exists but its expiry has passed.
    Expired {
        grant_id: String,
        expires_at: u64,
    },
    /// The record was issued under an older epoch and rotation has revoked it.
    StaleEpoch {
        grant_id: String,
        record: u64,
        current: u64,
    },
    /// A live grant already exists for this key.
    AlreadyGranted {
        grant_id: String,
    },
    Overflow,
}

impl std::fmt::Display for GrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty(field) => write!(f, "grant: `{field}` is empty"),
            Self::Malformed(what) => write!(f, "grant: {what}"),
            Self::UnknownFormat(format) => write!(f, "grant: unknown format {format}"),
            Self::NoGrant => f.write_str("grant: no grant for this agent, host and capability"),
            Self::Expired {
                grant_id,
                expires_at,
            } => write!(f, "grant `{grant_id}` expired at {expires_at}"),
            Self::StaleEpoch {
                grant_id,
                record,
                current,
            } => write!(
                f,
                "grant `{grant_id}` was issued at epoch {record}; the table is at epoch {current}"
            ),
            Self::AlreadyGranted { grant_id } => {
                write!(f, "grant `{grant_id}` already covers this key")
            }
            Self::Overflow => f.write_str("grant: expiry overflowed"),
        }
    }
}

impl std::error::Error for GrantError {}

/// The grant table: the records, the epoch and the revocation log.
///
/// Default deny is the type's initial state: a new table has no records, so
/// every key is [`GrantError::NoGrant`] until [`GrantTable::issue`] is called.
#[derive(Clone, Debug)]
pub struct GrantTable {
    epoch: u64,
    records: BTreeMap<GrantKey, GrantRecord>,
    revocations: Vec<Revocation>,
    sequence: u64,
}

impl Default for GrantTable {
    fn default() -> Self {
        Self::new(0)
    }
}

impl GrantTable {
    #[must_use]
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            records: BTreeMap::new(),
            revocations: Vec::new(),
            sequence: 0,
        }
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub fn revocations(&self) -> &[Revocation] {
        &self.revocations
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Issue a grant for `key`, valid `ttl_secs` from `now`, under the current
    /// epoch. `issuer` is the granting identity and `lane` the lane it acted
    /// for (provenance only). A key with a live record is refused rather than
    /// silently replaced: replacing is revoke-then-issue, and the revocation
    /// stays visible.
    pub fn issue(
        &mut self,
        issuer: &str,
        lane: Option<&str>,
        key: GrantKey,
        ttl_secs: u64,
        now: u64,
    ) -> Result<GrantRecord, GrantError> {
        check_field("issuer", issuer)?;
        if let Some(lane) = lane {
            check_field("lane", lane)?;
        }
        check_field("agent", &key.agent)?;
        check_field("host", &key.host)?;
        check_field("capability", &key.capability)?;
        if ttl_secs == 0 {
            return Err(GrantError::Malformed("ttl is zero"));
        }
        if let Some(existing) = self.records.get(&key) {
            if existing.epoch == self.epoch && !existing.is_expired(now) {
                return Err(GrantError::AlreadyGranted {
                    grant_id: existing.grant_id.clone(),
                });
            }
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(GrantError::Overflow)?;
        self.sequence += 1;
        let record = GrantRecord {
            format: GRANT_FORMAT,
            grant_id: format!("g-{}-{:04}", self.epoch, self.sequence),
            key: key.clone(),
            issuer: issuer.to_owned(),
            lane: lane.map(str::to_owned),
            epoch: self.epoch,
            issued_at: now,
            expires_at,
        };
        record.validate()?;
        self.records.insert(key, record.clone());
        Ok(record)
    }

    /// Withdraw a grant by id. The record goes and a [`Revocation`] row stays.
    pub fn revoke(&mut self, grant_id: &str, now: u64) -> Result<Revocation, GrantError> {
        let key = self
            .records
            .iter()
            .find(|(_, record)| record.grant_id == grant_id)
            .map(|(key, _)| key.clone())
            .ok_or(GrantError::NoGrant)?;
        let record = self
            .records
            .remove(&key)
            .expect("the key came from this map");
        let revocation = Revocation {
            grant_id: record.grant_id,
            key,
            epoch: record.epoch,
            revoked_at: now,
        };
        self.revocations.push(revocation.clone());
        Ok(revocation)
    }

    /// Rotate the table: every record issued under an older epoch is now stale,
    /// and a stale record is refused by [`GrantTable::resolve`] before its
    /// expiry is even considered. Returns the new epoch.
    pub fn rotate(&mut self) -> u64 {
        self.epoch += 1;
        self.epoch
    }

    /// Resolve a grant: default deny, then the epoch, then the expiry.
    pub fn resolve(&self, key: &GrantKey, now: u64) -> Result<&GrantRecord, GrantError> {
        let record = self.records.get(key).ok_or(GrantError::NoGrant)?;
        if record.epoch != self.epoch {
            return Err(GrantError::StaleEpoch {
                grant_id: record.grant_id.clone(),
                record: record.epoch,
                current: self.epoch,
            });
        }
        if record.is_expired(now) {
            return Err(GrantError::Expired {
                grant_id: record.grant_id.clone(),
                expires_at: record.expires_at,
            });
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(agent: &str, host: &str, capability: &str) -> GrantKey {
        GrantKey::new(agent, host, capability)
    }

    #[test]
    fn a_fresh_table_has_no_grant_for_anyone() {
        let table = GrantTable::default();
        assert!(table.is_empty());
        for capability in ["box-login", "node-root", "fleet-agent"] {
            assert_eq!(
                table.resolve(&key("lane-1", "host-a", capability), 100),
                Err(GrantError::NoGrant),
                "{capability} was granted by an empty table"
            );
        }
    }

    #[test]
    fn an_issued_grant_permits_exactly_its_key() {
        let mut table = GrantTable::default();
        let k = key("lane-1", "host-a", "node-root");
        let record = table
            .issue("owner", Some("lane-1"), k.clone(), 60, 100)
            .unwrap();
        assert_eq!(record.epoch, 0);
        assert_eq!(table.resolve(&k, 100).unwrap().grant_id, record.grant_id);

        for other in [
            key("lane-2", "host-a", "node-root"),
            key("lane-1", "host-b", "node-root"),
            key("lane-1", "host-a", "fleet-agent"),
        ] {
            assert_eq!(table.resolve(&other, 100), Err(GrantError::NoGrant));
        }
    }

    #[test]
    fn a_grant_expires_at_its_ttl() {
        let mut table = GrantTable::default();
        let k = key("lane-1", "host-a", "box-login");
        let record = table.issue("owner", None, k.clone(), 10, 100).unwrap();
        assert!(table.resolve(&k, 109).is_ok());
        assert_eq!(
            table.resolve(&k, 110),
            Err(GrantError::Expired {
                grant_id: record.grant_id.clone(),
                expires_at: 110
            })
        );
    }

    #[test]
    fn a_revoked_grant_is_gone_and_the_revocation_is_visible() {
        let mut table = GrantTable::default();
        let k = key("lane-1", "host-a", "fleet-agent");
        let record = table.issue("owner", None, k.clone(), 60, 100).unwrap();
        let revocation = table.revoke(&record.grant_id, 120).unwrap();
        assert_eq!(revocation.grant_id, record.grant_id);
        assert_eq!(revocation.epoch, 0);
        assert_eq!(revocation.revoked_at, 120);
        assert_eq!(table.resolve(&k, 121), Err(GrantError::NoGrant));
        assert_eq!(table.revocations(), &[revocation]);
        assert_eq!(
            table.revoke(&record.grant_id, 122),
            Err(GrantError::NoGrant)
        );
    }

    #[test]
    fn rotation_makes_every_old_grant_stale_and_a_new_one_works() {
        let mut table = GrantTable::default();
        let k = key("lane-1", "host-a", "node-root");
        let old = table.issue("owner", None, k.clone(), 600, 100).unwrap();
        assert_eq!(table.rotate(), 1);
        assert_eq!(
            table.resolve(&k, 101),
            Err(GrantError::StaleEpoch {
                grant_id: old.grant_id.clone(),
                record: 0,
                current: 1
            })
        );
        // The stale record still exists: rotation refuses it rather than hiding it.
        assert_eq!(table.len(), 1);
        let new = table.issue("owner", None, k.clone(), 600, 101).unwrap();
        assert_eq!(new.epoch, 1);
        assert_eq!(table.resolve(&k, 101).unwrap().grant_id, new.grant_id);
        assert_ne!(old.digest(), new.digest());
    }

    #[test]
    fn a_grant_round_trips_through_its_wire_form() {
        let mut table = GrantTable::default();
        let record = table
            .issue(
                "owner",
                Some("lane-1"),
                key("lane-1", "host-a", "box-login"),
                60,
                100,
            )
            .unwrap();
        let line = record.encode();
        assert_eq!(GrantRecord::decode(&line), Ok(record.clone()));
        assert_eq!(
            GrantRecord::decode(&format!("{line}\n")),
            Ok(record.clone())
        );
        assert_eq!(record.digest().len(), 64);
        let other = table
            .issue("owner", None, key("lane-2", "host-a", "box-login"), 60, 100)
            .unwrap();
        assert_ne!(record.digest(), other.digest());
    }

    #[test]
    fn a_record_with_a_bad_field_is_refused() {
        let mut table = GrantTable::default();
        let record = table
            .issue("owner", None, key("lane-1", "host-a", "box-login"), 60, 100)
            .unwrap();
        let mut bad = record.clone();
        bad.key.host = "host|a".to_owned();
        assert_eq!(bad.validate(), Err(GrantError::Malformed("host")));
        assert_eq!(bad.encode().split(SEP).count(), 11);
        assert_eq!(
            GrantRecord::decode(&bad.encode()),
            Err(GrantError::Malformed("a grant is ten fields"))
        );
        assert_eq!(
            GrantRecord::decode("1|g|a|b|c|d||0|1|2|3"),
            Err(GrantError::Malformed("a grant is ten fields"))
        );
        assert_eq!(
            GrantRecord::decode("9|g|a|b|c|d||0|1|2"),
            Err(GrantError::UnknownFormat(9))
        );
    }

    #[test]
    fn a_grant_carries_no_credential_value() {
        let mut table = GrantTable::default();
        let record = table
            .issue("owner", None, key("lane-1", "host-a", "node-root"), 60, 100)
            .unwrap();
        // Every field is an id, a name or a number; there is no secret field to fill.
        let line = record.encode();
        let fields: Vec<&str> = line.split(SEP).collect();
        assert_eq!(fields.len(), 10);
        assert_eq!(fields[4], "node-root");
        assert!(record.lane.is_none());
    }

    #[test]
    fn a_live_duplicate_is_refused_and_an_expired_one_is_reissued() {
        let mut table = GrantTable::default();
        let k = key("lane-1", "host-a", "box-login");
        let first = table.issue("owner", None, k.clone(), 10, 100).unwrap();
        assert_eq!(
            table.issue("owner", None, k.clone(), 10, 105),
            Err(GrantError::AlreadyGranted {
                grant_id: first.grant_id.clone()
            })
        );
        let second = table.issue("owner", None, k, 10, 111).unwrap();
        assert_ne!(first.grant_id, second.grant_id);
    }

    #[test]
    fn an_empty_field_or_zero_ttl_is_refused() {
        let mut table = GrantTable::default();
        assert_eq!(
            table.issue("", None, key("lane-1", "host-a", "box-login"), 10, 100),
            Err(GrantError::Empty("issuer"))
        );
        assert_eq!(
            table.issue("owner", None, key("", "host-a", "box-login"), 10, 100),
            Err(GrantError::Empty("agent"))
        );
        assert_eq!(
            table.issue("owner", None, key("lane-1", "host-a", "box-login"), 0, 100),
            Err(GrantError::Malformed("ttl is zero"))
        );
        assert_eq!(
            table.issue(
                "owner",
                None,
                key("lane-1", "host-a", "box-login"),
                u64::MAX,
                100
            ),
            Err(GrantError::Overflow)
        );
    }
}
