//! `alpha-authority-node`: `openraft` + SQLite WAL + `NodeCert`-authenticated Raft transport
//! for Alpha authority clusters (`F2-1`, `F2-2`, `F2-5`).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_authority::{
    AuthorityCommand, AuthorityError, AuthorityGroup, AuthorityResponse, AuthoritySigner,
};
use alpha_crypto::{
    aead_decrypt, aead_encrypt, blake3_derive_key, blake3_hash, ed25519_public_key,
    ed25519_sign_domain, ed25519_verify_domain_strict, random_nonce, Clock, Plaintext, Rng,
    SecretKey, SUITE_ID_V1, XCHACHA_NONCE_LEN,
};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, NodeCert, RaftLogPos, RefLogEntry,
    SequencedRefLogEntry, SignedObject,
};
use alpha_net::p2p::validate_node_cert;
use openraft::error::{InstallSnapshotError, NetworkError, RPCError, RaftError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{
    Adaptor, LogState, RaftLogReader, RaftSnapshotBuilder, RaftStorage, Snapshot, SnapshotMeta,
};
use openraft::{
    BasicNode, Config, Entry, EntryPayload, LogId, OptionalSend, Raft, StorageError,
    StorageIOError, StoredMembership, Vote,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DOMAIN_STANDBY_TAKEOVER: &str = "alpha/v1/sig/standby-takeover";
const AAD_AUTHORITY_BACKUP: &[u8] = b"alpha/v1/authority-backup";
const MAX_RPC_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct WallClock;
impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(1_766_000_000_000)
    }
}

struct OsRng;
impl Rng for OsRng {
    fn fill(&mut self, dest: &mut [u8]) {
        let mut s = WallClock.now_ms();
        for b in dest {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *b = (s >> 24) as u8;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityNodeError {
    #[error("ALPHA-E-GOV-201: authority node storage error: {0}")]
    Storage(String),
    #[error("ALPHA-E-GOV-202: authority node raft error: {0}")]
    Raft(String),
    #[error("ALPHA-E-GOV-203: authority node transport error: {0}")]
    Transport(String),
    #[error("ALPHA-E-GOV-204: {0}")]
    Authority(#[from] AuthorityError),
    #[error("ALPHA-E-GOV-205: standby takeover certificate invalid")]
    InvalidStandbyCert,
    #[error("ALPHA-E-GOV-206: authority backup corrupted or authentication failed")]
    BackupInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftCommandPayload {
    pub cbor_bytes: Vec<u8>,
}

impl fmt::Display for RaftCommandPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RaftCommandPayload({} bytes)", self.cbor_bytes.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftResponsePayload {
    pub accepted: bool,
    pub data: Vec<u8>,
    pub error: Option<String>,
}

openraft::declare_raft_types!(
    pub AlphaRaftTypeConfig:
        D = RaftCommandPayload,
        R = RaftResponsePayload,
        NodeId = u64,
        Node = BasicNode,
        Entry = Entry<AlphaRaftTypeConfig>,
        SnapshotData = Cursor<Vec<u8>>,
);

/// Offline-signed standby takeover certificate for solo authority continuity (`F2-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandbyTakeoverCert {
    pub standby_node_id: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub authority_root_pk: [u8; 32],
    pub signature: Vec<u8>,
}

impl StandbyTakeoverCert {
    pub fn sign(
        recovery_secret: &SecretKey,
        standby_node_id: [u8; 32],
        not_before: u64,
        not_after: u64,
    ) -> Result<Self, AuthorityNodeError> {
        let authority_root_pk = ed25519_public_key(recovery_secret);
        let body = encode_canonical(&CborValue::Array(vec![
            CborValue::Bytes(standby_node_id.to_vec()),
            CborValue::Unsigned(not_before),
            CborValue::Unsigned(not_after),
        ]))
        .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        let sig = ed25519_sign_domain(SUITE_ID_V1, DOMAIN_STANDBY_TAKEOVER, recovery_secret, &body)
            .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        Ok(Self {
            standby_node_id,
            not_before,
            not_after,
            authority_root_pk,
            signature: sig.to_vec(),
        })
    }

    pub fn verify(&self, now_ms: u64) -> Result<(), AuthorityNodeError> {
        if now_ms < self.not_before || now_ms > self.not_after {
            return Err(AuthorityNodeError::InvalidStandbyCert);
        }
        let body = encode_canonical(&CborValue::Array(vec![
            CborValue::Bytes(self.standby_node_id.to_vec()),
            CborValue::Unsigned(self.not_before),
            CborValue::Unsigned(self.not_after),
        ]))
        .map_err(|_| AuthorityNodeError::InvalidStandbyCert)?;
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| AuthorityNodeError::InvalidStandbyCert)?;
        ed25519_verify_domain_strict(
            SUITE_ID_V1,
            DOMAIN_STANDBY_TAKEOVER,
            &self.authority_root_pk,
            &body,
            &sig,
        )
        .map_err(|_| AuthorityNodeError::InvalidStandbyCert)
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedSmSnapshot {
    meta: SnapshotMeta<u64, BasicNode>,
    data: Vec<u8>,
}

/// SQLite WAL-backed Raft log & state machine storage (`F2-1`).
#[derive(Clone)]
pub struct SqliteRaftStorage {
    conn: Arc<Mutex<Connection>>,
    group: Arc<Mutex<AuthorityGroup<WallClock>>>,
    last_applied: Arc<Mutex<Option<LogId<u64>>>>,
    last_membership: Arc<Mutex<StoredMembership<u64, BasicNode>>>,
    snapshot_idx: Arc<Mutex<u64>>,
}

impl SqliteRaftStorage {
    pub fn open(
        path: &Path,
        authority_root_pk: [u8; 32],
        signer_pks: Vec<[u8; 32]>,
        quorum_threshold: usize,
    ) -> Result<Self, AuthorityNodeError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        }
        let conn =
            Connection::open(path).map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS raft_meta (
               k TEXT PRIMARY KEY,
               v BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS raft_logs (
               idx INTEGER PRIMARY KEY,
               entry_json BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sm_snapshot (
               id INTEGER PRIMARY KEY CHECK (id = 1),
               snap_json BLOB NOT NULL
             );",
        )
        .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;

        let last_applied: Option<LogId<u64>> = conn
            .query_row(
                "SELECT v FROM raft_meta WHERE k = 'last_applied'",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?
            .and_then(|b: Vec<u8>| serde_json::from_slice(&b).ok());

        let last_membership: StoredMembership<u64, BasicNode> = conn
            .query_row(
                "SELECT v FROM raft_meta WHERE k = 'last_membership'",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?
            .and_then(|b: Vec<u8>| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        let snap_bytes: Option<Vec<u8>> = conn
            .query_row("SELECT snap_json FROM sm_snapshot WHERE id = 1", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()
            .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;

        let group = if let Some(raw) = snap_bytes {
            let parsed: PersistedSmSnapshot = serde_json::from_slice(&raw)
                .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
            AuthorityGroup::import_snapshot_bytes(WallClock, &parsed.data, Vec::new())?
        } else {
            AuthorityGroup::new_signer_less(
                WallClock,
                authority_root_pk,
                signer_pks,
                quorum_threshold,
            )?
        };

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            group: Arc::new(Mutex::new(group)),
            last_applied: Arc::new(Mutex::new(last_applied)),
            last_membership: Arc::new(Mutex::new(last_membership)),
            snapshot_idx: Arc::new(Mutex::new(0)),
        })
    }

    pub fn get_reflog_entries(
        &self,
        project_id: &[u8; 16],
        since_seq: u64,
        limit: usize,
    ) -> Vec<Vec<u8>> {
        self.group
            .lock()
            .map(|g| g.get_reflog_entries(project_id, since_seq, limit))
            .unwrap_or_default()
    }

    pub fn export_group_bytes(&self) -> Result<Vec<u8>, AuthorityNodeError> {
        let g = self
            .group
            .lock()
            .map_err(|_| AuthorityNodeError::Storage("group mutex poisoned".into()))?;
        Ok(g.export_snapshot_bytes()?)
    }

    #[allow(clippy::result_large_err)]
    fn get_meta<T: serde::de::DeserializeOwned>(
        conn: &Connection,
        key: &str,
    ) -> Result<Option<T>, StorageError<u64>> {
        let raw: Option<Vec<u8>> = conn
            .query_row("SELECT v FROM raft_meta WHERE k = ?1", params![key], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()
            .map_err(|e| StorageIOError::read(&e))?;
        match raw {
            Some(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| StorageIOError::read(&e).into()),
            None => Ok(None),
        }
    }

    #[allow(clippy::result_large_err)]
    fn set_meta<T: Serialize>(
        conn: &Connection,
        key: &str,
        val: &T,
    ) -> Result<(), StorageError<u64>> {
        let raw = serde_json::to_vec(val).map_err(|e| StorageIOError::write(&e))?;
        conn.execute(
            "INSERT INTO raft_meta (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, raw],
        )
        .map_err(|e| StorageIOError::write(&e))?;
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn persist_sm_meta(&self) -> Result<(), StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::write(&std::io::Error::other("mutex poisoned")))?;
        let la = *self
            .last_applied
            .lock()
            .map_err(|_| StorageIOError::write(&std::io::Error::other("mutex poisoned")))?;
        let lm = self
            .last_membership
            .lock()
            .map_err(|_| StorageIOError::write(&std::io::Error::other("mutex poisoned")))?
            .clone();
        Self::set_meta(&conn, "last_applied", &la)?;
        Self::set_meta(&conn, "last_membership", &lm)?;
        Ok(())
    }
}

impl RaftLogReader<AlphaRaftTypeConfig> for SqliteRaftStorage {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<AlphaRaftTypeConfig>>, StorageError<u64>> {
        let start = match range.start_bound() {
            std::ops::Bound::Included(&n) => n,
            std::ops::Bound::Excluded(&n) => n.saturating_add(1),
            std::ops::Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            std::ops::Bound::Included(&n) => n,
            std::ops::Bound::Excluded(&n) => n.saturating_sub(1),
            std::ops::Bound::Unbounded => u64::MAX,
        };
        if start > end {
            return Ok(Vec::new());
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::read_logs(&std::io::Error::other("mutex poisoned")))?;
        let mut stmt = conn
            .prepare(
                "SELECT entry_json FROM raft_logs WHERE idx >= ?1 AND idx <= ?2 ORDER BY idx ASC",
            )
            .map_err(|e| StorageIOError::read_logs(&e))?;
        let rows = stmt
            .query_map(params![start as i64, end as i64], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .map_err(|e| StorageIOError::read_logs(&e))?;
        let mut out = Vec::new();
        for row in rows {
            let b = row.map_err(|e| StorageIOError::read_logs(&e))?;
            let ent: Entry<AlphaRaftTypeConfig> =
                serde_json::from_slice(&b).map_err(|e| StorageIOError::read_logs(&e))?;
            out.push(ent);
        }
        Ok(out)
    }
}

impl RaftSnapshotBuilder<AlphaRaftTypeConfig> for SqliteRaftStorage {
    async fn build_snapshot(&mut self) -> Result<Snapshot<AlphaRaftTypeConfig>, StorageError<u64>> {
        let data = {
            let g = self.group.lock().map_err(|_| {
                StorageIOError::read_state_machine(&std::io::Error::other("poisoned"))
            })?;
            g.export_snapshot_bytes()
                .map_err(|e| StorageIOError::read_state_machine(&e))?
        };
        let last_applied = *self
            .last_applied
            .lock()
            .map_err(|_| StorageIOError::read_state_machine(&std::io::Error::other("poisoned")))?;
        let last_membership = self
            .last_membership
            .lock()
            .map_err(|_| StorageIOError::read_state_machine(&std::io::Error::other("poisoned")))?
            .clone();
        let mut idx = self
            .snapshot_idx
            .lock()
            .map_err(|_| StorageIOError::read_state_machine(&std::io::Error::other("poisoned")))?;
        *idx += 1;
        let snapshot_id = format!(
            "{}-{}-{}",
            last_applied.map(|x| x.leader_id.term).unwrap_or(0),
            last_applied.map(|x| x.index).unwrap_or(0),
            *idx
        );
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id,
        };
        let persisted = PersistedSmSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        };
        let raw = serde_json::to_vec(&persisted).map_err(|e| StorageIOError::write(&e))?;
        {
            let conn = self
                .conn
                .lock()
                .map_err(|_| StorageIOError::write(&std::io::Error::other("poisoned")))?;
            conn.execute(
                "INSERT INTO sm_snapshot (id, snap_json) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET snap_json = excluded.snap_json",
                params![raw],
            )
            .map_err(|e| StorageIOError::write(&e))?;
        }
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStorage<AlphaRaftTypeConfig> for SqliteRaftStorage {
    type LogReader = Self;
    type SnapshotBuilder = Self;

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::write_vote(&std::io::Error::other("mutex poisoned")))?;
        Self::set_meta(&conn, "vote", vote)
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::read_vote(&std::io::Error::other("mutex poisoned")))?;
        Self::get_meta(&conn, "vote")
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::write(&std::io::Error::other("mutex poisoned")))?;
        Self::set_meta(&conn, "committed", &committed)
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::read(&std::io::Error::other("mutex poisoned")))?;
        Self::get_meta(&conn, "committed")
    }

    async fn get_log_state(&mut self) -> Result<LogState<AlphaRaftTypeConfig>, StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::read_logs(&std::io::Error::other("mutex poisoned")))?;
        let last_purged: Option<LogId<u64>> = Self::get_meta(&conn, "last_purged")?;
        let last_raw: Option<Vec<u8>> = conn
            .query_row(
                "SELECT entry_json FROM raft_logs ORDER BY idx DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| StorageIOError::read_logs(&e))?;
        let last_log_id = match last_raw {
            Some(b) => {
                let ent: Entry<AlphaRaftTypeConfig> =
                    serde_json::from_slice(&b).map_err(|e| StorageIOError::read_logs(&e))?;
                Some(ent.log_id)
            }
            None => last_purged,
        };
        Ok(LogState {
            last_purged_log_id: last_purged,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn append_to_log<I>(&mut self, entries: I) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<AlphaRaftTypeConfig>> + OptionalSend,
    {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::write_logs(&std::io::Error::other("mutex poisoned")))?;
        for ent in entries {
            let raw = serde_json::to_vec(&ent).map_err(|e| StorageIOError::write_logs(&e))?;
            conn.execute(
                "INSERT INTO raft_logs (idx, entry_json) VALUES (?1, ?2)
                 ON CONFLICT(idx) DO UPDATE SET entry_json = excluded.entry_json",
                params![ent.log_id.index as i64, raw],
            )
            .map_err(|e| StorageIOError::write_logs(&e))?;
        }
        Ok(())
    }

    async fn delete_conflict_logs_since(
        &mut self,
        log_id: LogId<u64>,
    ) -> Result<(), StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::write_logs(&std::io::Error::other("mutex poisoned")))?;
        conn.execute(
            "DELETE FROM raft_logs WHERE idx >= ?1",
            params![log_id.index as i64],
        )
        .map_err(|e| StorageIOError::write_logs(&e))?;
        Ok(())
    }

    async fn purge_logs_upto(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StorageIOError::write_logs(&std::io::Error::other("mutex poisoned")))?;
        Self::set_meta(&conn, "last_purged", &Some(log_id))?;
        conn.execute(
            "DELETE FROM raft_logs WHERE idx <= ?1",
            params![log_id.index as i64],
        )
        .map_err(|e| StorageIOError::write_logs(&e))?;
        Ok(())
    }

    async fn last_applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), StorageError<u64>> {
        let la = *self
            .last_applied
            .lock()
            .map_err(|_| StorageIOError::read_state_machine(&std::io::Error::other("poisoned")))?;
        let lm = self
            .last_membership
            .lock()
            .map_err(|_| StorageIOError::read_state_machine(&std::io::Error::other("poisoned")))?
            .clone();
        Ok((la, lm))
    }

    async fn apply_to_state_machine(
        &mut self,
        entries: &[Entry<AlphaRaftTypeConfig>],
    ) -> Result<Vec<RaftResponsePayload>, StorageError<u64>> {
        let mut res = Vec::with_capacity(entries.len());
        for entry in entries {
            {
                let mut la = self
                    .last_applied
                    .lock()
                    .map_err(|_| StorageIOError::write(&std::io::Error::other("poisoned")))?;
                *la = Some(entry.log_id);
            }
            match &entry.payload {
                EntryPayload::Blank => res.push(RaftResponsePayload {
                    accepted: true,
                    data: Vec::new(),
                    error: None,
                }),
                EntryPayload::Normal(payload) => {
                    let cmd = AuthorityCommand::decode_canonical_bytes(&payload.cbor_bytes);
                    let resp = match cmd {
                        Ok(c) => {
                            let mut g = self.group.lock().map_err(|_| {
                                StorageIOError::write(&std::io::Error::other("poisoned"))
                            })?;
                            match g.apply_command(c) {
                                Ok(AuthorityResponse::Ok) => RaftResponsePayload {
                                    accepted: true,
                                    data: Vec::new(),
                                    error: None,
                                },
                                Ok(AuthorityResponse::Sequenced(b)) => RaftResponsePayload {
                                    accepted: true,
                                    data: b,
                                    error: None,
                                },
                                Ok(AuthorityResponse::MlsEpoch(ep)) => RaftResponsePayload {
                                    accepted: true,
                                    data: ep.to_le_bytes().to_vec(),
                                    error: None,
                                },
                                Err(e) => RaftResponsePayload {
                                    accepted: false,
                                    data: Vec::new(),
                                    error: Some(e.to_string()),
                                },
                            }
                        }
                        Err(e) => RaftResponsePayload {
                            accepted: false,
                            data: Vec::new(),
                            error: Some(e.to_string()),
                        },
                    };
                    res.push(resp);
                }
                EntryPayload::Membership(mem) => {
                    {
                        let mut lm = self.last_membership.lock().map_err(|_| {
                            StorageIOError::write(&std::io::Error::other("poisoned"))
                        })?;
                        *lm = StoredMembership::new(Some(entry.log_id), mem.clone());
                    }
                    res.push(RaftResponsePayload {
                        accepted: true,
                        data: Vec::new(),
                        error: None,
                    });
                }
            }
        }
        self.persist_sm_meta()?;
        let _ = self.build_snapshot().await?;
        Ok(res)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        let data = snapshot.into_inner();
        let restored = AuthorityGroup::import_snapshot_bytes(WallClock, &data, Vec::new())
            .map_err(|e| StorageIOError::write_snapshot(Some(meta.signature()), &e))?;
        {
            let mut g = self.group.lock().map_err(|_| {
                StorageIOError::write_snapshot(
                    Some(meta.signature()),
                    &std::io::Error::other("poisoned"),
                )
            })?;
            *g = restored;
        }
        {
            let mut la = self.last_applied.lock().map_err(|_| {
                StorageIOError::write_snapshot(
                    Some(meta.signature()),
                    &std::io::Error::other("poisoned"),
                )
            })?;
            *la = meta.last_log_id;
        }
        {
            let mut lm = self.last_membership.lock().map_err(|_| {
                StorageIOError::write_snapshot(
                    Some(meta.signature()),
                    &std::io::Error::other("poisoned"),
                )
            })?;
            *lm = meta.last_membership.clone();
        }
        let persisted = PersistedSmSnapshot {
            meta: meta.clone(),
            data,
        };
        let raw = serde_json::to_vec(&persisted)
            .map_err(|e| StorageIOError::write_snapshot(Some(meta.signature()), &e))?;
        {
            let conn = self.conn.lock().map_err(|_| {
                StorageIOError::write_snapshot(
                    Some(meta.signature()),
                    &std::io::Error::other("poisoned"),
                )
            })?;
            conn.execute(
                "INSERT INTO sm_snapshot (id, snap_json) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET snap_json = excluded.snap_json",
                params![raw],
            )
            .map_err(|e| StorageIOError::write_snapshot(Some(meta.signature()), &e))?;
        }
        self.persist_sm_meta()?;
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<AlphaRaftTypeConfig>>, StorageError<u64>> {
        let raw: Option<Vec<u8>> = {
            let conn = self.conn.lock().map_err(|_| {
                StorageIOError::read_snapshot(None, &std::io::Error::other("poisoned"))
            })?;
            conn.query_row("SELECT snap_json FROM sm_snapshot WHERE id = 1", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()
            .map_err(|e| StorageIOError::read_snapshot(None, &e))?
        };
        match raw {
            Some(b) => {
                let parsed: PersistedSmSnapshot = serde_json::from_slice(&b)
                    .map_err(|e| StorageIOError::read_snapshot(None, &e))?;
                Ok(Some(Snapshot {
                    meta: parsed.meta,
                    snapshot: Box::new(Cursor::new(parsed.data)),
                }))
            }
            None => Ok(None),
        }
    }
}

#[derive(Serialize, Deserialize)]
enum RaftRpcMsg {
    AppendEntries(AppendEntriesRequest<AlphaRaftTypeConfig>),
    Vote(VoteRequest<u64>),
    InstallSnapshot(InstallSnapshotRequest<AlphaRaftTypeConfig>),
}

#[derive(Serialize, Deserialize)]
enum RaftRpcReply {
    AppendEntries(AppendEntriesResponse<u64>),
    Vote(VoteResponse<u64>),
    InstallSnapshot(InstallSnapshotResponse<u64>),
    Error(String),
}

async fn write_frame(stream: &mut TcpStream, data: &[u8]) -> Result<(), std::io::Error> {
    let len = u32::try_from(data.len()).map_err(|_| std::io::Error::other("frame too large"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, std::io::Error> {
    let mut len_b = [0u8; 4];
    stream.read_exact(&mut len_b).await?;
    let len = u32::from_be_bytes(len_b) as usize;
    if len > MAX_RPC_FRAME_BYTES {
        return Err(std::io::Error::other("frame exceeds limit"));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// `NodeCert`-authenticated Raft network factory (`F2-1`, `ADR-0029`).
#[derive(Clone)]
pub struct AlphaRaftNetworkFactory {
    local_cert_bytes: Vec<u8>,
    revoked_nodes: Arc<Mutex<BTreeSet<[u8; 32]>>>,
}

impl AlphaRaftNetworkFactory {
    #[must_use]
    pub fn new(local_cert_bytes: Vec<u8>, revoked_nodes: Arc<Mutex<BTreeSet<[u8; 32]>>>) -> Self {
        Self {
            local_cert_bytes,
            revoked_nodes,
        }
    }
}

pub struct AlphaRaftNetworkClient {
    target_addr: String,
    local_cert_bytes: Vec<u8>,
    revoked_nodes: Arc<Mutex<BTreeSet<[u8; 32]>>>,
}

impl AlphaRaftNetworkClient {
    async fn send_rpc(&self, req: RaftRpcMsg) -> Result<RaftRpcReply, Unreachable> {
        let mut stream = TcpStream::connect(&self.target_addr)
            .await
            .map_err(|e| Unreachable::new(&e))?;
        write_frame(&mut stream, &self.local_cert_bytes)
            .await
            .map_err(|e| Unreachable::new(&e))?;
        let peer_cert_bytes = read_frame(&mut stream)
            .await
            .map_err(|e| Unreachable::new(&e))?;
        let peer_cert = SignedObject::<NodeCert>::decode_and_verify(&peer_cert_bytes)
            .map_err(|e| Unreachable::new(&e))?;
        let revoked = self
            .revoked_nodes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        validate_node_cert(&peer_cert, None, WallClock.now_ms(), &revoked)
            .map_err(|e| Unreachable::new(&e))?;

        let raw = serde_json::to_vec(&req).map_err(|e| Unreachable::new(&e))?;
        write_frame(&mut stream, &raw)
            .await
            .map_err(|e| Unreachable::new(&e))?;
        let resp_raw = read_frame(&mut stream)
            .await
            .map_err(|e| Unreachable::new(&e))?;
        serde_json::from_slice(&resp_raw).map_err(|e| Unreachable::new(&e))
    }
}

impl RaftNetworkFactory<AlphaRaftTypeConfig> for AlphaRaftNetworkFactory {
    type Network = AlphaRaftNetworkClient;

    async fn new_client(&mut self, _target: u64, node: &BasicNode) -> Self::Network {
        AlphaRaftNetworkClient {
            target_addr: node.addr.clone(),
            local_cert_bytes: self.local_cert_bytes.clone(),
            revoked_nodes: Arc::clone(&self.revoked_nodes),
        }
    }
}

impl RaftNetwork<AlphaRaftTypeConfig> for AlphaRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<AlphaRaftTypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        match self.send_rpc(RaftRpcMsg::AppendEntries(rpc)).await {
            Ok(RaftRpcReply::AppendEntries(r)) => Ok(r),
            Ok(RaftRpcReply::Error(e)) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other(e),
            ))),
            Ok(_) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other("unexpected rpc reply"),
            ))),
            Err(u) => Err(RPCError::Unreachable(u)),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<AlphaRaftTypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, BasicNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self.send_rpc(RaftRpcMsg::InstallSnapshot(rpc)).await {
            Ok(RaftRpcReply::InstallSnapshot(r)) => Ok(r),
            Ok(RaftRpcReply::Error(e)) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other(e),
            ))),
            Ok(_) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other("unexpected rpc reply"),
            ))),
            Err(u) => Err(RPCError::Unreachable(u)),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        match self.send_rpc(RaftRpcMsg::Vote(rpc)).await {
            Ok(RaftRpcReply::Vote(r)) => Ok(r),
            Ok(RaftRpcReply::Error(e)) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other(e),
            ))),
            Ok(_) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other("unexpected rpc reply"),
            ))),
            Err(u) => Err(RPCError::Unreachable(u)),
        }
    }
}

/// Running Alpha Raft authority node (`F2-1`, `F2-2`, `F2-5`).
pub struct AuthorityNode {
    pub id: u64,
    pub addr: String,
    pub raft: Raft<AlphaRaftTypeConfig>,
    pub storage: SqliteRaftStorage,
    pub data_dir: PathBuf,
    pub cert_bytes: Vec<u8>,
    pub revoked_nodes: Arc<Mutex<BTreeSet<[u8; 32]>>>,
    rpc_task: tokio::task::JoinHandle<()>,
}

impl AuthorityNode {
    pub async fn start(
        id: u64,
        bind_addr: &str,
        data_dir: &Path,
        authority_root_pk: [u8; 32],
        signer_pks: Vec<[u8; 32]>,
        quorum_threshold: usize,
        node_cert: SignedObject<NodeCert>,
    ) -> Result<Self, AuthorityNodeError> {
        let cert_bytes = node_cert
            .encode()
            .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        let storage = SqliteRaftStorage::open(
            &data_dir.join("raft.db"),
            authority_root_pk,
            signer_pks,
            quorum_threshold,
        )?;
        let (log_store, sm) = Adaptor::new(storage.clone());
        let revoked_nodes = Arc::new(Mutex::new(BTreeSet::new()));
        let network = AlphaRaftNetworkFactory::new(cert_bytes.clone(), Arc::clone(&revoked_nodes));
        let cfg = Arc::new(
            Config {
                heartbeat_interval: 120,
                election_timeout_min: 300,
                election_timeout_max: 600,
                snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(50),
                ..Default::default()
            }
            .validate()
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))?,
        );
        let raft = Raft::new(id, cfg, network, log_store, sm)
            .await
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))?;

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| AuthorityNodeError::Transport(e.to_string()))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| AuthorityNodeError::Transport(e.to_string()))?
            .to_string();

        let raft_c = raft.clone();
        let cert_c = cert_bytes.clone();
        let rev_c = Arc::clone(&revoked_nodes);
        let rpc_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let raft_h = raft_c.clone();
                let local_cert = cert_c.clone();
                let rev_h = Arc::clone(&rev_c);
                tokio::spawn(async move {
                    let Ok(peer_cert_bytes) = read_frame(&mut stream).await else {
                        return;
                    };
                    let Ok(peer_cert) =
                        SignedObject::<NodeCert>::decode_and_verify(&peer_cert_bytes)
                    else {
                        return;
                    };
                    let revoked = rev_h.lock().map(|g| g.clone()).unwrap_or_default();
                    if validate_node_cert(&peer_cert, None, WallClock.now_ms(), &revoked).is_err() {
                        return;
                    }
                    if write_frame(&mut stream, &local_cert).await.is_err() {
                        return;
                    }
                    let Ok(req_bytes) = read_frame(&mut stream).await else {
                        return;
                    };
                    let Ok(req) = serde_json::from_slice::<RaftRpcMsg>(&req_bytes) else {
                        return;
                    };
                    let reply = match req {
                        RaftRpcMsg::AppendEntries(r) => match raft_h.append_entries(r).await {
                            Ok(v) => RaftRpcReply::AppendEntries(v),
                            Err(e) => RaftRpcReply::Error(e.to_string()),
                        },
                        RaftRpcMsg::Vote(r) => match raft_h.vote(r).await {
                            Ok(v) => RaftRpcReply::Vote(v),
                            Err(e) => RaftRpcReply::Error(e.to_string()),
                        },
                        RaftRpcMsg::InstallSnapshot(r) => match raft_h.install_snapshot(r).await {
                            Ok(v) => RaftRpcReply::InstallSnapshot(v),
                            Err(e) => RaftRpcReply::Error(e.to_string()),
                        },
                    };
                    if let Ok(out) = serde_json::to_vec(&reply) {
                        let _ = write_frame(&mut stream, &out).await;
                    }
                });
            }
        });

        Ok(Self {
            id,
            addr: actual_addr,
            raft,
            storage,
            data_dir: data_dir.to_path_buf(),
            cert_bytes,
            revoked_nodes,
            rpc_task,
        })
    }

    pub async fn initialize_cluster(
        &self,
        members: BTreeMap<u64, BasicNode>,
    ) -> Result<(), AuthorityNodeError> {
        let already = self.raft.is_initialized().await.unwrap_or(false);
        if !already {
            self.raft
                .initialize(members)
                .await
                .map_err(|e| AuthorityNodeError::Raft(e.to_string()))?;
        }
        Ok(())
    }

    pub async fn initialize_solo_with_standby(
        &self,
        standby_cert: &StandbyTakeoverCert,
    ) -> Result<(), AuthorityNodeError> {
        standby_cert.verify(WallClock.now_ms())?;
        let mut members = BTreeMap::new();
        members.insert(
            self.id,
            BasicNode {
                addr: self.addr.clone(),
            },
        );
        self.initialize_cluster(members).await
    }

    /// Membership step 1: add learner (`F2-1`).
    pub async fn add_learner_node(
        &self,
        node_id: u64,
        addr: String,
    ) -> Result<(), AuthorityNodeError> {
        self.raft
            .add_learner(node_id, BasicNode { addr }, true)
            .await
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))?;
        Ok(())
    }

    /// Membership step 2/4: change voter membership (`promote` or `remove`).
    pub async fn change_voters(
        &self,
        voter_ids: BTreeSet<u64>,
        retain_learners: bool,
    ) -> Result<(), AuthorityNodeError> {
        self.raft
            .change_membership(voter_ids, retain_learners)
            .await
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))?;
        Ok(())
    }

    /// Membership step 3: trigger election on target node after promotion (`F2-1`).
    pub async fn trigger_elect(&self) -> Result<(), AuthorityNodeError> {
        self.raft
            .trigger()
            .elect()
            .await
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))
    }

    pub async fn propose_command(
        &self,
        cmd: AuthorityCommand,
    ) -> Result<RaftResponsePayload, AuthorityNodeError> {
        let cbor_bytes = cmd.encode_canonical_bytes()?;
        let resp = self
            .raft
            .client_write(RaftCommandPayload { cbor_bytes })
            .await
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))?;
        Ok(resp.data)
    }

    /// Collects independent signatures from `signers` (no node holds another's secret key)
    /// and replicates the quorum-signed `SequencedRefLogEntry` via Raft (`F2-2`).
    pub async fn propose_quorum_ref_update(
        &self,
        entry: SignedObject<RefLogEntry>,
        raft_pos: Option<RaftLogPos>,
        signers: &[&dyn AuthoritySigner],
    ) -> Result<SequencedRefLogEntry, AuthorityNodeError> {
        let mut candidate = SequencedRefLogEntry::new(entry.clone(), raft_pos);
        for s in signers {
            let sig = s.sign_reflog_seq(&entry, raft_pos)?;
            candidate.seq_sigs.push(sig);
        }
        let sequenced_bytes = candidate
            .encode()
            .map_err(|e| AuthorityNodeError::Authority(AuthorityError::Format(e)))?;
        let resp = self
            .propose_command(AuthorityCommand::ApplySequencedRefLog { sequenced_bytes })
            .await?;
        if !resp.accepted {
            return Err(AuthorityNodeError::Raft(
                resp.error.unwrap_or_else(|| "rejected".into()),
            ));
        }
        SequencedRefLogEntry::decode_and_verify(&resp.data)
            .map_err(|e| AuthorityNodeError::Authority(AuthorityError::Format(e)))
    }

    pub async fn trigger_snapshot(&self) -> Result<(), AuthorityNodeError> {
        self.raft
            .trigger()
            .snapshot()
            .await
            .map_err(|e| AuthorityNodeError::Raft(e.to_string()))
    }

    /// Exports an encrypted Raft + certs backup sealed to `recovery_secret` (`F2-5`).
    pub fn export_encrypted_backup(
        &self,
        recovery_secret: &SecretKey,
    ) -> Result<Vec<u8>, AuthorityNodeError> {
        let group_bytes = self.storage.export_group_bytes()?;
        let payload = encode_canonical(&CborValue::Array(vec![
            CborValue::Unsigned(1),
            CborValue::Bytes(self.cert_bytes.clone()),
            CborValue::Bytes(group_bytes),
        ]))
        .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        let key = blake3_derive_key(
            "alpha/v1/authority-backup-key",
            recovery_secret.expose_secret(),
        );
        let nonce = random_nonce(&mut OsRng);
        let pt = Plaintext::new(payload);
        let ct = aead_encrypt(SUITE_ID_V1, &key, &nonce, AAD_AUTHORITY_BACKUP, &pt)
            .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
        encode_canonical(&CborValue::Array(vec![
            CborValue::Text("ALPB1".into()),
            CborValue::Bytes(nonce.to_vec()),
            CborValue::Bytes(ct),
        ]))
        .map_err(|e| AuthorityNodeError::Storage(e.to_string()))
    }

    /// Verifies and decrypts an authority backup (`F2-5`), returning `(cert_bytes, group_snapshot_bytes)`.
    pub fn verify_and_decrypt_backup(
        recovery_secret: &SecretKey,
        backup_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), AuthorityNodeError> {
        let CborValue::Array(top) =
            decode_canonical(backup_bytes).map_err(|_| AuthorityNodeError::BackupInvalid)?
        else {
            return Err(AuthorityNodeError::BackupInvalid);
        };
        let (
            Some(CborValue::Text(magic)),
            Some(CborValue::Bytes(nonce_b)),
            Some(CborValue::Bytes(ct)),
        ) = (top.first(), top.get(1), top.get(2))
        else {
            return Err(AuthorityNodeError::BackupInvalid);
        };
        if magic != "ALPB1" {
            return Err(AuthorityNodeError::BackupInvalid);
        }
        let nonce: [u8; XCHACHA_NONCE_LEN] = nonce_b
            .as_slice()
            .try_into()
            .map_err(|_| AuthorityNodeError::BackupInvalid)?;
        let key = blake3_derive_key(
            "alpha/v1/authority-backup-key",
            recovery_secret.expose_secret(),
        );
        let pt = aead_decrypt(SUITE_ID_V1, &key, &nonce, AAD_AUTHORITY_BACKUP, ct)
            .map_err(|_| AuthorityNodeError::BackupInvalid)?;
        let CborValue::Array(inner) = decode_canonical(pt.expose_plaintext())
            .map_err(|_| AuthorityNodeError::BackupInvalid)?
        else {
            return Err(AuthorityNodeError::BackupInvalid);
        };
        let (
            Some(CborValue::Unsigned(1)),
            Some(CborValue::Bytes(cert_b)),
            Some(CborValue::Bytes(group_b)),
        ) = (inner.first(), inner.get(1), inner.get(2))
        else {
            return Err(AuthorityNodeError::BackupInvalid);
        };
        let _ = AuthorityGroup::import_snapshot_bytes(WallClock, group_b, Vec::new())
            .map_err(|_| AuthorityNodeError::BackupInvalid)?;
        let _ = blake3_hash(group_b);
        Ok((cert_b.clone(), group_b.clone()))
    }

    pub async fn shutdown(self) {
        self.rpc_task.abort();
        let _ = self.raft.shutdown().await;
    }
}

/// Exports an encrypted backup directly from an authority node's `data_dir` (`F2-5`).
pub fn export_backup_from_dir(
    data_dir: &Path,
    recovery_secret: &SecretKey,
    authority_root_pk: [u8; 32],
    signer_pks: Vec<[u8; 32]>,
    quorum_threshold: usize,
    cert_bytes: &[u8],
) -> Result<Vec<u8>, AuthorityNodeError> {
    let storage = SqliteRaftStorage::open(
        &data_dir.join("raft.db"),
        authority_root_pk,
        signer_pks,
        quorum_threshold,
    )?;
    let group_bytes = storage.export_group_bytes()?;
    let payload = encode_canonical(&CborValue::Array(vec![
        CborValue::Unsigned(1),
        CborValue::Bytes(cert_bytes.to_vec()),
        CborValue::Bytes(group_bytes),
    ]))
    .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
    let key = blake3_derive_key(
        "alpha/v1/authority-backup-key",
        recovery_secret.expose_secret(),
    );
    let nonce = random_nonce(&mut OsRng);
    let pt = Plaintext::new(payload);
    let ct = aead_encrypt(SUITE_ID_V1, &key, &nonce, AAD_AUTHORITY_BACKUP, &pt)
        .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
    encode_canonical(&CborValue::Array(vec![
        CborValue::Text("ALPB1".into()),
        CborValue::Bytes(nonce.to_vec()),
        CborValue::Bytes(ct),
    ]))
    .map_err(|e| AuthorityNodeError::Storage(e.to_string()))
}

/// Restores an encrypted authority backup into a fresh `target_data_dir` (`F2-5`).
/// Returns `(cert_bytes, group_snapshot_bytes)`.
pub fn restore_backup_to_dir(
    target_data_dir: &Path,
    backup_bytes: &[u8],
    recovery_secret: &SecretKey,
) -> Result<(Vec<u8>, Vec<u8>), AuthorityNodeError> {
    let (cert_b, group_b) =
        AuthorityNode::verify_and_decrypt_backup(recovery_secret, backup_bytes)?;
    let group = AuthorityGroup::import_snapshot_bytes(WallClock, &group_b, Vec::new())?;
    let root_pk = [0u8; 32];
    let storage = SqliteRaftStorage::open(
        &target_data_dir.join("raft.db"),
        root_pk,
        vec![root_pk],
        group.quorum_threshold(),
    )?;
    let meta = SnapshotMeta {
        last_log_id: None,
        last_membership: StoredMembership::default(),
        snapshot_id: format!("restored-{}", group.raft_index()),
    };
    let persisted = PersistedSmSnapshot {
        meta,
        data: group_b.clone(),
    };
    let raw =
        serde_json::to_vec(&persisted).map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
    {
        let conn = storage
            .conn
            .lock()
            .map_err(|_| AuthorityNodeError::Storage("mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO sm_snapshot (id, snap_json) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET snap_json = excluded.snap_json",
            params![raw],
        )
        .map_err(|e| AuthorityNodeError::Storage(e.to_string()))?;
    }
    Ok((cert_b, group_b))
}
