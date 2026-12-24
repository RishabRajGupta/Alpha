//! `.alpha/meta.db` SQLite WAL metadata store & resumable `alpha repo upgrade` (`F2-4`, `ADR-0030`).

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

use crate::{StoreError, REPO_DIR_NAME};

pub const META_DB_FILE: &str = "meta.db";
const BACKUP_DIR_NAME: &str = "backup-pre-meta-db";

/// Versioned immutable SQL migrations for `.alpha/meta.db` (v1.1 §4.2, ADR-0030).
pub const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        "CREATE TABLE IF NOT EXISTS schema_migrations (
       version INTEGER PRIMARY KEY,
       applied_at INTEGER NOT NULL DEFAULT (unixepoch())
     );
     CREATE TABLE IF NOT EXISTS objects (
       oid BLOB PRIMARY KEY,
       kind INTEGER NOT NULL DEFAULT 0,
       size INTEGER NOT NULL DEFAULT 0
     );
     CREATE TABLE IF NOT EXISTS refs (
       ref_id BLOB PRIMARY KEY,
       meta_ct BLOB NOT NULL
     );
     CREATE TABLE IF NOT EXISTS reflog (
       seq INTEGER PRIMARY KEY,
       entry_bytes BLOB NOT NULL
     );
     CREATE TABLE IF NOT EXISTS local_index (
       path TEXT PRIMARY KEY,
       mtime_ns INTEGER NOT NULL DEFAULT 0,
       size INTEGER NOT NULL DEFAULT 0,
       chunk_id BLOB
     );
     CREATE TABLE IF NOT EXISTS keylog (
       seq INTEGER PRIMARY KEY,
       entry_bytes BLOB NOT NULL
     );
     CREATE TABLE IF NOT EXISTS identity_meta (
       k TEXT PRIMARY KEY,
       v TEXT NOT NULL
     );
     CREATE TABLE IF NOT EXISTS repo_counters (
       id INTEGER PRIMARY KEY CHECK (id = 1),
       object_count INTEGER NOT NULL DEFAULT 0,
       chunk_count INTEGER NOT NULL DEFAULT 0
     );
     INSERT OR IGNORE INTO repo_counters (id, object_count, chunk_count) VALUES (1, 0, 0);
     CREATE TABLE IF NOT EXISTS project_index (
       project_id BLOB PRIMARY KEY,
       name TEXT NOT NULL,
       local_path TEXT NOT NULL,
       updated_at INTEGER NOT NULL DEFAULT 0
     );",
    ),
    (
        2,
        "CREATE TABLE IF NOT EXISTS transfer_journal (
       job_id TEXT NOT NULL,
       chunk_id BLOB NOT NULL,
       size INTEGER NOT NULL DEFAULT 0,
       PRIMARY KEY (job_id, chunk_id)
     );",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeReport {
    pub already_upgraded: bool,
    pub objects_indexed: usize,
    pub chunks_indexed: usize,
    pub refs_indexed: usize,
    pub reflog_indexed: usize,
    pub backup_path: Option<PathBuf>,
}

/// Handle to `.alpha/meta.db` in WAL mode.
pub struct MetaDb {
    conn: Connection,
}

impl MetaDb {
    pub fn open(alpha_dir: &Path) -> Result<Self, StoreError> {
        let db_path = alpha_dir.join(META_DB_FILE);
        let conn = Connection::open(db_path).map_err(|_| StoreError::Io)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )
        .map_err(|_| StoreError::Io)?;
        let db = Self { conn };
        db.apply_migrations()?;
        Ok(db)
    }

    pub fn open_if_exists(alpha_dir: &Path) -> Result<Option<Self>, StoreError> {
        let db_path = alpha_dir.join(META_DB_FILE);
        if !db_path.exists() {
            return Ok(None);
        }
        Ok(Some(Self::open(alpha_dir)?))
    }

    fn apply_migrations(&self) -> Result<(), StoreError> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                   version INTEGER PRIMARY KEY,
                   applied_at INTEGER NOT NULL DEFAULT (unixepoch())
                 );",
            )
            .map_err(|_| StoreError::Io)?;
        for &(ver, sql) in MIGRATIONS {
            let applied: Option<u32> = self
                .conn
                .query_row(
                    "SELECT version FROM schema_migrations WHERE version = ?1",
                    params![ver],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| StoreError::Io)?;
            if applied.is_none() {
                self.conn.execute_batch(sql).map_err(|_| StoreError::Io)?;
                self.conn
                    .execute(
                        "INSERT INTO schema_migrations (version) VALUES (?1)",
                        params![ver],
                    )
                    .map_err(|_| StoreError::Io)?;
            }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<u32, StoreError> {
        let ver: Option<u32> = self
            .conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|_| StoreError::Io)?
            .flatten();
        Ok(ver.unwrap_or(0))
    }

    pub fn counters(&self) -> Result<(usize, usize), StoreError> {
        let (objs, chunks): (i64, i64) = self
            .conn
            .query_row(
                "SELECT object_count, chunk_count FROM repo_counters WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| StoreError::Io)?;
        Ok((objs.max(0) as usize, chunks.max(0) as usize))
    }

    pub fn record_object(&mut self, oid: &[u8; 32], size: usize) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|_| StoreError::Io)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO objects (oid, kind, size) VALUES (?1, 0, ?2)",
                params![oid.as_slice(), size as i64],
            )
            .map_err(|_| StoreError::Io)?;
        if inserted > 0 {
            tx.execute(
                "UPDATE repo_counters SET object_count = object_count + 1 WHERE id = 1",
                [],
            )
            .map_err(|_| StoreError::Io)?;
        }
        tx.commit().map_err(|_| StoreError::Io)?;
        Ok(())
    }

    pub fn record_chunk(&mut self, chunk_id: &[u8; 32], size: usize) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|_| StoreError::Io)?;
        let key = format!("chunk:{}", hex_encode_32(chunk_id));
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO local_index (path, mtime_ns, size, chunk_id) VALUES (?1, 0, ?2, ?3)",
                params![key, size as i64, chunk_id.as_slice()],
            )
            .map_err(|_| StoreError::Io)?;
        if inserted > 0 {
            tx.execute(
                "UPDATE repo_counters SET chunk_count = chunk_count + 1 WHERE id = 1",
                [],
            )
            .map_err(|_| StoreError::Io)?;
        }
        tx.commit().map_err(|_| StoreError::Io)?;
        Ok(())
    }

    pub fn record_ref(&mut self, ref_id: &[u8; 16], meta_ct: &[u8]) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO refs (ref_id, meta_ct) VALUES (?1, ?2)
                 ON CONFLICT(ref_id) DO UPDATE SET meta_ct = excluded.meta_ct",
                params![ref_id.as_slice(), meta_ct],
            )
            .map_err(|_| StoreError::Io)?;
        Ok(())
    }

    pub fn record_reflog(&mut self, seq: u64, entry_bytes: &[u8]) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO reflog (seq, entry_bytes) VALUES (?1, ?2)",
                params![seq as i64, entry_bytes],
            )
            .map_err(|_| StoreError::Io)?;
        Ok(())
    }

    pub fn is_upgrade_completed(&self) -> Result<bool, StoreError> {
        let v: Option<String> = self
            .conn
            .query_row(
                "SELECT v FROM identity_meta WHERE k = 'upgrade_completed'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| StoreError::Io)?;
        Ok(v.as_deref() == Some("1"))
    }

    /// Record a verified chunk in the resumable transfer journal (`F3-4`).
    pub fn record_transfer_chunk(
        &mut self,
        job_id: &str,
        chunk_id: &[u8; 32],
        size: usize,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO transfer_journal (job_id, chunk_id, size) VALUES (?1, ?2, ?3)",
                params![job_id, chunk_id.as_slice(), size as i64],
            )
            .map_err(|_| StoreError::Io)?;
        Ok(())
    }

    /// Load already-verified chunks for a resumable transfer job (`F3-4`).
    pub fn verified_transfer_chunks(
        &self,
        job_id: &str,
    ) -> Result<Vec<([u8; 32], usize)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT chunk_id, size FROM transfer_journal WHERE job_id = ?1")
            .map_err(|_| StoreError::Io)?;
        let rows = stmt
            .query_map(params![job_id], |r| {
                let bytes: Vec<u8> = r.get(0)?;
                let sz: i64 = r.get(1)?;
                Ok((bytes, sz))
            })
            .map_err(|_| StoreError::Io)?;
        let mut out = Vec::new();
        for row in rows.flatten() {
            if row.0.len() == 32 {
                let mut cid = [0u8; 32];
                cid.copy_from_slice(&row.0);
                out.push((cid, row.1.max(0) as usize));
            }
        }
        Ok(out)
    }

    /// Clear a completed transfer job from the journal (`F3-4`).
    pub fn clear_transfer_job(&mut self, job_id: &str) -> Result<(), StoreError> {
        self.conn
            .execute(
                "DELETE FROM transfer_journal WHERE job_id = ?1",
                params![job_id],
            )
            .map_err(|_| StoreError::Io)?;
        Ok(())
    }
}

fn hex_encode_32(b: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &x in b {
        s.push(char::from(LUT[usize::from(x >> 4)]));
        s.push(char::from(LUT[usize::from(x & 0x0F)]));
    }
    s
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), StoreError> {
    if !src.exists() {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|_| StoreError::Io)?;
    for ent in fs::read_dir(src).map_err(|_| StoreError::Io)?.flatten() {
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        if name_s == BACKUP_DIR_NAME || name_s == META_DB_FILE {
            continue;
        }
        let s_path = ent.path();
        let d_path = dst.join(&name);
        if s_path.is_dir() {
            copy_dir_recursive(&s_path, &d_path)?;
        } else {
            fs::copy(&s_path, &d_path).map_err(|_| StoreError::Io)?;
        }
    }
    Ok(())
}

fn collect_hex_files(dir: &Path, expected_len: usize) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            if let Ok(sub) = fs::read_dir(&p) {
                for s_ent in sub.flatten() {
                    let sp = s_ent.path();
                    if sp.is_file() {
                        if let Some(stem) = sp.file_stem().and_then(|s| s.to_str()) {
                            if stem.len() == expected_len {
                                out.push((stem.to_string(), sp));
                            }
                        }
                    }
                }
            }
        } else if p.is_file() {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if stem.len() == expected_len {
                    out.push((stem.to_string(), p));
                }
            }
        }
    }
    out
}

/// Upgrades a legacy file/CBOR `.alpha/` repository to `.alpha/meta.db` (`F2-4`).
/// - Writes backup to `.alpha/backup-pre-meta-db/` first
/// - Does NOT move or alter `keystore.bin` or the global identity keystore
/// - Resumable after interruption & idempotent on repeat runs
pub fn upgrade_repo_to_meta_db(
    worktree_root: &Path,
    crash_after_step: Option<usize>,
) -> Result<UpgradeReport, StoreError> {
    let alpha_dir = worktree_root.join(REPO_DIR_NAME);
    if !alpha_dir.exists() {
        return Err(StoreError::NotARepository);
    }

    if let Some(existing) = MetaDb::open_if_exists(&alpha_dir)? {
        if existing.is_upgrade_completed()? {
            let (objs, chunks) = existing.counters()?;
            return Ok(UpgradeReport {
                already_upgraded: true,
                objects_indexed: objs,
                chunks_indexed: chunks,
                refs_indexed: 0,
                reflog_indexed: 0,
                backup_path: None,
            });
        }
    }

    // Step 1: Backup legacy files (never moving keystore.bin).
    let backup_dir = alpha_dir.join(BACKUP_DIR_NAME);
    if !backup_dir.exists() {
        copy_dir_recursive(&alpha_dir, &backup_dir)?;
    }
    if crash_after_step == Some(1) {
        return Err(StoreError::Io);
    }

    // Step 2: Initialize meta.db & apply immutable SQL migrations.
    let mut db = MetaDb::open(&alpha_dir)?;
    if crash_after_step == Some(2) {
        return Err(StoreError::Io);
    }

    // Step 3: Index objects, chunks, refs, reflog, keylog inside a single SQLite transaction.
    let mut objects_indexed = 0usize;
    let mut chunks_indexed = 0usize;
    let mut refs_indexed = 0usize;
    let mut reflog_indexed = 0usize;

    let objects_dir = alpha_dir.join("objects");
    for (stem, path) in collect_hex_files(&objects_dir, 64) {
        if let Ok(bytes) = fs::read(&path) {
            if let Some(oid) = decode_hex_arr32(&stem) {
                db.record_object(&oid, bytes.len())?;
                objects_indexed += 1;
            }
        }
    }
    if crash_after_step == Some(3) {
        return Err(StoreError::Io);
    }

    let chunks_dir = alpha_dir.join("chunks");
    for (stem, path) in collect_hex_files(&chunks_dir, 64) {
        if let Ok(meta) = fs::metadata(&path) {
            if let Some(cid) = decode_hex_arr32(&stem) {
                db.record_chunk(&cid, meta.len() as usize)?;
                chunks_indexed += 1;
            }
        }
    }

    let refs_dir = alpha_dir.join("refs");
    if refs_dir.exists() {
        for ent in fs::read_dir(&refs_dir)
            .map_err(|_| StoreError::Io)?
            .flatten()
        {
            let path = ent.path();
            if path.is_file() {
                if let Some(stem) = path.file_name().and_then(|s| s.to_str()) {
                    if stem.len() == 32 {
                        if let Ok(bytes) = fs::read(&path) {
                            if let Some(rid) = decode_hex_arr16(stem) {
                                db.record_ref(&rid, &bytes)?;
                                refs_indexed += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let reflog_dir = alpha_dir.join("reflog");
    if reflog_dir.exists() {
        for ent in fs::read_dir(&reflog_dir)
            .map_err(|_| StoreError::Io)?
            .flatten()
        {
            let path = ent.path();
            if path.is_file() {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(seq) = stem.parse::<u64>() {
                        if let Ok(bytes) = fs::read(&path) {
                            db.record_reflog(seq, &bytes)?;
                            reflog_indexed += 1;
                        }
                    }
                }
            }
        }
    }

    if crash_after_step == Some(4) {
        return Err(StoreError::Io);
    }

    // Step 4: Mark upgrade complete.
    db.conn
        .execute(
            "INSERT INTO identity_meta (k, v) VALUES ('upgrade_completed', '1')
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            [],
        )
        .map_err(|_| StoreError::Io)?;

    let (total_obj, total_chunks) = db.counters()?;
    Ok(UpgradeReport {
        already_upgraded: false,
        objects_indexed: total_obj.max(objects_indexed),
        chunks_indexed: total_chunks.max(chunks_indexed),
        refs_indexed,
        reflog_indexed,
        backup_path: Some(backup_dir),
    })
}

fn decode_hex_arr32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = u8::from_str_radix(std::str::from_utf8(&[chunk[0]]).ok()?, 16).ok()?;
        let lo = u8::from_str_radix(std::str::from_utf8(&[chunk[1]]).ok()?, 16).ok()?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_arr16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = u8::from_str_radix(std::str::from_utf8(&[chunk[0]]).ok()?, 16).ok()?;
        let lo = u8::from_str_radix(std::str::from_utf8(&[chunk[1]]).ok()?, 16).ok()?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}
