//! P0-7 spike scenario. Proves, with unmodified OpenMLS, that a group can be
//! created, a member added, a member removed, and that all current members
//! derive identical exporter secrets each epoch.

use alloc::{string::String, vec, vec::Vec};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

/// Exporter label (v1.1 §2.4, renamed `devmesh` -> `alpha` by ADR-0022).
pub const EXPORTER_LABEL: &str = "alpha";
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Spike failure. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum SpikeError {
    /// An OpenMLS operation failed; carries only the step name.
    #[error("ALPHA-E-CRYPTO-900: mls step failed: {0}")]
    Step(String),
}

fn step<T, E>(name: &str, r: Result<T, E>) -> Result<T, SpikeError> {
    r.map_err(|_| SpikeError::Step(String::from(name)))
}

/// One epoch's observation: every member's exporter output.
pub struct EpochRecord {
    pub epoch: u64,
    pub exports: Vec<(String, [u8; 32])>,
}

/// Result of the spike scenario.
pub struct SpikeOutcome {
    pub epochs: Vec<EpochRecord>,
    pub removed_member_locked_out: bool,
}

struct Member {
    name: String,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl Member {
    fn new(name: &str) -> Result<Self, SpikeError> {
        let provider = OpenMlsRustCrypto::default();
        let credential = BasicCredential::new(name.as_bytes().to_vec());
        let signer = step(
            "signature keypair",
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()),
        )?;
        step("store signer", signer.store(provider.storage()))?;
        let cred = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        Ok(Self {
            name: String::from(name),
            provider,
            signer,
            cred,
            group: None,
        })
    }

    fn key_package(&self) -> Result<KeyPackage, SpikeError> {
        let bundle = step(
            "key package",
            KeyPackage::builder().build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.cred.clone(),
            ),
        )?;
        Ok(bundle.key_package().clone())
    }

    /// Alice-side: commit an Add, merge it locally, return (commit, welcome).
    fn add_member(&mut self, kp: KeyPackage) -> Result<(MlsMessageOut, MlsMessageOut), SpikeError> {
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| SpikeError::Step(String::from("member has no group")))?;
        let (commit, welcome, _info) = step(
            "add member",
            group.add_members(&self.provider, &self.signer, &[kp]),
        )?;
        step("merge add", group.merge_pending_commit(&self.provider))?;
        Ok((commit, welcome))
    }

    /// Commit a Remove and merge it locally; returns the commit.
    fn remove_member(&mut self, leaf: LeafNodeIndex) -> Result<MlsMessageOut, SpikeError> {
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| SpikeError::Step(String::from("member has no group")))?;
        let (commit, _welcome, _info) = step(
            "remove member",
            group.remove_members(&self.provider, &self.signer, &[leaf]),
        )?;
        step("merge remove", group.merge_pending_commit(&self.provider))?;
        Ok(commit)
    }

    fn group(&mut self) -> Result<&mut MlsGroup, SpikeError> {
        self.group
            .as_mut()
            .ok_or_else(|| SpikeError::Step(String::from("member has no group")))
    }

    fn export(&self) -> Result<(u64, [u8; 32]), SpikeError> {
        let g = self
            .group
            .as_ref()
            .ok_or_else(|| SpikeError::Step(String::from("member has no group")))?;
        // v1.1 §2.4 context: project_id (16 bytes) || epoch (u64 BE).
        let epoch = g.epoch().as_u64();
        let mut ctx = vec![0x11u8; 16];
        ctx.extend_from_slice(&epoch.to_be_bytes());
        let raw = step(
            "export secret",
            g.export_secret(self.provider.crypto(), EXPORTER_LABEL, &ctx, 32),
        )?;
        let mut out = [0u8; 32];
        let bytes = raw.as_slice();
        if bytes.len() != 32 {
            return Err(SpikeError::Step(String::from("export length")));
        }
        out.copy_from_slice(bytes);
        Ok((epoch, out))
    }

    fn join(&mut self, welcome: MlsMessageOut) -> Result<(), SpikeError> {
        let bytes = step("welcome serialize", welcome.tls_serialize_detached())?;
        self.join_bytes(&bytes)
    }

    fn join_bytes(&mut self, bytes: &[u8]) -> Result<(), SpikeError> {
        let msg = step(
            "welcome deserialize",
            MlsMessageIn::tls_deserialize_exact_bytes(bytes),
        )?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else {
            return Err(SpikeError::Step(String::from("not a welcome")));
        };
        let staged = step(
            "staged welcome",
            StagedWelcome::new_from_welcome(
                &self.provider,
                &MlsGroupJoinConfig::default(),
                w,
                None,
            ),
        )?;
        self.group = Some(step("join group", staged.into_group(&self.provider))?);
        Ok(())
    }

    /// Process a commit created by another member.
    fn apply_commit(&mut self, commit: &MlsMessageOut) -> Result<(), SpikeError> {
        let bytes = step("commit serialize", commit.tls_serialize_detached())?;
        self.apply_commit_bytes(&bytes)
    }

    fn apply_commit_bytes(&mut self, bytes: &[u8]) -> Result<(), SpikeError> {
        let msg = step(
            "commit deserialize",
            MlsMessageIn::tls_deserialize_exact_bytes(bytes),
        )?;
        let protocol = step("protocol message", msg.try_into_protocol_message())?;
        let provider = &self.provider;
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| SpikeError::Step(String::from("member has no group")))?;
        let processed = step("process message", group.process_message(provider, protocol))?;
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                step("merge commit", group.merge_staged_commit(provider, *staged))
            }
            _ => Err(SpikeError::Step(String::from("not a commit"))),
        }
    }
}

fn record(members: &[&Member]) -> Result<EpochRecord, SpikeError> {
    let mut exports = Vec::new();
    let mut epoch = 0;
    for m in members {
        let (e, s) = m.export()?;
        epoch = e;
        exports.push((m.name.clone(), s));
    }
    Ok(EpochRecord { epoch, exports })
}

/// Runs: create (epoch 0) -> add Bob (1) -> add Carol (2) -> remove Bob (3).
pub fn run_spike() -> Result<SpikeOutcome, SpikeError> {
    let mut alice = Member::new("alice")?;
    let mut bob = Member::new("bob")?;
    let mut carol = Member::new("carol")?;
    let mut epochs = Vec::new();

    // Epoch 0: Alice creates the group.
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build();
    alice.group = Some(step(
        "create group",
        MlsGroup::new(&alice.provider, &alice.signer, &cfg, alice.cred.clone()),
    )?);
    epochs.push(record(&[&alice])?);

    // Epoch 1: add Bob.
    let bob_kp = bob.key_package()?;
    let (_commit, welcome) = alice.add_member(bob_kp)?;
    bob.join(welcome)?;
    epochs.push(record(&[&alice, &bob])?);

    // Epoch 2: add Carol (Bob must process the commit).
    let carol_kp = carol.key_package()?;
    let (commit, welcome) = alice.add_member(carol_kp)?;
    bob.apply_commit(&commit)?;
    carol.join(welcome)?;
    epochs.push(record(&[&alice, &bob, &carol])?);

    // Epoch 3: remove Bob.
    let bob_leaf = bob.group()?.own_leaf_index();
    let remove_commit = alice.remove_member(bob_leaf)?;
    carol.apply_commit(&remove_commit)?;
    epochs.push(record(&[&alice, &carol])?);

    // The removed member cannot follow the new epoch.
    let removed_member_locked_out =
        bob.apply_commit(&remove_commit).is_err() || !bob.group()?.is_active();

    Ok(SpikeOutcome {
        epochs,
        removed_member_locked_out,
    })
}

/// Serialized MLS wire transcript allowing a join -> add -> remove sequence
/// produced on one architecture (e.g. native) to be replayed identically on
/// another (`wasm32-unknown-unknown`) and verify byte-identical epoch secrets.
pub struct CrossTargetTranscript {
    /// Pre-join storage entries for the replaying member's KeyPackage & signer.
    pub joiner_storage: Vec<(Vec<u8>, Vec<u8>)>,
    /// Welcome message admitting the joiner at epoch 1.
    pub welcome_epoch1: Vec<u8>,
    /// Commit adding a third member at epoch 2.
    pub add_commit_epoch2: Vec<u8>,
    /// Commit removing that third member at epoch 3.
    pub remove_commit_epoch3: Vec<u8>,
    /// Group creator's 32-byte exporter secrets for epochs 1, 2, and 3.
    pub expected_exports: [[u8; 32]; 3],
}

/// Produces a serialized transcript covering join (epoch 1), add (epoch 2),
/// and remove (epoch 3).
pub fn produce_transcript() -> Result<CrossTargetTranscript, SpikeError> {
    let mut alice = Member::new("alice")?;
    let joiner = Member::new("joiner")?;
    let mut bob = Member::new("bob")?;

    let joiner_kp = joiner.key_package()?;
    let joiner_storage: Vec<(Vec<u8>, Vec<u8>)> = {
        let guard = step(
            "read joiner storage",
            joiner.provider.storage().values.read(),
        )?;
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> =
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        pairs
    };

    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build();
    alice.group = Some(step(
        "create group",
        MlsGroup::new(&alice.provider, &alice.signer, &cfg, alice.cred.clone()),
    )?);

    // Epoch 1: add joiner.
    let (_commit1, welcome1) = alice.add_member(joiner_kp)?;
    let welcome_epoch1 = step("serialize welcome1", welcome1.tls_serialize_detached())?;
    let (e1, s1) = alice.export()?;
    if e1 != 1 {
        return Err(SpikeError::Step(String::from("unexpected epoch 1")));
    }

    // Epoch 2: add Bob.
    let bob_kp = bob.key_package()?;
    let (commit2, welcome2) = alice.add_member(bob_kp)?;
    bob.join(welcome2)?;
    let add_commit_epoch2 = step("serialize commit2", commit2.tls_serialize_detached())?;
    let (e2, s2) = alice.export()?;
    if e2 != 2 {
        return Err(SpikeError::Step(String::from("unexpected epoch 2")));
    }

    // Epoch 3: remove Bob.
    let bob_leaf = bob.group()?.own_leaf_index();
    let commit3 = alice.remove_member(bob_leaf)?;
    let remove_commit_epoch3 = step("serialize commit3", commit3.tls_serialize_detached())?;
    let (e3, s3) = alice.export()?;
    if e3 != 3 {
        return Err(SpikeError::Step(String::from("unexpected epoch 3")));
    }

    Ok(CrossTargetTranscript {
        joiner_storage,
        welcome_epoch1,
        add_commit_epoch2,
        remove_commit_epoch3,
        expected_exports: [s1, s2, s3],
    })
}

/// Replays a [`CrossTargetTranscript`] on the current target and returns the
/// exported 32-byte epoch secrets for epochs 1, 2, and 3.
pub fn replay_transcript(t: &CrossTargetTranscript) -> Result<[[u8; 32]; 3], SpikeError> {
    let mut joiner = Member::new("placeholder")?;
    {
        let mut guard = step(
            "write joiner storage",
            joiner.provider.storage().values.write(),
        )?;
        guard.clear();
        for (k, v) in &t.joiner_storage {
            guard.insert(k.clone(), v.clone());
        }
    }

    joiner.join_bytes(&t.welcome_epoch1)?;
    let (e1, s1) = joiner.export()?;
    if e1 != 1 {
        return Err(SpikeError::Step(String::from("replay epoch 1")));
    }

    joiner.apply_commit_bytes(&t.add_commit_epoch2)?;
    let (e2, s2) = joiner.export()?;
    if e2 != 2 {
        return Err(SpikeError::Step(String::from("replay epoch 2")));
    }

    joiner.apply_commit_bytes(&t.remove_commit_epoch3)?;
    let (e3, s3) = joiner.export()?;
    if e3 != 3 {
        return Err(SpikeError::Step(String::from("replay epoch 3")));
    }

    Ok([s1, s2, s3])
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_bytes<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], SpikeError> {
    if cursor.len() < 4 {
        return Err(SpikeError::Step(String::from("transcript truncated len")));
    }
    let (len_bytes, rest) = cursor.split_at(4);
    let mut arr = [0u8; 4];
    arr.copy_from_slice(len_bytes);
    let len = u32::from_be_bytes(arr) as usize;
    if rest.len() < len {
        return Err(SpikeError::Step(String::from("transcript truncated body")));
    }
    let (body, tail) = rest.split_at(len);
    *cursor = tail;
    Ok(body)
}

/// Encodes a [`CrossTargetTranscript`] into a deterministic byte fixture.
pub fn encode_transcript(t: &CrossTargetTranscript) -> Vec<u8> {
    let mut out = Vec::new();
    let count = t.joiner_storage.len() as u32;
    out.extend_from_slice(&count.to_be_bytes());
    for (k, v) in &t.joiner_storage {
        push_bytes(&mut out, k);
        push_bytes(&mut out, v);
    }
    push_bytes(&mut out, &t.welcome_epoch1);
    push_bytes(&mut out, &t.add_commit_epoch2);
    push_bytes(&mut out, &t.remove_commit_epoch3);
    for secret in &t.expected_exports {
        out.extend_from_slice(secret);
    }
    out
}

/// Decodes a [`CrossTargetTranscript`] produced by [`encode_transcript`].
pub fn decode_transcript(mut bytes: &[u8]) -> Result<CrossTargetTranscript, SpikeError> {
    if bytes.len() < 4 {
        return Err(SpikeError::Step(String::from("transcript header")));
    }
    let (cnt_bytes, rest) = bytes.split_at(4);
    let mut arr = [0u8; 4];
    arr.copy_from_slice(cnt_bytes);
    let count = u32::from_be_bytes(arr) as usize;
    bytes = rest;
    if count > bytes.len() / 8 {
        return Err(SpikeError::Step(String::from(
            "transcript count exceeds input",
        )));
    }

    let mut joiner_storage = Vec::with_capacity(count);
    for _ in 0..count {
        let k = take_bytes(&mut bytes)?.to_vec();
        let v = take_bytes(&mut bytes)?.to_vec();
        joiner_storage.push((k, v));
    }
    let welcome_epoch1 = take_bytes(&mut bytes)?.to_vec();
    let add_commit_epoch2 = take_bytes(&mut bytes)?.to_vec();
    let remove_commit_epoch3 = take_bytes(&mut bytes)?.to_vec();

    if bytes.len() != 96 {
        return Err(SpikeError::Step(String::from("transcript exports len")));
    }
    let mut expected_exports = [[0u8; 32]; 3];
    for (i, slot) in expected_exports.iter_mut().enumerate() {
        slot.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
    }

    Ok(CrossTargetTranscript {
        joiner_storage,
        welcome_epoch1,
        add_commit_epoch2,
        remove_commit_epoch3,
        expected_exports,
    })
}
