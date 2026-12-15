//! P0-4 & P0-5 Golden Vector suite (`docs/protocols/format-v1.md` §9).
//!
//! When `ALPHA_WRITE_VECTORS=1` is set, writes deterministic golden vector JSON files to
//! `<workspace>/tests/vectors/*.json`. Otherwise reads the committed JSON files and
//! asserts byte-for-byte match against `alpha-format` and `alpha-crypto`.

#![cfg(not(target_arch = "wasm32"))]

use std::{collections::BTreeMap, env, fs, path::PathBuf};

use alpha_crypto::{
    blake3_hash, build_signing_input, domains, ed25519_public_key, SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    decode_canonical, encode_canonical, Approval, AuditEntry, Blob, CborValue, ChangeRequest,
    CheckResult, CheckStatus, ChunkRef, Conflict, ConflictType, DeploymentRecord, FormatError,
    GuestGrant, KeyGrant, KeyLogEntry, Manifest, MembershipAction, MembershipEvent, NodeCert,
    Object, ObjectId, ObjectSchema, Policy, PrincipalKeys, ProjectLink, RaftLogPos, Rank,
    RawSignedObject, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry, SignableObject,
    SignedObject, Snapshot, Submission, Symlink, TakedownNotice, Tree, TreeEntry, TreeEntryKind,
    WorkerLease, FORMAT_MAJOR_V1, FORMAT_MINOR_V1, MAX_NESTING_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

/// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, core::num::ParseIntError> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect()
}

fn vectors_dir() -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let _ = path.pop();
    let _ = path.pop();
    path.join("tests").join("vectors")
}

fn seed_bytes(tag: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = tag
            .wrapping_mul(29)
            .wrapping_add((i as u8).wrapping_mul(7))
            .wrapping_add(1);
    }
    out
}

fn add_l_to_sig_s(sig: &[u8; 64]) -> [u8; 64] {
    let mut out = *sig;
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(out[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
        out[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborValidVector {
    name: String,
    kind: String,
    value: JsonValue,
    canonical_cbor_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborInvalidVector {
    name: String,
    invalid_cbor_hex: String,
    reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CborVectorFile {
    format_major: u8,
    format_minor: u8,
    valid: Vec<CborValidVector>,
    invalid: Vec<CborInvalidVector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ObjectVector {
    kind: u8,
    kind_name: String,
    fields: JsonValue,
    canonical_cbor_hex: String,
    object_id_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ObjectsVectorFile {
    format_major: u8,
    format_minor: u8,
    chunk_ref: JsonValue,
    objects: Vec<ObjectVector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedObjectVector {
    kind: u8,
    kind_name: String,
    domain: String,
    suite_id: u16,
    signer_seed_hex: String,
    signer_pubkey_hex: String,
    canonical_body_hex: String,
    object_id_hex: String,
    signing_input_hex: String,
    signature_hex: String,
    signed_object_cbor_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SeqSigVector {
    authority_seed_hex: String,
    node_id_hex: String,
    signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SequencedRefLogVector {
    suite_id: u16,
    author_seed_hex: String,
    author_pubkey_hex: String,
    canonical_body_hex: String,
    object_id_hex: String,
    author_signature_hex: String,
    seq_signing_input_hex: String,
    raft_term: u64,
    raft_index: u64,
    seq_sigs: Vec<SeqSigVector>,
    sequenced_cbor_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MalleabilityVector {
    domain: String,
    suite_id: u16,
    signer_seed_hex: String,
    signer_pubkey_hex: String,
    canonical_body_hex: String,
    valid_signature_hex: String,
    valid_signed_cbor_hex: String,
    malleated_signature_hex: String,
    malleated_signed_cbor_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedVectorsFile {
    format_major: u8,
    format_minor: u8,
    suite_id: u16,
    signed_objects: Vec<SignedObjectVector>,
    sequenced_reflog_with_two_approvals: SequencedRefLogVector,
    ed25519_malleability: MalleabilityVector,
}

fn build_cbor_vectors() -> Result<CborVectorFile, FormatError> {
    let mut valid = Vec::new();
    let uint_cases: &[(u64, &str)] = &[
        (0, "uint_0"),
        (23, "uint_23"),
        (24, "uint_24"),
        (255, "uint_255"),
        (256, "uint_256"),
        (65_535, "uint_65535"),
        (65_536, "uint_65536"),
        (4_294_967_295, "uint_u32_max"),
        (4_294_967_296, "uint_u32_max_plus_1"),
        (u64::MAX, "uint_u64_max"),
    ];
    for &(n, name) in uint_cases {
        let enc = encode_canonical(&CborValue::Unsigned(n))?;
        valid.push(CborValidVector {
            name: name.to_owned(),
            kind: "unsigned".to_owned(),
            value: json!(n.to_string()),
            canonical_cbor_hex: hex_encode(&enc),
        });
    }

    let neg_cases: &[(u64, &str)] = &[
        (0, "neg_minus_1"),
        (23, "neg_minus_24"),
        (24, "neg_minus_25"),
        (255, "neg_minus_256"),
        (256, "neg_minus_257"),
        (65_535, "neg_minus_65536"),
        (65_536, "neg_minus_65537"),
        (4_294_967_295, "neg_minus_2pow32"),
        (u64::MAX, "neg_minus_2pow64"),
    ];
    for &(n, name) in neg_cases {
        let v = CborValue::Negative(n);
        let enc = encode_canonical(&v)?;
        let math_val = -1 - i128::from(n);
        valid.push(CborValidVector {
            name: name.to_owned(),
            kind: "negative".to_owned(),
            value: json!(math_val.to_string()),
            canonical_cbor_hex: hex_encode(&enc),
        });
    }

    valid.push(CborValidVector {
        name: "nfc_unicode_text".to_owned(),
        kind: "text".to_owned(),
        value: json!("alpha/caf\u{00e9}"),
        canonical_cbor_hex: hex_encode(&encode_canonical(&CborValue::Text(
            "alpha/caf\u{00e9}".to_owned(),
        ))?),
    });

    valid.push(CborValidVector {
        name: "bytes_sample".to_owned(),
        kind: "bytes".to_owned(),
        value: json!("414c503100ff"),
        canonical_cbor_hex: hex_encode(&encode_canonical(&CborValue::Bytes(vec![
            0x41, 0x4c, 0x50, 0x31, 0x00, 0xff,
        ]))?),
    });

    let map_421 = CborValue::Map(vec![
        (CborValue::from_i64(-1), CborValue::Bool(false)),
        (CborValue::Unsigned(100), CborValue::Bool(true)),
    ]);
    valid.push(CborValidVector {
        name: "rfc8949_4_2_1_bytewise_map_order".to_owned(),
        kind: "map_int_bool".to_owned(),
        value: json!([["100", true], ["-1", false]]),
        canonical_cbor_hex: hex_encode(&encode_canonical(&map_421)?),
    });

    let mut depth32 = CborValue::Null;
    for _ in 0..MAX_NESTING_DEPTH {
        depth32 = CborValue::Array(vec![depth32]);
    }
    valid.push(CborValidVector {
        name: "max_depth_32_nested_array".to_owned(),
        kind: "depth32_null".to_owned(),
        value: json!(32),
        canonical_cbor_hex: hex_encode(&encode_canonical(&depth32)?),
    });

    let mut depth33_bytes = vec![0x81; MAX_NESTING_DEPTH + 1];
    depth33_bytes.push(0xf6);

    let invalid = vec![
        CborInvalidVector {
            name: "non_shortest_uint_0".to_owned(),
            invalid_cbor_hex: "1800".to_owned(),
            reason: "non_shortest_integer".to_owned(),
        },
        CborInvalidVector {
            name: "non_shortest_uint_255_as_u16".to_owned(),
            invalid_cbor_hex: "1900ff".to_owned(),
            reason: "non_shortest_integer".to_owned(),
        },
        CborInvalidVector {
            name: "non_shortest_bstr_len".to_owned(),
            invalid_cbor_hex: "5801aa".to_owned(),
            reason: "non_shortest_integer".to_owned(),
        },
        CborInvalidVector {
            name: "unsorted_uint_map_keys".to_owned(),
            invalid_cbor_hex: "a201000000".to_owned(),
            reason: "unsorted_map_keys".to_owned(),
        },
        CborInvalidVector {
            name: "rfc7049_length_first_instead_of_rfc8949_4_2_1".to_owned(),
            invalid_cbor_hex: "a220f41864f5".to_owned(),
            reason: "unsorted_map_keys".to_owned(),
        },
        CborInvalidVector {
            name: "duplicate_map_keys".to_owned(),
            invalid_cbor_hex: "a200010002".to_owned(),
            reason: "duplicate_map_key".to_owned(),
        },
        CborInvalidVector {
            name: "float16_zero".to_owned(),
            invalid_cbor_hex: "f90000".to_owned(),
            reason: "float_forbidden".to_owned(),
        },
        CborInvalidVector {
            name: "float64_one".to_owned(),
            invalid_cbor_hex: "fb3ff0000000000000".to_owned(),
            reason: "float_forbidden".to_owned(),
        },
        CborInvalidVector {
            name: "cbor_tag_1".to_owned(),
            invalid_cbor_hex: "c100".to_owned(),
            reason: "tag_forbidden".to_owned(),
        },
        CborInvalidVector {
            name: "indefinite_length_array".to_owned(),
            invalid_cbor_hex: "9f0102ff".to_owned(),
            reason: "indefinite_length".to_owned(),
        },
        CborInvalidVector {
            name: "non_nfc_nfd_e_acute".to_owned(),
            invalid_cbor_hex: "6365cc81".to_owned(),
            reason: "non_nfc_text".to_owned(),
        },
        CborInvalidVector {
            name: "exceeds_max_depth_33".to_owned(),
            invalid_cbor_hex: hex_encode(&depth33_bytes),
            reason: "depth_limit_exceeded".to_owned(),
        },
        CborInvalidVector {
            name: "exceeds_max_array_len".to_owned(),
            invalid_cbor_hex: "9a000f4241".to_owned(),
            reason: "array_too_large".to_owned(),
        },
        CborInvalidVector {
            name: "exceeds_max_bstr_8mib".to_owned(),
            invalid_cbor_hex: "5a00800001".to_owned(),
            reason: "byte_string_too_large".to_owned(),
        },
        CborInvalidVector {
            name: "trailing_bytes".to_owned(),
            invalid_cbor_hex: "0100".to_owned(),
            reason: "trailing_bytes".to_owned(),
        },
    ];

    Ok(CborVectorFile {
        format_major: FORMAT_MAJOR_V1,
        format_minor: FORMAT_MINOR_V1,
        valid,
        invalid,
    })
}

fn sign_helper<T: SignableObject>(
    seed_tag: u8,
    kind_name: &str,
    body: T,
) -> Result<SignedObjectVector, FormatError> {
    let seed = seed_bytes(seed_tag);
    let sk = SecretKey::from_bytes(seed);
    let signed = SignedObject::sign(SUITE_ID_V1, &sk, body)?;
    let canonical_body = signed.canonical_body_bytes()?;
    let oid = signed.object_id()?;
    let signing_input = build_signing_input(T::SIGNATURE_DOMAIN, SUITE_ID_V1, &canonical_body)?;
    let signed_cbor = signed.encode()?;

    Ok(SignedObjectVector {
        kind: T::KIND as u8,
        kind_name: kind_name.to_owned(),
        domain: T::SIGNATURE_DOMAIN.to_owned(),
        suite_id: SUITE_ID_V1,
        signer_seed_hex: hex_encode(&seed),
        signer_pubkey_hex: hex_encode(&signed.signer_public_key),
        canonical_body_hex: hex_encode(&canonical_body),
        object_id_hex: hex_encode(&oid.0),
        signing_input_hex: hex_encode(&signing_input),
        signature_hex: hex_encode(&signed.signature),
        signed_object_cbor_hex: hex_encode(&signed_cbor),
    })
}

fn make_obj_vec(
    kind_name: &str,
    obj: Object,
    fields: JsonValue,
) -> Result<ObjectVector, FormatError> {
    let cbor = obj.encode_canonical_body()?;
    let oid = obj.object_id()?;
    Ok(ObjectVector {
        kind: obj.kind() as u8,
        kind_name: kind_name.to_owned(),
        fields,
        canonical_cbor_hex: hex_encode(&cbor),
        object_id_hex: hex_encode(&oid.0),
    })
}

fn build_objects_and_signed_vectors() -> Result<(ObjectsVectorFile, SignedVectorsFile), FormatError>
{
    let chunk_ref = ChunkRef {
        chunk_id: [0x11; 32],
        content_key: [0x22; 32],
        offset: 0,
        length: 65_536,
    };
    let chunk_ref_bytes = encode_canonical(&chunk_ref.to_cbor())?;

    let blob = Blob {
        chunk_refs: vec![chunk_ref.clone()],
        total_size: 65_536,
        media_hint: Some("application/octet-stream".to_owned()),
    };

    let tree = Tree {
        entries: vec![
            TreeEntry {
                name: "Cargo.toml".to_owned(),
                mode: 0,
                entry_kind: TreeEntryKind::Blob,
                object_id: ObjectId([0x12; 32]),
            },
            TreeEntry {
                name: "scripts".to_owned(),
                mode: 0,
                entry_kind: TreeEntryKind::Tree,
                object_id: ObjectId([0x13; 32]),
            },
            TreeEntry {
                name: "tool.sh".to_owned(),
                mode: 1,
                entry_kind: TreeEntryKind::Blob,
                object_id: ObjectId([0x14; 32]),
            },
        ],
    };
    let tree_oid = tree.object_id()?;

    let id_seed = seed_bytes(1);
    let dev_seed = seed_bytes(2);
    let author_keys = PrincipalKeys {
        identity_pubkey: ed25519_public_key(&SecretKey::from_bytes(id_seed)),
        device_pubkey: ed25519_public_key(&SecretKey::from_bytes(dev_seed)),
    };
    let snapshot = Snapshot {
        tree_id: tree_oid,
        parents: vec![ObjectId([0x31; 32])],
        author: author_keys,
        committer: author_keys,
        timestamp: 1_765_843_200_000,
        message: "feat: canonical format v1 \u{00e9}".to_owned(),
        cr_id: Some([0x41; 16]),
    };
    let snap_id = snapshot.object_id()?;

    let blob_bytes = blob.encode_canonical_body()?;
    let blob_id = blob.object_id()?;
    let mut manifest_map = BTreeMap::new();
    manifest_map.insert(blob_id, blob_bytes.clone());
    let manifest = Manifest {
        snapshot_id: snap_id,
        parent_manifest_id: Some(ObjectId([0x42; 32])),
        objects: manifest_map,
        chunk_ids: vec![[0x11; 32]],
    };

    let app1_seed = seed_bytes(6);
    let app1_sk = SecretKey::from_bytes(app1_seed);
    let app1 = Approval {
        approver_identity: ed25519_public_key(&app1_sk),
        rank: Rank::BranchLead,
        stage: 1,
        head_snapshot_id: snap_id,
        target_ref_id: [0x51; 16],
        cr_id: [0x41; 16],
        timestamp: 1_765_843_201_000,
        solo_author: Some(false),
    };
    let signed_app1 = SignedObject::sign(SUITE_ID_V1, &app1_sk, app1.clone())?;
    let signed_app1_cbor = signed_app1.encode()?;

    let app2_seed = seed_bytes(7);
    let app2_sk = SecretKey::from_bytes(app2_seed);
    let app2 = Approval {
        approver_identity: ed25519_public_key(&app2_sk),
        rank: Rank::MainLead,
        stage: 2,
        head_snapshot_id: snap_id,
        target_ref_id: [0x51; 16],
        cr_id: [0x41; 16],
        timestamp: 1_765_843_202_000,
        solo_author: None,
    };
    let signed_app2 = SignedObject::sign(SUITE_ID_V1, &app2_sk, app2)?;
    let signed_app2_cbor = signed_app2.encode()?;

    let author_sk = SecretKey::from_bytes(dev_seed);
    let ancestry_body = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Bytes(snap_id.0.to_vec())),
        (CborValue::Unsigned(1), CborValue::Bytes(vec![0x31; 32])),
    ]);
    let ancestry_att = RawSignedObject::sign_cbor(
        SUITE_ID_V1,
        domains::SIG_ANCESTRY,
        &author_sk,
        ancestry_body,
    )?;
    let ancestry_att_cbor = ancestry_att.encode()?;

    let reflog = RefLogEntry {
        project_id: [0x50; 16],
        seq: 1,
        prev_hash: [0x00; 32],
        updates: vec![RefUpdate {
            ref_id: [0x51; 16],
            ref_class: RefClass::Main,
            old_target: None,
            new_target: Some(snap_id),
        }],
        policy_version: 1,
        approvals: vec![signed_app1.clone(), signed_app2],
        timestamp: 1_765_843_205_000,
        manifest_chunk_ids: vec![[0x52; 32]],
        manifest_ptr_ct: vec![0x9a, 0xbc, 0xde, 0xf0],
        replica_receipts_digest: [0x53; 32],
        epoch: 2,
        ancestry_attestation: Some(ancestry_att),
    };

    let policy = Policy {};
    let node_cert = NodeCert {
        node_id: [0x81; 32],
        class_bits: 1 | 2,
        operator_identity: [0x82; 32],
        failure_domain: "eu-central-1".to_owned(),
        not_before: 1_765_800_000_000,
        not_after: 1_797_336_000_000,
        capabilities: vec!["alpha/sync/1".to_owned()],
        network_id: [0x83; 16],
    };
    let audit = AuditEntry {};
    let conflict = Conflict {
        base: Some(ObjectId([0xa0; 32])),
        ours: ObjectId([0xa1; 32]),
        theirs: ObjectId([0xa2; 32]),
        path_hint: "crates/lib.rs".to_owned(),
        conflict_type: ConflictType::Content,
    };
    let symlink = Symlink {
        target: "../docs/README.md".to_owned(),
    };
    let cr = ChangeRequest {};
    let membership = MembershipEvent {
        action: MembershipAction::Add,
        subject_identity: [0xd1; 32],
        rank: Rank::Contributor,
        scope: Some(vec![0xd2; 16]),
        mls_commit_hash: Some([0xd3; 32]),
        approvals: vec![signed_app1],
        timestamp: 1_765_843_210_000,
    };
    let keylog = KeyLogEntry {
        epoch: 2,
        prev_keylog_id: Some(ObjectId([0xe1; 32])),
        wrapped_prev_keys: vec![0xe2; 48],
    };
    let submission = Submission {
        contributor_identity: [0xf1; 32],
        base_snapshot_id: snap_id,
        bundle_ct: vec![0xf2; 32],
        sealed_bundle_key: vec![0xf3; 40],
        size: 32,
        timestamp: 1_765_843_220_000,
    };
    let guest_grant = GuestGrant {
        guest_identity: [0x16; 32],
        snapshot_id: snap_id,
        sealed_chunkrefs: vec![0x26; 48],
        expires_at: 1_765_929_600_000,
        max_downloads: 10,
    };
    let project_link = ProjectLink {
        from_project: [0x50; 16],
        to_project: [0x60; 16],
        to_snapshot_id: snap_id,
        purpose: "shared-spec".to_owned(),
        created_by: [0x17; 32],
    };
    let takedown = TakedownNotice {
        network_id: [0x83; 16],
        chunk_ids: vec![[0x11; 32]],
        reason_code: 2,
        timestamp: 1_765_843_230_000,
    };
    let check_result = CheckResult {
        cr_id: [0x41; 16],
        head_snapshot_id: snap_id,
        check_name: "ci/clippy".to_owned(),
        status: CheckStatus::Pass,
        reporter_identity: [0x19; 32],
    };
    let deployment = DeploymentRecord {
        environment: "staging".to_owned(),
        version: "0.1.0".to_owned(),
        snapshot_id: snap_id,
        artifact_hashes: vec![[0x20; 32]],
        deployer: [0x21; 32],
    };
    let worker_lease = WorkerLease {
        job_id: [0x31; 16],
        worker_id: [0x32; 32],
        trust_level: 1,
        expires_at: 1_765_846_800_000,
    };
    let key_grant = KeyGrant {
        ephemeral_pubkey: [0x71; 32],
        nonce: [0x72; 24],
        ciphertext: vec![0x73; 48],
    };

    let objects = vec![
        make_obj_vec(
            "Blob",
            Object::Blob(blob),
            json!({
                "chunk_refs": [{
                    "chunk_id_hex": hex_encode(&chunk_ref.chunk_id),
                    "content_key_hex": hex_encode(&chunk_ref.content_key),
                    "offset": chunk_ref.offset,
                    "length": chunk_ref.length,
                }],
                "total_size": 65_536,
                "media_hint": "application/octet-stream",
            }),
        )?,
        make_obj_vec(
            "Tree",
            Object::Tree(tree),
            json!({
                "entries": [
                    {"name": "Cargo.toml", "mode": 0, "entry_kind": 1, "object_id_hex": hex_encode(&[0x12; 32])},
                    {"name": "scripts", "mode": 0, "entry_kind": 2, "object_id_hex": hex_encode(&[0x13; 32])},
                    {"name": "tool.sh", "mode": 1, "entry_kind": 1, "object_id_hex": hex_encode(&[0x14; 32])},
                ]
            }),
        )?,
        make_obj_vec(
            "Snapshot",
            Object::Snapshot(snapshot.clone()),
            json!({
                "tree_id_hex": hex_encode(&tree_oid.0),
                "parents_hex": [hex_encode(&[0x31; 32])],
                "author": {
                    "identity_pubkey_hex": hex_encode(&author_keys.identity_pubkey),
                    "device_pubkey_hex": hex_encode(&author_keys.device_pubkey),
                },
                "committer": {
                    "identity_pubkey_hex": hex_encode(&author_keys.identity_pubkey),
                    "device_pubkey_hex": hex_encode(&author_keys.device_pubkey),
                },
                "timestamp": 1_765_843_200_000u64,
                "message": "feat: canonical format v1 \u{00e9}",
                "cr_id_hex": hex_encode(&[0x41; 16]),
            }),
        )?,
        make_obj_vec(
            "Manifest",
            Object::Manifest(manifest),
            json!({
                "snapshot_id_hex": hex_encode(&snap_id.0),
                "parent_manifest_id_hex": hex_encode(&[0x42; 32]),
                "objects": [[hex_encode(&blob_id.0), hex_encode(&blob_bytes)]],
                "chunk_ids_hex": [hex_encode(&[0x11; 32])],
            }),
        )?,
        make_obj_vec(
            "RefLogEntry",
            Object::RefLogEntry(reflog.clone()),
            json!({
                "project_id_hex": hex_encode(&[0x50; 16]),
                "seq": 1,
                "prev_hash_hex": hex_encode(&[0x00; 32]),
                "updates": [{
                    "ref_id_hex": hex_encode(&[0x51; 16]),
                    "ref_class": 1,
                    "old_target_hex": null,
                    "new_target_hex": hex_encode(&snap_id.0),
                }],
                "policy_version": 1,
                "approvals_cbor_hex": [
                    hex_encode(&signed_app1_cbor),
                    hex_encode(&signed_app2_cbor),
                ],
                "timestamp": 1_765_843_205_000u64,
                "manifest_chunk_ids_hex": [hex_encode(&[0x52; 32])],
                "manifest_ptr_ct_hex": "9abcdef0",
                "replica_receipts_digest_hex": hex_encode(&[0x53; 32]),
                "epoch": 2,
                "ancestry_attestation_cbor_hex": hex_encode(&ancestry_att_cbor),
            }),
        )?,
        make_obj_vec(
            "Approval",
            Object::Approval(app1.clone()),
            json!({
                "approver_identity_hex": hex_encode(&app1.approver_identity),
                "rank": app1.rank as u8,
                "stage": app1.stage,
                "head_snapshot_id_hex": hex_encode(&snap_id.0),
                "target_ref_id_hex": hex_encode(&[0x51; 16]),
                "cr_id_hex": hex_encode(&[0x41; 16]),
                "timestamp": 1_765_843_201_000u64,
                "solo_author": false,
            }),
        )?,
        make_obj_vec("Policy", Object::Policy(policy.clone()), json!({}))?,
        make_obj_vec(
            "NodeCert",
            Object::NodeCert(node_cert.clone()),
            json!({
                "node_id_hex": hex_encode(&[0x81; 32]),
                "class_bits": 3,
                "operator_identity_hex": hex_encode(&[0x82; 32]),
                "failure_domain": "eu-central-1",
                "not_before": 1_765_800_000_000u64,
                "not_after": 1_797_336_000_000u64,
                "capabilities": ["alpha/sync/1"],
                "network_id_hex": hex_encode(&[0x83; 16]),
            }),
        )?,
        make_obj_vec("AuditEntry", Object::AuditEntry(audit.clone()), json!({}))?,
        make_obj_vec(
            "Conflict",
            Object::Conflict(conflict),
            json!({
                "base_hex": hex_encode(&[0xa0; 32]),
                "ours_hex": hex_encode(&[0xa1; 32]),
                "theirs_hex": hex_encode(&[0xa2; 32]),
                "path_hint": "crates/lib.rs",
                "conflict_type": 1,
            }),
        )?,
        make_obj_vec(
            "Symlink",
            Object::Symlink(symlink),
            json!({
                "target": "../docs/README.md",
            }),
        )?,
        make_obj_vec("ChangeRequest", Object::ChangeRequest(cr), json!({}))?,
        make_obj_vec(
            "MembershipEvent",
            Object::MembershipEvent(membership.clone()),
            json!({
                "action": 1,
                "subject_identity_hex": hex_encode(&[0xd1; 32]),
                "rank": 2,
                "scope_hex": hex_encode(&[0xd2; 16]),
                "mls_commit_hash_hex": hex_encode(&[0xd3; 32]),
                "approvals_cbor_hex": [hex_encode(&signed_app1_cbor)],
                "timestamp": 1_765_843_210_000u64,
            }),
        )?,
        make_obj_vec(
            "KeyLogEntry",
            Object::KeyLogEntry(keylog),
            json!({
                "epoch": 2,
                "prev_keylog_id_hex": hex_encode(&[0xe1; 32]),
                "wrapped_prev_keys_hex": hex_encode(&[0xe2; 48]),
            }),
        )?,
        make_obj_vec(
            "Submission",
            Object::Submission(submission.clone()),
            json!({
                "contributor_identity_hex": hex_encode(&[0xf1; 32]),
                "base_snapshot_id_hex": hex_encode(&snap_id.0),
                "bundle_ct_hex": hex_encode(&[0xf2; 32]),
                "sealed_bundle_key_hex": hex_encode(&[0xf3; 40]),
                "size": 32,
                "timestamp": 1_765_843_220_000u64,
            }),
        )?,
        make_obj_vec(
            "GuestGrant",
            Object::GuestGrant(guest_grant.clone()),
            json!({
                "guest_identity_hex": hex_encode(&[0x16; 32]),
                "snapshot_id_hex": hex_encode(&snap_id.0),
                "sealed_chunkrefs_hex": hex_encode(&[0x26; 48]),
                "expires_at": 1_765_929_600_000u64,
                "max_downloads": 10,
            }),
        )?,
        make_obj_vec(
            "ProjectLink",
            Object::ProjectLink(project_link.clone()),
            json!({
                "from_project_hex": hex_encode(&[0x50; 16]),
                "to_project_hex": hex_encode(&[0x60; 16]),
                "to_snapshot_id_hex": hex_encode(&snap_id.0),
                "purpose": "shared-spec",
                "created_by_hex": hex_encode(&[0x17; 32]),
            }),
        )?,
        make_obj_vec(
            "TakedownNotice",
            Object::TakedownNotice(takedown.clone()),
            json!({
                "network_id_hex": hex_encode(&[0x83; 16]),
                "chunk_ids_hex": [hex_encode(&[0x11; 32])],
                "reason_code": 2,
                "timestamp": 1_765_843_230_000u64,
            }),
        )?,
        make_obj_vec(
            "CheckResult",
            Object::CheckResult(check_result.clone()),
            json!({
                "cr_id_hex": hex_encode(&[0x41; 16]),
                "head_snapshot_id_hex": hex_encode(&snap_id.0),
                "check_name": "ci/clippy",
                "status": 1,
                "reporter_identity_hex": hex_encode(&[0x19; 32]),
            }),
        )?,
        make_obj_vec(
            "DeploymentRecord",
            Object::DeploymentRecord(deployment.clone()),
            json!({
                "environment": "staging",
                "version": "0.1.0",
                "snapshot_id_hex": hex_encode(&snap_id.0),
                "artifact_hashes_hex": [hex_encode(&[0x20; 32])],
                "deployer_hex": hex_encode(&[0x21; 32]),
            }),
        )?,
        make_obj_vec(
            "WorkerLease",
            Object::WorkerLease(worker_lease.clone()),
            json!({
                "job_id_hex": hex_encode(&[0x31; 16]),
                "worker_id_hex": hex_encode(&[0x32; 32]),
                "trust_level": 1,
                "expires_at": 1_765_846_800_000u64,
            }),
        )?,
        make_obj_vec(
            "KeyGrant",
            Object::KeyGrant(key_grant),
            json!({
                "ephemeral_pubkey_hex": hex_encode(&[0x71; 32]),
                "nonce_hex": hex_encode(&[0x72; 24]),
                "ciphertext_hex": hex_encode(&[0x73; 48]),
            }),
        )?,
    ];

    let objects_file = ObjectsVectorFile {
        format_major: FORMAT_MAJOR_V1,
        format_minor: FORMAT_MINOR_V1,
        chunk_ref: json!({
            "chunk_id_hex": hex_encode(&chunk_ref.chunk_id),
            "content_key_hex": hex_encode(&chunk_ref.content_key),
            "offset": chunk_ref.offset,
            "length": chunk_ref.length,
            "canonical_cbor_hex": hex_encode(&chunk_ref_bytes),
        }),
        objects,
    };

    let signed_objects = vec![
        sign_helper(2, "Snapshot", snapshot.clone())?,
        sign_helper(2, "RefLogEntry", reflog.clone())?,
        sign_helper(6, "Approval", app1)?,
        sign_helper(8, "Policy", policy)?,
        sign_helper(9, "NodeCert", node_cert)?,
        sign_helper(10, "AuditEntry", audit)?,
        sign_helper(13, "MembershipEvent", membership)?,
        sign_helper(15, "Submission", submission)?,
        sign_helper(16, "GuestGrant", guest_grant)?,
        sign_helper(17, "ProjectLink", project_link)?,
        sign_helper(18, "TakedownNotice", takedown)?,
        sign_helper(19, "CheckResult", check_result)?,
        sign_helper(20, "DeploymentRecord", deployment)?,
        sign_helper(21, "WorkerLease", worker_lease)?,
    ];

    let signed_reflog = SignedObject::sign(SUITE_ID_V1, &author_sk, reflog)?;
    let raft_pos = RaftLogPos { term: 5, index: 12 };
    let mut sequenced = SequencedRefLogEntry::new(signed_reflog, Some(raft_pos));
    let auth1_seed = seed_bytes(31);
    let auth2_seed = seed_bytes(32);
    sequenced.add_authority_sig(&SecretKey::from_bytes(auth1_seed))?;
    sequenced.add_authority_sig(&SecretKey::from_bytes(auth2_seed))?;
    let reflog_body_bytes = sequenced.entry.canonical_body_bytes()?;
    let mut seq_payload = reflog_body_bytes.clone();
    seq_payload.extend_from_slice(&sequenced.entry.signature);
    let seq_signing_input =
        build_signing_input(domains::SIG_REFLOG_SEQ, SUITE_ID_V1, &seq_payload)?;
    let sequenced_oid = sequenced.object_id()?;
    let sequenced_cbor = sequenced.encode()?;

    let sequenced_vec = SequencedRefLogVector {
        suite_id: SUITE_ID_V1,
        author_seed_hex: hex_encode(&dev_seed),
        author_pubkey_hex: hex_encode(&sequenced.entry.signer_public_key),
        canonical_body_hex: hex_encode(&reflog_body_bytes),
        object_id_hex: hex_encode(&sequenced_oid.0),
        author_signature_hex: hex_encode(&sequenced.entry.signature),
        seq_signing_input_hex: hex_encode(&seq_signing_input),
        raft_term: raft_pos.term,
        raft_index: raft_pos.index,
        seq_sigs: vec![
            SeqSigVector {
                authority_seed_hex: hex_encode(&auth1_seed),
                node_id_hex: hex_encode(&sequenced.seq_sigs[0].node_id),
                signature_hex: hex_encode(&sequenced.seq_sigs[0].signature),
            },
            SeqSigVector {
                authority_seed_hex: hex_encode(&auth2_seed),
                node_id_hex: hex_encode(&sequenced.seq_sigs[1].node_id),
                signature_hex: hex_encode(&sequenced.seq_sigs[1].signature),
            },
        ],
        sequenced_cbor_hex: hex_encode(&sequenced_cbor),
    };

    let mal_seed = seed_bytes(44);
    let mal_sk = SecretKey::from_bytes(mal_seed);
    let valid_signed_snap = SignedObject::sign(SUITE_ID_V1, &mal_sk, snapshot)?;
    let valid_cbor = valid_signed_snap.encode()?;
    let valid_body_bytes = valid_signed_snap.canonical_body_bytes()?;
    let malleated_sig = add_l_to_sig_s(&valid_signed_snap.signature);
    let mut raw_mal = RawSignedObject::decode(&valid_cbor)?;
    raw_mal.signature = malleated_sig;
    let malleated_cbor = raw_mal.encode()?;

    let malleability = MalleabilityVector {
        domain: domains::SIG_SNAPSHOT.to_owned(),
        suite_id: SUITE_ID_V1,
        signer_seed_hex: hex_encode(&mal_seed),
        signer_pubkey_hex: hex_encode(&valid_signed_snap.signer_public_key),
        canonical_body_hex: hex_encode(&valid_body_bytes),
        valid_signature_hex: hex_encode(&valid_signed_snap.signature),
        valid_signed_cbor_hex: hex_encode(&valid_cbor),
        malleated_signature_hex: hex_encode(&malleated_sig),
        malleated_signed_cbor_hex: hex_encode(&malleated_cbor),
    };

    let signed_file = SignedVectorsFile {
        format_major: FORMAT_MAJOR_V1,
        format_minor: FORMAT_MINOR_V1,
        suite_id: SUITE_ID_V1,
        signed_objects,
        sequenced_reflog_with_two_approvals: sequenced_vec,
        ed25519_malleability: malleability,
    };

    Ok((objects_file, signed_file))
}

#[test]
fn golden_vectors_match_reference_byte_for_byte() {
    let dir = vectors_dir();
    let cbor_path = dir.join("cbor_canonical.json");
    let objects_path = dir.join("objects_v1.json");
    let signed_path = dir.join("signed_objects_v1.json");

    let expected_cbor = build_cbor_vectors().unwrap();
    let (expected_objects, expected_signed) = build_objects_and_signed_vectors().unwrap();

    if env::var("ALPHA_WRITE_VECTORS").as_deref() == Ok("1") {
        fs::create_dir_all(&dir).expect("create tests/vectors");
        fs::write(
            &cbor_path,
            serde_json::to_string_pretty(&expected_cbor).unwrap() + "\n",
        )
        .unwrap();
        fs::write(
            &objects_path,
            serde_json::to_string_pretty(&expected_objects).unwrap() + "\n",
        )
        .unwrap();
        fs::write(
            &signed_path,
            serde_json::to_string_pretty(&expected_signed).unwrap() + "\n",
        )
        .unwrap();
    }

    let disk_cbor: CborVectorFile =
        serde_json::from_str(&fs::read_to_string(&cbor_path).expect("read cbor_canonical.json"))
            .expect("parse cbor_canonical.json");
    assert_eq!(disk_cbor, expected_cbor, "cbor_canonical.json drifted");

    for v in &disk_cbor.valid {
        let raw = hex_decode(&v.canonical_cbor_hex).unwrap();
        let decoded = decode_canonical(&raw).expect("valid vector must decode");
        assert_eq!(encode_canonical(&decoded).unwrap(), raw);
    }
    for inv in &disk_cbor.invalid {
        let raw = hex_decode(&inv.invalid_cbor_hex).unwrap();
        assert!(
            decode_canonical(&raw).is_err(),
            "invalid vector {} must be rejected",
            inv.name
        );
    }

    let disk_objects: ObjectsVectorFile =
        serde_json::from_str(&fs::read_to_string(&objects_path).expect("read objects_v1.json"))
            .expect("parse objects_v1.json");
    assert_eq!(disk_objects, expected_objects, "objects_v1.json drifted");
    assert_eq!(disk_objects.objects.len(), 22);

    for obj_vec in &disk_objects.objects {
        let raw = hex_decode(&obj_vec.canonical_cbor_hex).unwrap();
        let decoded = Object::decode_canonical_body(&raw).expect("decode object vector");
        assert_eq!(decoded.kind() as u8, obj_vec.kind);
        assert_eq!(decoded.encode_canonical_body().unwrap(), raw);
        assert_eq!(
            hex_encode(&blake3_hash(&raw)),
            obj_vec.object_id_hex,
            "BLAKE3 ObjectId mismatch"
        );
    }

    let disk_signed: SignedVectorsFile = serde_json::from_str(
        &fs::read_to_string(&signed_path).expect("read signed_objects_v1.json"),
    )
    .expect("parse signed_objects_v1.json");
    assert_eq!(
        disk_signed, expected_signed,
        "signed_objects_v1.json drifted"
    );
    assert_eq!(disk_signed.signed_objects.len(), 14);

    for sv in &disk_signed.signed_objects {
        let wire = hex_decode(&sv.signed_object_cbor_hex).unwrap();
        let raw_signed = RawSignedObject::decode(&wire).expect("decode RawSignedObject");
        raw_signed
            .verify_domain(&sv.domain)
            .expect("verify domain on signed vector");
        assert_eq!(
            hex_encode(&raw_signed.object_id().unwrap().0),
            sv.object_id_hex
        );
    }

    let seq_wire = hex_decode(
        &disk_signed
            .sequenced_reflog_with_two_approvals
            .sequenced_cbor_hex,
    )
    .unwrap();
    let seq_decoded =
        SequencedRefLogEntry::decode_and_verify(&seq_wire).expect("verify sequenced reflog vector");
    assert_eq!(seq_decoded.entry.body.approvals.len(), 2);
    assert_eq!(seq_decoded.seq_sigs.len(), 2);

    let valid_mal_wire =
        hex_decode(&disk_signed.ed25519_malleability.valid_signed_cbor_hex).unwrap();
    assert!(SignedObject::<Snapshot>::decode_and_verify(&valid_mal_wire).is_ok());

    let bad_mal_wire =
        hex_decode(&disk_signed.ed25519_malleability.malleated_signed_cbor_hex).unwrap();
    assert!(
        SignedObject::<Snapshot>::decode_and_verify(&bad_mal_wire).is_err(),
        "strict Ed25519 must reject malleated S + L signature"
    );
}
