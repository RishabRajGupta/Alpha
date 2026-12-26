//! Real-process authority daemon (`alpha-authorityd`) used by `tests/authority_processes.rs` (`F2-7`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use alpha_authority::{LocalAuthoritySigner, NODE_CLASS_AUTHORITY};
use alpha_authority_node::{AuthorityNode, WallClock};
use alpha_crypto::{ed25519_public_key, Clock, SecretKey, SUITE_ID_V1};
use alpha_format::{
    NodeCert, ObjectId, ObjectSchema, RefClass, RefLogEntry, RefUpdate, SignedObject,
};
use openraft::BasicNode;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: alpha-authorityd <id> <bind_addr> <data_dir> <peer1,peer2,peer3>");
        std::process::exit(2);
    }
    let id: u64 = args[1].parse().unwrap_or(1);
    let bind_addr = &args[2];
    let data_dir = PathBuf::from(&args[3]);
    let peers: Vec<String> = args[4].split(',').map(str::to_string).collect();

    let root_sk = SecretKey::from_bytes([0x01u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sks = [
        SecretKey::from_bytes([0x11u8; 32]),
        SecretKey::from_bytes([0x12u8; 32]),
        SecretKey::from_bytes([0x13u8; 32]),
    ];
    let pks: Vec<[u8; 32]> = sks.iter().map(ed25519_public_key).collect();
    let my_sk = sks[(id as usize - 1) % 3].duplicate();
    let my_pk = ed25519_public_key(&my_sk);
    let now = WallClock.now_ms();
    let cert = match SignedObject::sign(
        SUITE_ID_V1,
        &root_sk,
        NodeCert {
            node_id: my_pk,
            class_bits: NODE_CLASS_AUTHORITY,
            operator_identity: my_pk,
            failure_domain: format!("fd-{id}"),
            not_before: now.saturating_sub(60_000),
            not_after: now.saturating_add(3_600_000),
            capabilities: vec!["authority".into()],
            network_id: [0xF2u8; 16],
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cert sign failed: {e}");
            std::process::exit(1);
        }
    };

    let node = match AuthorityNode::start(id, bind_addr, &data_dir, root_pk, pks, 1, cert).await {
        Ok(n) => n,
        Err(e) => {
            eprintln!("start failed: {e}");
            std::process::exit(1);
        }
    };

    if id == 1 {
        let mut members = BTreeMap::new();
        for (idx, addr) in peers.iter().enumerate() {
            members.insert((idx + 1) as u64, BasicNode { addr: addr.clone() });
        }
        // Retry briefly until peers bind their TCP ports
        for _ in 0..30 {
            if node.initialize_cluster(members.clone()).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    println!("READY id={id} addr={}", node.addr);
    let _ = std::io::stdout().flush();

    let stdin = std::io::stdin();
    let author_sk = SecretKey::from_bytes([0x55u8; 32]);
    let signer = LocalAuthoritySigner::new(my_sk);
    let pid = [0xF2u8; 16];

    for line in stdin.lock().lines().map_while(Result::ok) {
        let t = line.trim();
        if t == "IS_LEADER" {
            let lid = node.raft.current_leader().await.unwrap_or(0);
            println!("LEADER={lid}");
            let _ = std::io::stdout().flush();
        } else if let Some(seq_str) = t.strip_prefix("PROPOSE ") {
            let seq: u64 = seq_str.parse().unwrap_or(1);
            let prev_hash = if seq == 1 {
                [0u8; 32]
            } else {
                let entries = node.storage.get_reflog_entries(&pid, 0, 10);
                entries
                    .last()
                    .and_then(|b| alpha_format::SequencedRefLogEntry::decode_and_verify(b).ok())
                    .and_then(|s| s.entry.body.to_cbor_body().ok())
                    .and_then(|v| alpha_format::encode_canonical(&v).ok())
                    .map(|b| alpha_crypto::blake3_hash(&b))
                    .unwrap_or([0u8; 32])
            };
            let entry = match SignedObject::sign(
                SUITE_ID_V1,
                &author_sk,
                RefLogEntry {
                    project_id: pid,
                    seq,
                    prev_hash,
                    updates: vec![RefUpdate {
                        ref_id: [0x01u8; 16],
                        ref_class: RefClass::Main,
                        old_target: if seq == 1 {
                            None
                        } else {
                            Some(ObjectId([(seq - 1) as u8; 32]))
                        },
                        new_target: Some(ObjectId([seq as u8; 32])),
                    }],
                    policy_version: 1,
                    approvals: Vec::new(),
                    timestamp: WallClock.now_ms(),
                    manifest_chunk_ids: Vec::new(),
                    manifest_ptr_ct: Vec::new(),
                    replica_receipts_digest: [0u8; 32],
                    epoch: 0,
                    ancestry_attestation: None,
                },
            ) {
                Ok(e) => e,
                Err(e) => {
                    println!("ERR {e}");
                    continue;
                }
            };
            if seq == 1 {
                let _ = node
                    .propose_command(alpha_authority::AuthorityCommand::SetTrustedAuthors {
                        authors: vec![ed25519_public_key(&author_sk)],
                    })
                    .await;
            }
            match node
                .propose_quorum_ref_update(entry, None, &[&signer])
                .await
            {
                Ok(_) => println!("OK seq={seq}"),
                Err(e) => println!("ERR {e}"),
            }
            let _ = std::io::stdout().flush();
        } else if t == "QUIT" {
            break;
        }
    }

    node.shutdown().await;
}
