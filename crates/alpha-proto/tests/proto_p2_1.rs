//! P2-1 integration tests: `/alpha/sync/1` wire framing, all 27 message types,
//! 13 wire error codes, canonical CBOR envelope, and `wasm32` compatibility.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_format::ObjectId;
use alpha_proto::{
    MessageType, ProtoError, SyncEnvelope, SyncMessage, WireErrorCode, FLAG_OPTIONAL,
    MAX_CHUNK_FRAME_LEN, MAX_FRAME_LEN, MAX_GET_COMMITS_LIMIT, SYNC_PROTOCOL_ID,
};

fn check_all_27_messages_and_13_errors_roundtrip() {
    assert_eq!(SYNC_PROTOCOL_ID, "/alpha/sync/1");
    assert_eq!(MAX_FRAME_LEN, 4 * 1024 * 1024);
    assert_eq!(MAX_CHUNK_FRAME_LEN, 1024 * 1024 + 64);
    assert_eq!(MAX_GET_COMMITS_LIMIT, 64);

    let pid = [0x11u8; 16];
    let id32 = [0x22u8; 32];
    let oid = ObjectId::from([0x33u8; 32]);

    let messages = vec![
        SyncMessage::Hello {
            protocol_major: 1,
            protocol_minor: 0,
            node_id: id32,
        },
        SyncMessage::GetRefLog {
            project_id: pid,
            since_seq: 42,
        },
        SyncMessage::RefLogEntries {
            entries: vec![vec![1, 2, 3]],
        },
        SyncMessage::GetManifest { manifest_id: oid },
        SyncMessage::Manifest {
            manifest_bytes: vec![4, 5, 6],
        },
        SyncMessage::HaveChunks {
            chunk_ids: vec![id32],
        },
        SyncMessage::GetChunks {
            chunk_ids: vec![id32],
        },
        SyncMessage::Chunk {
            chunk_id: id32,
            stored: vec![7; 64],
        },
        SyncMessage::PutChunk {
            chunk_id: id32,
            stored: vec![8; 64],
        },
        SyncMessage::PutAck {
            chunk_id: id32,
            receipt_bytes: Some(vec![9, 10]),
        },
        SyncMessage::ProposeRefUpdate {
            entry_bytes: vec![11, 12],
        },
        SyncMessage::RefUpdateResult {
            accepted: true,
            seq: 5,
            sequenced_bytes: Some(vec![13]),
            error_code: None,
        },
        SyncMessage::Challenge {
            chunk_id: id32,
            nonce: [0x44; 32],
        },
        SyncMessage::ChallengeResponse {
            chunk_id: id32,
            answer: [0x55; 32],
        },
        SyncMessage::DirectoryQuery {
            project_id: pid,
            chunk_ids: vec![id32],
        },
        SyncMessage::DirectoryAnswer {
            holdings: vec![(id32, vec![[0x66; 32]])],
        },
        SyncMessage::PublishKeyPackages {
            project_id: pid,
            device_pubkey: id32,
            packages: vec![vec![14, 15]],
        },
        SyncMessage::GetKeyPackage {
            project_id: pid,
            target_device: id32,
        },
        SyncMessage::KeyPackageAnswer {
            key_package: Some(vec![16, 17]),
        },
        SyncMessage::SubmitCommit {
            project_id: pid,
            source_epoch: 3,
            commit_bytes: vec![18, 19],
            welcome_bytes: Some(vec![20]),
        },
        SyncMessage::CommitResult {
            accepted: false,
            new_epoch: 4,
            error_code: Some(WireErrorCode::StaleEpoch),
        },
        SyncMessage::GetCommits {
            project_id: pid,
            since_epoch: 1,
            limit: 64,
        },
        SyncMessage::Commits {
            commits: vec![vec![21, 22]],
        },
        SyncMessage::GetWelcome {
            project_id: pid,
            target_device: id32,
        },
        SyncMessage::Welcome {
            welcome_bytes: Some(vec![23, 24]),
        },
        SyncMessage::SubmitProposal {
            project_id: pid,
            epoch: 4,
            proposal_bytes: vec![25, 26],
        },
        SyncMessage::Error {
            code: WireErrorCode::InboxClosed,
            detail: "inbox closed".into(),
        },
    ];
    assert_eq!(messages.len(), 27);

    let mut stream = Vec::new();
    for (idx, msg) in messages.iter().enumerate() {
        let env = SyncEnvelope {
            request_id: (idx as u64) + 100,
            flags: if idx % 2 == 0 { FLAG_OPTIONAL } else { 0 },
            message: msg.clone(),
        };
        let frame = env.encode_frame().expect("encode frame");
        let decoded = SyncEnvelope::decode_frame(&frame).expect("decode frame");
        assert_eq!(decoded, env);
        stream.extend_from_slice(&frame);
    }

    // Stream framing reader parses all 27 concatenated frames sequentially.
    let mut cursor = stream.as_slice();
    let mut count = 0usize;
    while !cursor.is_empty() {
        let (env, rest) = SyncEnvelope::read_next_frame(cursor).expect("read next");
        assert_eq!(env.message, messages[count]);
        cursor = rest;
        count += 1;
    }
    assert_eq!(count, 27);

    // All 13 wire error codes roundtrip.
    for code_num in 1u16..=13 {
        let code = WireErrorCode::from_u16(code_num).expect("valid wire code");
        assert_eq!(code as u16, code_num);
    }
    assert_eq!(
        WireErrorCode::from_u16(14),
        Err(ProtoError::UnknownWireErrorCode(14))
    );
}

fn check_limits_and_rejections() {
    let pid = [0x11u8; 16];
    let id32 = [0x22u8; 32];

    // GetCommits limit > 64 rejected.
    let too_many_commits = SyncEnvelope::new(
        1,
        SyncMessage::GetCommits {
            project_id: pid,
            since_epoch: 0,
            limit: 65,
        },
    );
    assert_eq!(
        too_many_commits.encode_frame(),
        Err(ProtoError::CommitLimitExceeded(65))
    );

    // Oversized Chunk frame (> 1 MiB + 64) rejected.
    let oversized_chunk = SyncEnvelope::new(
        2,
        SyncMessage::Chunk {
            chunk_id: id32,
            stored: vec![0u8; MAX_CHUNK_FRAME_LEN + 1],
        },
    );
    assert_eq!(
        oversized_chunk.encode_frame(),
        Err(ProtoError::FrameTooLarge)
    );

    // Truncated frame rejected.
    assert_eq!(
        SyncEnvelope::decode_frame(&[0, 0, 0, 10, 0xa0]),
        Err(ProtoError::TruncatedFrame)
    );

    // Reserved flags rejected.
    let bad_flags = SyncEnvelope {
        request_id: 3,
        flags: 0x02,
        message: SyncMessage::GetRefLog {
            project_id: pid,
            since_seq: 0,
        },
    };
    assert_eq!(
        bad_flags.encode_frame(),
        Err(ProtoError::ReservedFlagsSet(0x02))
    );

    // Unknown MessageType rejected.
    assert_eq!(
        MessageType::from_u8(99),
        Err(ProtoError::UnknownMessageType(99))
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn all_27_messages_and_13_errors_roundtrip_native() {
        check_all_27_messages_and_13_errors_roundtrip();
    }

    #[test]
    fn limits_and_rejections_native() {
        check_limits_and_rejections();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn all_27_messages_and_13_errors_roundtrip_wasm32() {
        check_all_27_messages_and_13_errors_roundtrip();
    }

    #[wasm_bindgen_test]
    fn limits_and_rejections_wasm32() {
        check_limits_and_rejections();
    }
}
