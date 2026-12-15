#!/usr/bin/env python3
"""Independent Format v1 golden-vector cross-check (`docs/protocols/format-v1.md` §9).

Anti-self-confirmation rules:
- Independently implements RFC 8949 §4.2.1 wire canonical validation + Unicode NFC checks.
- Independently constructs all 22 object body maps in Python from logical JSON fields
  and encodes them via `cbor2.dumps(..., canonical=True)`.
- Independently derives BLAKE3 `ObjectId`s and Ed25519 public keys / strict signatures
  via `blake3` and `cryptography`.
"""

from __future__ import annotations

import json
import struct
import sys
import unicodedata
from pathlib import Path
from typing import Any

import blake3
import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

FORMAT_MAJOR = 1
FORMAT_MINOR = 0
MAX_NESTING_DEPTH = 32
MAX_ARRAY_LEN = 1_000_000
MAX_BYTE_STRING_LEN = 8 * 1024 * 1024

# Ed25519 prime-order subgroup order L = 2^252 + 27742317777372353535851937790883648493
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

ALL_SIG_DOMAINS = [
    "alpha/v1/sig/snapshot",
    "alpha/v1/sig/reflog-author",
    "alpha/v1/sig/approval",
    "alpha/v1/sig/policy",
    "alpha/v1/sig/nodecert",
    "alpha/v1/sig/reflog-seq",
    "alpha/v1/sig/audit",
    "alpha/v1/sig/receipt",
    "alpha/v1/sig/ancestry",
    "alpha/v1/sig/device-cert",
    "alpha/v1/sig/membership",
    "alpha/v1/sig/submission",
    "alpha/v1/sig/guest-grant",
    "alpha/v1/sig/project-link",
    "alpha/v1/sig/takedown",
    "alpha/v1/sig/check-result",
    "alpha/v1/sig/deployment",
    "alpha/v1/sig/worker-lease",
    "alpha/v1/sig/release",
    "alpha/v1/sig/web-manifest",
    "alpha/v1/sig/auth",
]


class CanonicalCborError(ValueError):
    pass


def _read_arg(buf: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai <= 23:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(buf):
            raise CanonicalCborError("eof")
        val = buf[pos]
        if val < 24:
            raise CanonicalCborError("non_shortest_integer")
        return val, pos + 1
    if ai == 25:
        if pos + 2 > len(buf):
            raise CanonicalCborError("eof")
        (val,) = struct.unpack(">H", buf[pos : pos + 2])
        if val <= 0xFF:
            raise CanonicalCborError("non_shortest_integer")
        return val, pos + 2
    if ai == 26:
        if pos + 4 > len(buf):
            raise CanonicalCborError("eof")
        (val,) = struct.unpack(">I", buf[pos : pos + 4])
        if val <= 0xFFFF:
            raise CanonicalCborError("non_shortest_integer")
        return val, pos + 4
    if ai == 27:
        if pos + 8 > len(buf):
            raise CanonicalCborError("eof")
        (val,) = struct.unpack(">Q", buf[pos : pos + 8])
        if val <= 0xFFFFFFFF:
            raise CanonicalCborError("non_shortest_integer")
        return val, pos + 8
    if ai == 31:
        raise CanonicalCborError("indefinite_length")
    raise CanonicalCborError("malformed_ai")


def _validate_item(buf: bytes, pos: int, depth: int) -> int:
    if pos >= len(buf):
        raise CanonicalCborError("eof")
    ib = buf[pos]
    pos += 1
    major = ib >> 5
    ai = ib & 0x1F

    if ai == 31:
        raise CanonicalCborError("indefinite_length")

    if major in (0, 1):
        _, pos = _read_arg(buf, pos, ai)
        return pos
    if major == 2:
        length, pos = _read_arg(buf, pos, ai)
        if length > MAX_BYTE_STRING_LEN:
            raise CanonicalCborError("byte_string_too_large")
        if pos + length > len(buf):
            raise CanonicalCborError("eof")
        return pos + length
    if major == 3:
        length, pos = _read_arg(buf, pos, ai)
        if pos + length > len(buf):
            raise CanonicalCborError("eof")
        raw = buf[pos : pos + length]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalCborError("invalid_utf8") from exc
        if not unicodedata.is_normalized("NFC", text):
            raise CanonicalCborError("non_nfc_text")
        return pos + length
    if major == 4:
        next_depth = depth + 1
        if next_depth > MAX_NESTING_DEPTH:
            raise CanonicalCborError("depth_limit_exceeded")
        length, pos = _read_arg(buf, pos, ai)
        if length > MAX_ARRAY_LEN:
            raise CanonicalCborError("array_too_large")
        if len(buf) - pos < length:
            raise CanonicalCborError("eof")
        for _ in range(length):
            pos = _validate_item(buf, pos, next_depth)
        return pos
    if major == 5:
        next_depth = depth + 1
        if next_depth > MAX_NESTING_DEPTH:
            raise CanonicalCborError("depth_limit_exceeded")
        length, pos = _read_arg(buf, pos, ai)
        if length > MAX_ARRAY_LEN:
            raise CanonicalCborError("array_too_large")
        if len(buf) - pos < length * 2:
            raise CanonicalCborError("eof")
        prev_key: bytes | None = None
        for _ in range(length):
            k_start = pos
            pos = _validate_item(buf, pos, next_depth)
            k_bytes = buf[k_start:pos]
            if prev_key is not None:
                if k_bytes == prev_key:
                    raise CanonicalCborError("duplicate_map_key")
                if k_bytes < prev_key:
                    raise CanonicalCborError("unsorted_map_keys")
            prev_key = k_bytes
            pos = _validate_item(buf, pos, next_depth)
        return pos
    if major == 6:
        raise CanonicalCborError("tag_forbidden")
    if major == 7:
        if ai in (20, 21, 22):
            return pos
        if ai in (25, 26, 27):
            raise CanonicalCborError("float_forbidden")
        raise CanonicalCborError("unsupported_simple")
    raise CanonicalCborError("malformed")


def validate_canonical_cbor(buf: bytes) -> Any:
    end = _validate_item(buf, 0, 0)
    if end != len(buf):
        raise CanonicalCborError("trailing_bytes")
    return cbor2.loads(buf)


def _sort_rfc8949_4_2_1(obj: Any) -> Any:
    """Recursively orders dicts by RFC 8949 §4.2.1 bytewise lexicographic order of encoded keys.

    (`cbor2`'s `canonical=True` flag uses legacy RFC 7049 length-first `(len(k), k)` sorting,
    whereas Format v1 §2 mandates RFC 8949 §4.2.1 bytewise lexicographic sorting.)
    """
    if isinstance(obj, dict):
        items = [(_sort_rfc8949_4_2_1(k), _sort_rfc8949_4_2_1(v)) for k, v in obj.items()]
        items.sort(key=lambda kv: cbor2.dumps(kv[0]))
        return dict(items)
    if isinstance(obj, list):
        return [_sort_rfc8949_4_2_1(x) for x in obj]
    if isinstance(obj, tuple):
        return [_sort_rfc8949_4_2_1(x) for x in obj]
    return obj


def dumps_canonical(obj: Any) -> bytes:
    out = cbor2.dumps(_sort_rfc8949_4_2_1(obj))
    validate_canonical_cbor(out)
    return out


def verify_ed25519_strict(pubkey_bytes: bytes, msg: bytes, sig_bytes: bytes) -> None:
    if len(pubkey_bytes) != 32 or len(sig_bytes) != 64:
        raise ValueError("bad key/signature length")
    s_scalar = int.from_bytes(sig_bytes[32:], "little")
    if s_scalar >= ED25519_L:
        raise InvalidSignature("non-canonical S >= L")
    Ed25519PublicKey.from_public_bytes(pubkey_bytes).verify(sig_bytes, msg)


def build_object_map(kind: int, f: dict[str, Any]) -> dict[int, Any]:
    body: dict[int, Any] = {0: FORMAT_MAJOR, 1: FORMAT_MINOR, 2: kind}
    if kind == 1:  # Blob
        body[10] = [
            [
                bytes.fromhex(cr["chunk_id_hex"]),
                bytes.fromhex(cr["content_key_hex"]),
                cr["offset"],
                cr["length"],
            ]
            for cr in f["chunk_refs"]
        ]
        body[11] = f["total_size"]
        if f.get("media_hint") is not None:
            body[100] = f["media_hint"]
    elif kind == 2:  # Tree
        body[10] = [
            [e["name"], e["mode"], e["entry_kind"], bytes.fromhex(e["object_id_hex"])]
            for e in f["entries"]
        ]
    elif kind == 3:  # Snapshot
        body[10] = bytes.fromhex(f["tree_id_hex"])
        body[11] = [bytes.fromhex(p) for p in f["parents_hex"]]
        body[12] = {
            0: bytes.fromhex(f["author"]["identity_pubkey_hex"]),
            1: bytes.fromhex(f["author"]["device_pubkey_hex"]),
        }
        body[13] = {
            0: bytes.fromhex(f["committer"]["identity_pubkey_hex"]),
            1: bytes.fromhex(f["committer"]["device_pubkey_hex"]),
        }
        body[14] = f["timestamp"]
        body[15] = f["message"]
        if f.get("cr_id_hex") is not None:
            body[100] = bytes.fromhex(f["cr_id_hex"])
    elif kind == 4:  # Manifest
        body[10] = bytes.fromhex(f["snapshot_id_hex"])
        body[11] = (
            bytes.fromhex(f["parent_manifest_id_hex"])
            if f["parent_manifest_id_hex"] is not None
            else None
        )
        body[12] = {bytes.fromhex(k): bytes.fromhex(v) for k, v in f["objects"]}
        body[13] = [bytes.fromhex(cid) for cid in f["chunk_ids_hex"]]
    elif kind == 5:  # RefLogEntry
        body[10] = bytes.fromhex(f["project_id_hex"])
        body[11] = f["seq"]
        body[12] = bytes.fromhex(f["prev_hash_hex"])
        body[13] = [
            [
                bytes.fromhex(u["ref_id_hex"]),
                u["ref_class"],
                bytes.fromhex(u["old_target_hex"]) if u["old_target_hex"] else None,
                bytes.fromhex(u["new_target_hex"]) if u["new_target_hex"] else None,
            ]
            for u in f["updates"]
        ]
        body[14] = f["policy_version"]
        body[15] = [
            validate_canonical_cbor(bytes.fromhex(a)) for a in f["approvals_cbor_hex"]
        ]
        body[16] = f["timestamp"]
        body[17] = [bytes.fromhex(c) for c in f["manifest_chunk_ids_hex"]]
        body[18] = bytes.fromhex(f["manifest_ptr_ct_hex"])
        body[19] = bytes.fromhex(f["replica_receipts_digest_hex"])
        body[20] = f["epoch"]
        if f.get("ancestry_attestation_cbor_hex") is not None:
            body[100] = validate_canonical_cbor(
                bytes.fromhex(f["ancestry_attestation_cbor_hex"])
            )
    elif kind == 6:  # Approval
        body[10] = bytes.fromhex(f["approver_identity_hex"])
        body[11] = f["rank"]
        body[12] = f["stage"]
        body[13] = bytes.fromhex(f["head_snapshot_id_hex"])
        body[14] = bytes.fromhex(f["target_ref_id_hex"])
        body[15] = bytes.fromhex(f["cr_id_hex"])
        body[16] = f["timestamp"]
        if f.get("solo_author") is not None:
            body[100] = f["solo_author"]
    elif kind in (7, 9, 12):  # Policy, AuditEntry, ChangeRequest
        pass
    elif kind == 8:  # NodeCert
        body[10] = bytes.fromhex(f["node_id_hex"])
        body[11] = f["class_bits"]
        body[12] = bytes.fromhex(f["operator_identity_hex"])
        body[13] = f["failure_domain"]
        body[14] = f["not_before"]
        body[15] = f["not_after"]
        body[16] = list(f["capabilities"])
        body[17] = bytes.fromhex(f["network_id_hex"])
    elif kind == 10:  # Conflict
        body[10] = bytes.fromhex(f["base_hex"]) if f["base_hex"] else None
        body[11] = bytes.fromhex(f["ours_hex"])
        body[12] = bytes.fromhex(f["theirs_hex"])
        body[13] = f["path_hint"]
        body[14] = f["conflict_type"]
    elif kind == 11:  # Symlink
        body[10] = f["target"]
    elif kind == 13:  # MembershipEvent
        body[10] = f["action"]
        body[11] = bytes.fromhex(f["subject_identity_hex"])
        body[12] = f["rank"]
        body[13] = bytes.fromhex(f["scope_hex"]) if f["scope_hex"] else None
        body[14] = (
            bytes.fromhex(f["mls_commit_hash_hex"])
            if f["mls_commit_hash_hex"]
            else None
        )
        body[15] = [
            validate_canonical_cbor(bytes.fromhex(a)) for a in f["approvals_cbor_hex"]
        ]
        body[16] = f["timestamp"]
    elif kind == 14:  # KeyLogEntry
        body[10] = f["epoch"]
        body[11] = (
            bytes.fromhex(f["prev_keylog_id_hex"]) if f["prev_keylog_id_hex"] else None
        )
        body[12] = bytes.fromhex(f["wrapped_prev_keys_hex"])
    elif kind == 15:  # Submission
        body[10] = bytes.fromhex(f["contributor_identity_hex"])
        body[11] = bytes.fromhex(f["base_snapshot_id_hex"])
        body[12] = bytes.fromhex(f["bundle_ct_hex"])
        body[13] = bytes.fromhex(f["sealed_bundle_key_hex"])
        body[14] = f["size"]
        body[15] = f["timestamp"]
    elif kind == 16:  # GuestGrant
        body[10] = bytes.fromhex(f["guest_identity_hex"])
        body[11] = bytes.fromhex(f["snapshot_id_hex"])
        body[12] = bytes.fromhex(f["sealed_chunkrefs_hex"])
        body[13] = f["expires_at"]
        body[14] = f["max_downloads"]
    elif kind == 17:  # ProjectLink
        body[10] = bytes.fromhex(f["from_project_hex"])
        body[11] = bytes.fromhex(f["to_project_hex"])
        body[12] = bytes.fromhex(f["to_snapshot_id_hex"])
        body[13] = f["purpose"]
        body[14] = bytes.fromhex(f["created_by_hex"])
    elif kind == 18:  # TakedownNotice
        body[10] = bytes.fromhex(f["network_id_hex"])
        body[11] = [bytes.fromhex(c) for c in f["chunk_ids_hex"]]
        body[12] = f["reason_code"]
        body[13] = f["timestamp"]
    elif kind == 19:  # CheckResult
        body[10] = bytes.fromhex(f["cr_id_hex"])
        body[11] = bytes.fromhex(f["head_snapshot_id_hex"])
        body[12] = f["check_name"]
        body[13] = f["status"]
        body[14] = bytes.fromhex(f["reporter_identity_hex"])
    elif kind == 20:  # DeploymentRecord
        body[10] = f["environment"]
        body[11] = f["version"]
        body[12] = bytes.fromhex(f["snapshot_id_hex"])
        body[13] = [bytes.fromhex(h) for h in f["artifact_hashes_hex"]]
        body[14] = bytes.fromhex(f["deployer_hex"])
    elif kind == 21:  # WorkerLease
        body[10] = bytes.fromhex(f["job_id_hex"])
        body[11] = bytes.fromhex(f["worker_id_hex"])
        body[12] = f["trust_level"]
        body[13] = f["expires_at"]
    elif kind == 22:  # KeyGrant
        body[10] = bytes.fromhex(f["ephemeral_pubkey_hex"])
        body[11] = bytes.fromhex(f["nonce_hex"])
        body[12] = bytes.fromhex(f["ciphertext_hex"])
    else:
        raise ValueError(f"unknown kind {kind}")
    return body


def check_cbor_vectors(vectors_dir: Path) -> int:
    data = json.loads((vectors_dir / "cbor_canonical.json").read_text("utf-8"))
    count = 0
    for item in data["valid"]:
        raw = bytes.fromhex(item["canonical_cbor_hex"])
        decoded = validate_canonical_cbor(raw)
        kind = item["kind"]
        if kind in ("unsigned", "negative"):
            expected: Any = int(item["value"])
        elif kind == "text":
            expected = item["value"]
        elif kind == "bytes":
            expected = bytes.fromhex(item["value"])
        elif kind == "map_int_bool":
            expected = {int(k): v for k, v in item["value"]}
        elif kind == "depth32_null":
            expected = None
            for _ in range(int(item["value"])):
                expected = [expected]
        else:
            raise AssertionError(f"unhandled kind {kind}")
        assert decoded == expected, f"CBOR decode mismatch for {item['name']}"
        reencoded = dumps_canonical(decoded)
        assert reencoded == raw, f"CBOR re-encode mismatch for {item['name']}"
        count += 1

    for inv in data["invalid"]:
        raw = bytes.fromhex(inv["invalid_cbor_hex"])
        rejected = False
        try:
            validate_canonical_cbor(raw)
        except CanonicalCborError:
            rejected = True
        assert rejected, f"invalid CBOR vector {inv['name']} was NOT rejected"
        count += 1
    return count


def check_object_vectors(vectors_dir: Path) -> int:
    data = json.loads((vectors_dir / "objects_v1.json").read_text("utf-8"))
    cr = data["chunk_ref"]
    cr_cbor = dumps_canonical(
        [
            bytes.fromhex(cr["chunk_id_hex"]),
            bytes.fromhex(cr["content_key_hex"]),
            cr["offset"],
            cr["length"],
        ]
    )
    assert cr_cbor.hex() == cr["canonical_cbor_hex"], "ChunkRef CBOR mismatch"

    objects = data["objects"]
    assert len(objects) == 22, f"expected 22 object kinds, got {len(objects)}"
    for idx, obj in enumerate(objects, start=1):
        assert obj["kind"] == idx
        py_map = build_object_map(obj["kind"], obj["fields"])
        py_cbor = dumps_canonical(py_map)
        assert (
            py_cbor.hex() == obj["canonical_cbor_hex"]
        ), f"Object kind {obj['kind']} ({obj['kind_name']}) canonical CBOR mismatch"
        py_oid = blake3.blake3(py_cbor).hexdigest()
        assert (
            py_oid == obj["object_id_hex"]
        ), f"Object kind {obj['kind']} ({obj['kind_name']}) BLAKE3 ObjectId mismatch"
    return 1 + len(objects)


def check_signed_vectors(vectors_dir: Path) -> int:
    data = json.loads((vectors_dir / "signed_objects_v1.json").read_text("utf-8"))
    signed_list = data["signed_objects"]
    assert len(signed_list) == 14, f"expected 14 signed kinds, got {len(signed_list)}"
    count = 0

    for sv in signed_list:
        seed = bytes.fromhex(sv["signer_seed_hex"])
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        pub_bytes = priv.public_key().public_bytes_raw()
        assert pub_bytes.hex() == sv["signer_pubkey_hex"], f"pubkey mismatch {sv['kind_name']}"

        body_bytes = bytes.fromhex(sv["canonical_body_hex"])
        body_val = validate_canonical_cbor(body_bytes)
        assert dumps_canonical(body_val) == body_bytes
        assert blake3.blake3(body_bytes).hexdigest() == sv["object_id_hex"]

        suite_be = struct.pack(">H", sv["suite_id"])
        signing_input = sv["domain"].encode("ascii") + b"\x00" + suite_be + body_bytes
        assert signing_input.hex() == sv["signing_input_hex"]

        py_sig = priv.sign(signing_input)
        assert py_sig.hex() == sv["signature_hex"], f"Ed25519 sig mismatch {sv['kind_name']}"
        verify_ed25519_strict(pub_bytes, signing_input, py_sig)

        # Cross-domain separation check against all 20 other domains
        for other_domain in ALL_SIG_DOMAINS:
            if other_domain == sv["domain"]:
                continue
            wrong_input = other_domain.encode("ascii") + b"\x00" + suite_be + body_bytes
            failed = False
            try:
                verify_ed25519_strict(pub_bytes, wrong_input, py_sig)
            except InvalidSignature:
                failed = True
            assert failed, f"{sv['domain']} verified under {other_domain}!"

        envelope = {
            0: body_val,
            1: sv["suite_id"],
            2: pub_bytes,
            3: py_sig,
        }
        assert dumps_canonical(envelope).hex() == sv["signed_object_cbor_hex"]
        count += 1

    # Sequenced RefLogEntry with two approvals + ancestry attestation + two authority seq_sigs
    seq = data["sequenced_reflog_with_two_approvals"]
    author_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seq["author_seed_hex"]))
    author_pub = author_priv.public_key().public_bytes_raw()
    assert author_pub.hex() == seq["author_pubkey_hex"]

    reflog_body_bytes = bytes.fromhex(seq["canonical_body_hex"])
    reflog_body = validate_canonical_cbor(reflog_body_bytes)
    assert blake3.blake3(reflog_body_bytes).hexdigest() == seq["object_id_hex"]
    assert len(reflog_body[15]) == 2, "expected 2 signed approvals in RefLogEntry"

    for app_env in reflog_body[15]:
        app_body_bytes = dumps_canonical(app_env[0])
        app_input = (
            b"alpha/v1/sig/approval\x00"
            + struct.pack(">H", app_env[1])
            + app_body_bytes
        )
        verify_ed25519_strict(app_env[2], app_input, app_env[3])

    anc_env = reflog_body[100]
    anc_input = (
        b"alpha/v1/sig/ancestry\x00"
        + struct.pack(">H", anc_env[1])
        + dumps_canonical(anc_env[0])
    )
    verify_ed25519_strict(anc_env[2], anc_input, anc_env[3])

    author_input = (
        b"alpha/v1/sig/reflog-author\x00"
        + struct.pack(">H", seq["suite_id"])
        + reflog_body_bytes
    )
    author_sig = author_priv.sign(author_input)
    assert author_sig.hex() == seq["author_signature_hex"]

    seq_input = (
        b"alpha/v1/sig/reflog-seq\x00"
        + struct.pack(">H", seq["suite_id"])
        + reflog_body_bytes
        + author_sig
    )
    assert seq_input.hex() == seq["seq_signing_input_hex"]

    py_seq_sigs = []
    for s_item in seq["seq_sigs"]:
        a_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(s_item["authority_seed_hex"]))
        a_pub = a_priv.public_key().public_bytes_raw()
        assert a_pub.hex() == s_item["node_id_hex"]
        a_sig = a_priv.sign(seq_input)
        assert a_sig.hex() == s_item["signature_hex"]
        verify_ed25519_strict(a_pub, seq_input, a_sig)
        py_seq_sigs.append([a_pub, a_sig])

    seq_wrapper = {
        0: reflog_body,
        1: seq["suite_id"],
        2: author_pub,
        3: author_sig,
        100: py_seq_sigs,
        101: [seq["raft_term"], seq["raft_index"]],
    }
    assert dumps_canonical(seq_wrapper).hex() == seq["sequenced_cbor_hex"]
    count += 1

    # Strict Ed25519 malleability check
    mal = data["ed25519_malleability"]
    mal_pub = bytes.fromhex(mal["signer_pubkey_hex"])
    mal_body = bytes.fromhex(mal["canonical_body_hex"])
    mal_input = (
        mal["domain"].encode("ascii")
        + b"\x00"
        + struct.pack(">H", mal["suite_id"])
        + mal_body
    )
    verify_ed25519_strict(mal_pub, mal_input, bytes.fromhex(mal["valid_signature_hex"]))

    bad_sig = bytes.fromhex(mal["malleated_signature_hex"])
    assert int.from_bytes(bad_sig[32:], "little") >= ED25519_L
    mal_rejected = False
    try:
        verify_ed25519_strict(mal_pub, mal_input, bad_sig)
    except InvalidSignature:
        mal_rejected = True
    assert mal_rejected, "malleated Ed25519 signature S + L must be rejected"
    count += 1

    return count


def main() -> int:
    vectors_dir = Path(__file__).resolve().parent.parent
    c_count = check_cbor_vectors(vectors_dir)
    o_count = check_object_vectors(vectors_dir)
    s_count = check_signed_vectors(vectors_dir)
    print(
        f"OK: verified {c_count} CBOR vectors, {o_count} object vectors, "
        f"{s_count} signed/sequenced/malleability vectors"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
