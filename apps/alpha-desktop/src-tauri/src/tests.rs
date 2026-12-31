#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;

#[test]
fn desktop_vault_vcs_sync_collab_and_gov_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let path_str = dir.path().to_string_lossy().to_string();
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };

    // 1. Init repo with single-copy risk accepted -> Amber exit code 9
    let status = repo_init_inner(&mut vault, &path_str, "desktop-pw-1", 2, true).expect("init");
    assert_eq!(status.durability.exit_code, 9);
    assert_eq!(status.active_branch, "main");

    // 2. Write file, see 'A' in status, commit snapshot, verify
    fs::write(dir.path().join("README.md"), b"# Alpha Desktop\n").expect("write");
    let st2 = repo_status_inner(&mut vault).expect("status");
    assert_eq!(st2.changes.len(), 1);
    assert_eq!(st2.changes[0].status, "A");

    let snap = repo_snapshot_inner(&mut vault, "first desktop snapshot").expect("snap");
    assert_eq!(snap.message, "first desktop snapshot");
    let log = repo_log_inner(&mut vault, 10).expect("log");
    assert_eq!(log.len(), 1);
    let vr = repo_verify_inner(&mut vault).expect("verify");
    assert!(vr.ok);

    // 3. Branch create + checkout
    let br = repo_branch_create_inner(&mut vault, "feat/ui").expect("branch");
    assert_eq!(br.name, "feat/ui");
    let st_br = repo_checkout_inner(&mut vault, "feat/ui").expect("checkout");
    assert_eq!(st_br.active_branch, "feat/ui");
    let _ = repo_checkout_inner(&mut vault, "main").expect("back to main");

    // 4. Add 2 local simulated storage replicas -> durability stays simulated until real verified receipts
    let d1 = storage_add_inner(&mut vault, "node-east", "us-east-1", None).expect("add1");
    assert_eq!(d1.exit_code, 9);
    assert!(d1.label.contains("Simulated"));
    let d2 = storage_add_inner(&mut vault, "node-west", "eu-west-1", None).expect("add2");
    assert_eq!(d2.exit_code, 9);
    assert!(d2.label.contains("Simulated"));
    let push = sync_push_inner(&mut vault).expect("push");
    assert_eq!(push.seq, 1);
    let pull = sync_pull_inner(&mut vault).expect("pull");
    assert_eq!(pull.action, "pull");

    // 5. Encrypted Inbox & Guest Grants
    let pk = inbox_pubkey_inner(&mut vault).expect("pk");
    let sealed = inbox_seal_inner(&mut vault, &pk, "main", "hello ui", "patch body").expect("seal");
    let opened = inbox_open_inner(&mut vault, &sealed).expect("open");
    assert_eq!(opened.message, "hello ui");

    let grant = grant_issue_inner(&mut vault, &pk, 3600, 2, None).expect("grant");
    let gv = grant_verify_inner(&mut vault, &grant.grant_cbor_hex, &pk).expect("verify grant");
    assert!(gv.valid);
    assert_eq!(gv.remaining_downloads, 1);

    // 6. Change Requests & Audit Chain
    let cr = cr_create_inner(&mut vault, "Ship Desktop", "main").expect("cr");
    assert!(cr_merge_check_inner(&mut vault, &cr.id).is_err());
    let approved = cr_approve_inner(&mut vault, &cr.id, 1).expect("approve");
    assert!(approved.ready_to_merge);
    let mc = cr_merge_check_inner(&mut vault, &cr.id).expect("merge check");
    assert!(mc.ready);
    let audit = audit_verify_inner(&mut vault).expect("audit");
    assert!(audit.verified);
    assert!(audit.record_count >= 2);

    // 7. Global P2P Identity, Ticket, Sanitization & Lock/Unlock
    assert!(
        !get_identity_status_inner(&vault)
            .expect("id status")
            .has_identity
    );
    let created = create_or_import_identity_inner(&mut vault, None).expect("create id");
    assert!(created.node_id.starts_with("alpha-id:"));
    assert_eq!(
        export_identity_key_with_reauth_inner(&vault, true, Some("desktop-pw-1")).expect("export"),
        created.recovery_key_hex
    );
    let p2p = get_p2p_ticket_inner(&mut vault).expect("p2p ticket");
    assert!(p2p.node_id.starts_with("alpha-id:"));
    assert!(p2p.ticket.starts_with("alpha-iroh-v1:"));
    assert!(storage_add_inner(&mut vault, "bad", "dom", Some("bad](http://evil")).is_err());

    vault.lock();
    assert!(repo_status_inner(&mut vault).is_err());
    let unlocked = repo_unlock_inner(&mut vault, &path_str, "desktop-pw-1").expect("unlock");
    assert_eq!(unlocked.active_branch, "main");
}

#[test]
fn unborn_repo_durability_is_pending_amber() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let st =
        repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 1, true).expect("init");
    assert_eq!(st.head_short, "unborn");
    assert_eq!(st.durability.state, "SingleCopyAmber");
    assert_eq!(st.durability.label, "Pending · No Snapshots");
}

#[test]
fn storage_add_rejects_self_and_duplicates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let created = create_or_import_identity_inner(&mut vault, None).expect("create id");
    let _ =
        repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 1, true).expect("init");

    // Adding self node ID must fail
    let self_err = storage_add_inner(&mut vault, "self", "local", Some(&created.node_id))
        .expect_err("self replica must be rejected");
    assert!(self_err.message.contains("own node identity"));

    // Adding a replica then duplicating by label or URL must fail
    let _ = storage_add_inner(
        &mut vault,
        "node-eu-1",
        "eu-west-1",
        Some("https://relay.example.com"),
    )
    .expect("first add");
    let dup_label = storage_add_inner(
        &mut vault,
        "node-eu-1",
        "us-east-1",
        Some("https://relay2.example.com"),
    )
    .expect_err("duplicate label must be rejected");
    assert!(dup_label.message.contains("duplicate storage replica"));
    let dup_url = storage_add_inner(
        &mut vault,
        "node-eu-2",
        "eu-west-2",
        Some("https://relay.example.com"),
    )
    .expect_err("duplicate url must be rejected");
    assert!(dup_url.message.contains("duplicate storage replica"));
}

#[test]
fn join_fails_loudly_on_unreachable_peer() {
    let dead_dir = tempfile::tempdir().expect("dead");
    let dead_node =
        AlphaP2pNode::start_blocking(Some([0x55u8; 32]), Some(dead_dir.path().to_path_buf()))
            .expect("dead node");
    let dead_ticket = dead_node.ticket().expect("ticket");

    let target_dir = tempfile::tempdir().expect("target");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let bob_id = create_or_import_identity_inner(&mut vault, None).expect("create id");
    let bob_pk = hex_decode_32(bob_id.node_id.strip_prefix("alpha-id:").unwrap()).unwrap();

    // Legacy ticket without invite must be rejected (no fallback)
    let legacy_err = join_repo_by_ticket_inner(
        &mut vault,
        &dead_ticket,
        &target_dir.path().to_string_lossy(),
        "pw",
    )
    .expect_err("legacy ticket join must be rejected");
    assert!(legacy_err.message.contains("alpha-invite-v1:"));

    let dead_invite = dead_node
        .create_invite(
            [0x11u8; 16],
            bob_pk,
            alpha_store::Role::Writer,
            true,
            60_000,
        )
        .expect("dead invite");
    dead_node.shutdown();

    let err = join_repo_by_ticket_inner(
        &mut vault,
        &dead_invite,
        &target_dir.path().to_string_lossy(),
        "pw",
    )
    .expect_err("unreachable peer must fail loudly");
    assert!(!err.message.is_empty());
    assert!(
        vault.session.is_none(),
        "must not unlock blank repo on failure"
    );
    assert!(!target_dir.path().join(REPO_DIR_NAME).exists());
}

#[test]
fn join_adopts_remote_project_id_and_materializes_files() {
    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let alice_dir = tempfile::tempdir().expect("alice");
    let alice_id_dir = tempfile::tempdir().expect("alice_id");
    let mut alice_vault = SessionVault {
        session: None,
        argon_params: Some(argon),
        identity_dir_override: Some(alice_id_dir.path().to_path_buf()),
    };
    let _ = create_or_import_identity_inner(&mut alice_vault, None).expect("alice id");
    let alice_st = repo_init_inner(
        &mut alice_vault,
        &alice_dir.path().to_string_lossy(),
        "pw",
        1,
        true,
    )
    .expect("alice init");
    fs::write(alice_dir.path().join("hello.txt"), b"hello peer b\n").expect("write");
    let _snap = repo_snapshot_inner(&mut alice_vault, "initial").expect("snap");
    let alice_ticket = get_p2p_ticket_inner(&mut alice_vault)
        .expect("ticket")
        .ticket;

    // Also verify query_peer_project_id requires allowlist & returns Alice's exact project_id
    let bob_id_dir = tempfile::tempdir().expect("bob_id");
    let mut bob_vault = SessionVault {
        session: None,
        argon_params: Some(argon),
        identity_dir_override: Some(bob_id_dir.path().to_path_buf()),
    };
    let bob_id = create_or_import_identity_inner(&mut bob_vault, None).expect("bob id");
    let bob_sk = hex_decode_32(&bob_id.recovery_key_hex).expect("bob sk");
    let bob_pk = ed25519_public_key(&SecretKey::from_bytes(bob_sk));
    let probe = AlphaP2pNode::start_blocking(Some(bob_sk), None).expect("probe");
    assert!(probe.query_peer_project_id(&alice_ticket).is_err());
    if let Some(ref s) = alice_vault.session
        && let Some(ref node) = s.p2p_node
    {
        node.allow_peer(bob_pk);
    }
    let queried_pid = probe
        .query_peer_project_id(&alice_ticket)
        .expect("query pid");
    probe.shutdown();
    assert_eq!(hex_encode(&queried_pid), alice_st.project_id_hex);

    // Push Alice's snapshot to a shared peer host, then have Bob join via invite and materialize
    let host_dir = tempfile::tempdir().expect("host");
    let host_node =
        AlphaP2pNode::start_blocking(Some([0x66u8; 32]), Some(host_dir.path().to_path_buf()))
            .expect("host");
    let host_ticket = host_node.ticket().expect("host ticket");
    {
        let s = alice_vault.session.as_ref().expect("alice session");
        let alice_node_id = s.p2p_node.as_ref().expect("alice node").node_id();
        let alice_repo_author = s
            .repo
            .keystore()
            .get_identity_keys()
            .expect("id")
            .signing_public;
        host_node.allow_peer(alice_node_id);
        host_node.allow_peer(bob_pk);
        host_node.set_trusted_authors(vec![alice_repo_author]);
        let sm =
            RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo).expect("sm");
        let head = match read_head(&s.repo).expect("head") {
            HeadTarget::Ref(id) => (id, sm.head(&id).expect("oid").1),
            _ => panic!("expected ref"),
        };
        let rt_node = s.p2p_node.as_ref().expect("alice node");
        let _ = rt_node
            .push_repo_to_ticket(&s.repo, &host_ticket, head.0, RefClass::Main, head.1)
            .expect("push to host");
    }

    let bob_dir = tempfile::tempdir().expect("bob");
    let alice_invite =
        p2p_create_invite_inner(&mut alice_vault, &bob_id.node_id, "writer", true, 60)
            .expect("alice invite");
    let bob_st = join_repo_by_ticket_inner(
        &mut bob_vault,
        &alice_invite,
        &bob_dir.path().to_string_lossy(),
        "pw",
    )
    .expect("bob join");
    assert_eq!(bob_st.project_id_hex, alice_st.project_id_hex);
    assert_eq!(
        fs::read(bob_dir.path().join("hello.txt")).expect("materialized file"),
        b"hello peer b\n"
    );
    host_node.shutdown();
}

#[test]
fn local_only_commit_serves_directly_to_peer_on_join() {
    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let alice_dir = tempfile::tempdir().expect("alice");
    let alice_id_dir = tempfile::tempdir().expect("alice_id");
    let mut alice_vault = SessionVault {
        session: None,
        argon_params: Some(argon),
        identity_dir_override: Some(alice_id_dir.path().to_path_buf()),
    };
    let _ = create_or_import_identity_inner(&mut alice_vault, None).expect("alice id");
    let alice_st = repo_init_inner(
        &mut alice_vault,
        &alice_dir.path().to_string_lossy(),
        "pw",
        1,
        true,
    )
    .expect("alice init");

    // Commit locally with ZERO external storage replicas and NO prior push
    fs::write(alice_dir.path().join("direct.txt"), b"direct p2p commit\n").expect("write");
    let _snap = repo_snapshot_inner(&mut alice_vault, "local only").expect("snap");

    let bob_dir = tempfile::tempdir().expect("bob");
    let bob_id_dir = tempfile::tempdir().expect("bob_id");
    let mut bob_vault = SessionVault {
        session: None,
        argon_params: Some(argon),
        identity_dir_override: Some(bob_id_dir.path().to_path_buf()),
    };
    let bob_id = create_or_import_identity_inner(&mut bob_vault, None).expect("bob id");
    let alice_invite =
        p2p_create_invite_inner(&mut alice_vault, &bob_id.node_id, "writer", true, 60)
            .expect("invite");

    // Join empty folder via invite, unwrap epoch key with Bob's identity, and materialize file
    let bob_st = join_repo_by_ticket_inner(
        &mut bob_vault,
        &alice_invite,
        &bob_dir.path().to_string_lossy(),
        "pw",
    )
    .expect("bob join directly from alice local-only commit");
    assert_eq!(bob_st.project_id_hex, alice_st.project_id_hex);
    assert_eq!(
        fs::read(bob_dir.path().join("direct.txt")).expect("materialized file"),
        b"direct p2p commit\n"
    );

    // Verify future unlocks of bob_dir via keychain identity work
    bob_vault.lock();
    let reopened = repo_unlock_inner(&mut bob_vault, &bob_dir.path().to_string_lossy(), "pw")
        .expect("reopen bob");
    assert_eq!(reopened.project_id_hex, alice_st.project_id_hex);
}

#[test]
fn bidirectional_p2p_sync_a_to_b_to_a() {
    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let alice_dir = tempfile::tempdir().expect("alice");
    let alice_id_dir = tempfile::tempdir().expect("alice_id");
    let mut alice_vault = SessionVault {
        session: None,
        argon_params: Some(argon),
        identity_dir_override: Some(alice_id_dir.path().to_path_buf()),
    };
    let _ = create_or_import_identity_inner(&mut alice_vault, None).expect("alice id");
    let _ = repo_init_inner(
        &mut alice_vault,
        &alice_dir.path().to_string_lossy(),
        "pw",
        1,
        true,
    )
    .expect("alice init");

    // 1. Peer A commits hello.txt
    fs::write(alice_dir.path().join("hello.txt"), b"from A\n").expect("write1");
    let _ = repo_snapshot_inner(&mut alice_vault, "commit 1").expect("snap1");
    let alice_p2p = get_p2p_ticket_inner(&mut alice_vault).expect("alice ticket");
    let alice_ticket = alice_p2p.ticket;
    let alice_pk = hex_decode_32(alice_p2p.node_id.strip_prefix("alpha-id:").unwrap()).unwrap();

    // 2. Peer B joins via invite & materializes hello.txt
    let bob_dir = tempfile::tempdir().expect("bob");
    let bob_id_dir = tempfile::tempdir().expect("bob_id");
    let mut bob_vault = SessionVault {
        session: None,
        argon_params: Some(argon),
        identity_dir_override: Some(bob_id_dir.path().to_path_buf()),
    };
    let bob_id = create_or_import_identity_inner(&mut bob_vault, None).expect("bob id");
    let alice_invite =
        p2p_create_invite_inner(&mut alice_vault, &bob_id.node_id, "writer", true, 60)
            .expect("alice invite");
    let _ = join_repo_by_ticket_inner(
        &mut bob_vault,
        &alice_invite,
        &bob_dir.path().to_string_lossy(),
        "pw",
    )
    .expect("bob join");
    if let Some(ref s) = bob_vault.session
        && let Some(ref node) = s.p2p_node
    {
        node.allow_peer(alice_pk);
        let alice_repo_author = alice_vault
            .session
            .as_ref()
            .unwrap()
            .repo
            .keystore()
            .get_identity_keys()
            .unwrap()
            .signing_public;
        node.set_trusted_authors(vec![
            alice_repo_author,
            s.repo
                .keystore()
                .get_identity_keys()
                .unwrap()
                .signing_public,
        ]);
    }
    if let Some(ref s) = alice_vault.session
        && let Some(ref node) = s.p2p_node
    {
        let bob_repo_author = bob_vault
            .session
            .as_ref()
            .unwrap()
            .repo
            .keystore()
            .get_identity_keys()
            .unwrap()
            .signing_public;
        node.set_trusted_authors(vec![
            s.repo
                .keystore()
                .get_identity_keys()
                .unwrap()
                .signing_public,
            bob_repo_author,
        ]);
    }
    assert_eq!(
        fs::read(bob_dir.path().join("hello.txt")).expect("bob hello"),
        b"from A\n"
    );

    // 3. Clicking Push twice on Peer B with no new commit is idempotent (seq stays 1)
    let push_noop = push_to_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob noop push");
    assert_eq!(push_noop.seq, 1);
    assert_eq!(push_noop.applied_entries, 0);
    assert_eq!(push_noop.uploaded_chunks, 0);

    // 4. Peer B commits reply.txt & pushes to Peer A (seq=2), then pushes again (stays seq=2)
    fs::write(bob_dir.path().join("reply.txt"), b"from B\n").expect("write2");
    let _ = repo_snapshot_inner(&mut bob_vault, "commit 2").expect("snap2");
    let push_res = push_to_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob push");
    assert_eq!(push_res.seq, 2);
    let push_res2 = push_to_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob push 2");
    assert_eq!(push_res2.seq, 2);
    assert_eq!(push_res2.applied_entries, 0);
    let bob_status = repo_status_inner(&mut bob_vault).expect("bob status");
    let bob_ticket = get_p2p_ticket_inner(&mut bob_vault)
        .expect("bob ticket")
        .ticket;

    // 5. Peer A pulls from Peer B (absorbs seq=2, no ALPHA-E-REFS-005), matches Bob's head, & materializes reply.txt
    let pull_res = pull_from_p2p_peer_inner(&mut alice_vault, &bob_ticket).expect("alice pull");
    assert_eq!(pull_res.applied_entries, 1);
    assert_eq!(pull_res.seq, 2);
    let alice_status = repo_status_inner(&mut alice_vault).expect("alice status");
    assert_eq!(alice_status.head_hash, bob_status.head_hash);
    assert_eq!(
        fs::read(alice_dir.path().join("reply.txt")).expect("alice reply"),
        b"from B\n"
    );

    // 6. Peer B pulls back from Peer A with no ALPHA-E-REFS-005 and matching head/seq
    let bob_pull = pull_from_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob pull");
    assert_eq!(bob_pull.applied_entries, 0);
    assert_eq!(bob_pull.seq, 2);
    let bob_status_after = repo_status_inner(&mut bob_vault).expect("bob status after");
    assert_eq!(bob_status_after.head_hash, alice_status.head_hash);

    // 7. Peer A edits hello.txt, adds docs/notes.md, deletes reply.txt, commits & pushes -> Peer B pulls & deletes reply.txt
    fs::write(alice_dir.path().join("hello.txt"), b"updated from A\n").expect("update hello");
    fs::create_dir_all(alice_dir.path().join("docs")).expect("mkdir docs");
    fs::write(alice_dir.path().join("docs/notes.md"), b"# Notes\n").expect("write notes");
    fs::remove_file(alice_dir.path().join("reply.txt")).expect("delete reply");
    let _ = repo_snapshot_inner(&mut alice_vault, "edit + subfolder + delete").expect("snap3");
    let alice_push = push_to_p2p_peer_inner(&mut alice_vault, &bob_ticket).expect("alice push");
    assert_eq!(alice_push.seq, 3);

    let bob_pull2 = pull_from_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob pull 2");
    assert_eq!(bob_pull2.seq, 3);
    assert_eq!(
        fs::read(bob_dir.path().join("hello.txt")).expect("bob updated hello"),
        b"updated from A\n"
    );
    assert_eq!(
        fs::read(bob_dir.path().join("docs/notes.md")).expect("bob notes"),
        b"# Notes\n"
    );
    assert!(
        !bob_dir.path().join("reply.txt").exists(),
        "stale deleted file reply.txt must be removed on pull"
    );
}

#[test]
fn f1_0_desktop_inner_smoke() {
    let dir = tempfile::tempdir().expect("dir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
        ..Default::default()
    };
    let path_str = dir.path().to_string_lossy().to_string();
    let st = repo_init_inner(&mut vault, &path_str, "smoke-pw", 1, true).expect("init");
    assert_eq!(st.active_branch, "main");
    fs::write(dir.path().join("main.txt"), b"alpha\n").expect("write");
    let snap1 = repo_snapshot_inner(&mut vault, "init snap").expect("snap1");
    assert!(!snap1.short_id.is_empty());
    let log = repo_log_inner(&mut vault, 10).expect("log");
    assert_eq!(log.len(), 1);
    let branch = repo_branch_create_inner(&mut vault, "feat").expect("branch create");
    assert_eq!(branch.name, "feat");
    let _ = repo_checkout_inner(&mut vault, "feat").expect("checkout feat");
    fs::write(dir.path().join("feat.txt"), b"beta\n").expect("write feat");
    let _ = repo_snapshot_inner(&mut vault, "feat snap").expect("snap2");
    let _ = repo_checkout_inner(&mut vault, "main").expect("checkout main");
    let merged = repo_merge_inner(&mut vault, "feat").expect("merge");
    assert_eq!(merged.active_branch, "main");
    let verified = repo_verify_inner(&mut vault).expect("verify");
    assert!(verified.snapshots_verified >= 1);
    let cr = cr_create_inner(&mut vault, "Smoke CR", "main").expect("cr create");
    let cr = cr_approve_inner(&mut vault, &cr.id, 1).expect("cr approve");
    assert_eq!(cr.approvals_count, 1);
    let audit = audit_verify_inner(&mut vault).expect("audit");
    assert!(audit.verified);
}

#[test]
fn repo_read_write_rejects_case_variant_alpha_and_traversal() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join(".alpha")).expect("mkdir");
    fs::write(dir.path().join(".alpha/keystore.bin"), b"secret").expect("write");
    fs::write(dir.path().join("ok.txt"), b"hello").expect("write ok");

    for bad in [
        ".alpha/keystore.bin",
        ".ALPHA/keystore.bin",
        ".Alpha/keystore.bin",
        "sub/../.alpha/keystore.bin",
        "..\\escape.txt",
        "C:\\escape.txt",
    ] {
        assert!(
            repo_read_file_in_root(dir.path(), bad).is_err(),
            "expected read rejection for {bad}"
        );
        assert!(
            repo_write_file_in_root(dir.path(), bad, "pwn").is_err(),
            "expected write rejection for {bad}"
        );
    }
    assert_eq!(
        repo_read_file_in_root(dir.path(), "ok.txt").expect("ok read"),
        "hello"
    );
}

#[cfg(unix)]
#[test]
fn safe_worktree_target_blocks_symlinked_parent_escape() {
    let root = tempfile::tempdir().expect("root");
    let outside = tempfile::tempdir().expect("outside");
    std::os::unix::fs::symlink(outside.path(), root.path().join("escape_dir")).expect("symlink");

    let err = safe_worktree_target(root.path(), "escape_dir/pwn.txt")
        .expect_err("symlinked parent must be rejected");
    assert!(err.message.contains("symlink"));
}

#[test]
fn storage_add_uses_real_random_replica_keys_and_sim_durability_stays_unverified() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let _ =
        repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 2, true).expect("init");
    let dur = storage_add_inner(&mut vault, "node-east", "us-east-1", None).expect("add");
    assert!(dur.label.contains("Simulated"));

    let fake_pk = ed25519_public_key(&SecretKey::from_bytes(blake3_hash(b"node-east::us-east-1")));
    let actual_pk = vault.session.as_ref().unwrap().storage_entries[0].node_pk;
    assert_ne!(
        actual_pk, fake_pk,
        "must use real random keypair, not blake3(label::domain)"
    );

    // Reopen and verify exact same persisted replica keypair is reloaded
    vault.lock();
    let _ = repo_unlock_inner(&mut vault, &dir.path().to_string_lossy(), "pw").expect("unlock");
    let reloaded_pk = vault.session.as_ref().unwrap().storage_entries[0].node_pk;
    assert_eq!(reloaded_pk, actual_pk);
}

#[test]
fn identity_key_migrates_to_store_and_scrubs_plaintext_file() {
    let id_dir = tempfile::tempdir().expect("id_dir");
    let legacy_path = id_dir.path().join("identity.key");
    let seed = [0x42u8; 32];
    fs::write(&legacy_path, seed).expect("write legacy identity.key");

    let vault = SessionVault {
        session: None,
        argon_params: None,
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let loaded = read_global_identity_key(&vault, None).expect("migrated key");
    assert_eq!(loaded, seed);
    assert!(
        !legacy_path.exists(),
        "plaintext identity.key must be scrubbed after migration"
    );
    // Verify subsequent read comes from KeychainIdentityStore
    let loaded_again = read_global_identity_key(&vault, None).expect("re-read from store");
    assert_eq!(loaded_again, seed);
}

#[test]
fn export_identity_key_requires_confirmation_and_passphrase_reauth() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let created = create_or_import_identity_inner(&mut vault, None).expect("id");
    let _ = repo_init_inner(
        &mut vault,
        &dir.path().to_string_lossy(),
        "secret-pw",
        1,
        true,
    )
    .expect("init");

    // Unconfirmed export rejected
    assert!(export_identity_key_with_reauth_inner(&vault, false, Some("secret-pw")).is_err());
    // Wrong passphrase rejected
    assert!(export_identity_key_with_reauth_inner(&vault, true, Some("wrong-pw")).is_err());
    // Confirmed + matching passphrase succeeds
    let exported = export_identity_key_with_reauth_inner(&vault, true, Some("secret-pw"))
        .expect("reauth export");
    assert_eq!(exported, created.recovery_key_hex);
}

#[test]
fn zero_servers_never_reports_protected_or_verified() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let _ =
        repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 1, true).expect("init");
    fs::write(dir.path().join("a.txt"), b"hello\n").expect("write");
    let _ = repo_snapshot_inner(&mut vault, "first").expect("snap");
    let st = repo_status_inner(&mut vault).expect("status");
    assert_ne!(st.durability.state, "Healthy");
    assert_eq!(st.durability.eligible_replicas, 0);
    assert!(st.durability.label.contains("0 servers"));
}

#[test]
fn large_file_diff_uses_similar_and_oversize_returns_no_fake_counts() {
    let mut old_lines = Vec::with_capacity(1200);
    for i in 0..1200 {
        old_lines.push(format!("line {i}"));
    }
    let mut new_lines = old_lines.clone();
    new_lines[500] = "edited 500".to_string();
    new_lines[900] = "edited 900".to_string();
    let old_s = old_lines.join("\n");
    let new_s = new_lines.join("\n");

    let (adds, dels, hunks) = compute_line_diff(old_s.as_bytes(), new_s.as_bytes());
    assert_eq!(adds, 2);
    assert_eq!(dels, 2);
    assert!(
        hunks
            .iter()
            .any(|l| l.kind == "add" && l.text == "edited 500")
    );

    let huge = vec![b'a'; 600 * 1024];
    let (h_adds, h_dels, h_lines) = compute_line_diff(&huge, b"small");
    assert_eq!(h_adds, 0);
    assert_eq!(h_dels, 0);
    assert_eq!(h_lines.len(), 1);
    assert_eq!(h_lines[0].text, "Diff too large to show");
}

#[test]
fn profile_repo_operations_timing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let _ =
        repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 1, true).expect("init");
    for d in 0..5 {
        let sub = dir.path().join(format!("mod_{d}"));
        fs::create_dir_all(&sub).expect("mkdir");
        for f in 0..20 {
            fs::write(
                sub.join(format!("file_{f}.rs")),
                format!("pub fn f_{d}_{f}() -> usize {{ {d} + {f} }}\n").repeat(20),
            )
            .expect("write");
        }
        let _ = repo_snapshot_inner(&mut vault, &format!("snap {d}")).expect("snap");
    }
    fs::write(dir.path().join("mod_0/file_0.rs"), "pub fn changed() {}\n").expect("edit");

    let t0 = std::time::Instant::now();
    let st = repo_status_inner(&mut vault).expect("status");
    let status_ms = t0.elapsed().as_millis();
    assert_eq!(st.changes.len(), 1);

    let t1 = std::time::Instant::now();
    let log = repo_log_inner(&mut vault, 50).expect("log");
    let log_ms = t1.elapsed().as_millis();
    assert_eq!(log.len(), 5);

    let t2 = std::time::Instant::now();
    let rep = repo_verify_inner(&mut vault).expect("verify");
    let verify_ms = t2.elapsed().as_millis();
    assert!(rep.ok);

    eprintln!(
        "[PROFILE] status={}ms log={}ms verify={}ms (snapshots={})",
        status_ms, log_ms, verify_ms, rep.snapshots_verified
    );
}

#[test]
fn lock_free_read_context_holds_mutex_under_5ms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let vault = Mutex::new(SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    });
    {
        let mut g = vault.lock().expect("lock");
        let _ =
            repo_init_inner(&mut g, &dir.path().to_string_lossy(), "pw", 1, true).expect("init");
        fs::write(dir.path().join("a.txt"), b"hello\n").expect("write");
        let _ = repo_snapshot_inner(&mut g, "snap 1").expect("snap");
    }

    let t_lock = std::time::Instant::now();
    let ctx = {
        let g = vault.lock().expect("lock");
        extract_session_read_context(&g).expect("ctx")
    };
    let lock_hold_us = t_lock.elapsed().as_micros();

    // Heavy verify + status + log run completely outside the vault mutex.
    let repo = open_repo_for_read_context(&ctx).expect("open");
    let mut pcts = Vec::new();
    let rep = repo_verify_from_repo(&repo, |p| pcts.push(p)).expect("verify");
    assert!(rep.ok);
    assert_eq!(pcts.first().copied(), Some(10));
    assert_eq!(pcts.last().copied(), Some(100));
    let st = build_status_dto_from_parts(
        &repo,
        &ctx.repo_path,
        &ctx.storage_entries,
        ctx.last_verified_ok,
        ctx.last_verified_ms,
    )
    .expect("status");
    assert_eq!(st.active_branch, "main");
    let log = repo_log_from_repo(&repo, 10).expect("log");
    assert_eq!(log.len(), 1);
    assert!(
        lock_hold_us < 5000,
        "expected mutex hold < 5ms, got {lock_hold_us}us"
    );
    eprintln!("[PROFILE-AFTER] mutex_hold={}us", lock_hold_us);
}

#[test]
fn code_map_extracts_rust_workspace_and_mod_imports() {
    let all: BTreeSet<String> = [
        "crates/alpha-crypto/src/lib.rs",
        "crates/alpha-store/src/lib.rs",
        "crates/alpha-store/src/policy.rs",
        "crates/alpha-store/src/sub/mod.rs",
        "crates/alpha-store/src/sub/helper.rs",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let lib_src = r#"
pub mod policy;
pub(crate) mod sub;
use alpha_crypto::{
    identity_from_seed,
    SealedBox,
};
"#;
    let lib_targets = extract_import_targets("crates/alpha-store/src/lib.rs", lib_src, &all);
    assert!(lib_targets.contains(&"crates/alpha-store/src/policy.rs".to_string()));
    assert!(lib_targets.contains(&"crates/alpha-store/src/sub/mod.rs".to_string()));
    assert!(lib_targets.contains(&"crates/alpha-crypto/src/lib.rs".to_string()));

    let helper_src = r#"
use super::mod;
use crate::{
    policy,
    sub,
};
"#;
    let helper_targets =
        extract_import_targets("crates/alpha-store/src/sub/helper.rs", helper_src, &all);
    assert!(helper_targets.contains(&"crates/alpha-store/src/policy.rs".to_string()));
}

#[test]
fn recycle_bin_moves_restores_and_purges_safely() {
    let dir = tempfile::tempdir().expect("tempdir");
    let nested = dir.path().join("src");
    fs::create_dir_all(&nested).expect("mkdir");
    let file_path = nested.join("note.txt");
    fs::write(&file_path, b"important content").expect("write");

    let item = repo_delete_file_in_root(dir.path(), "src/note.txt").expect("move to trash");
    assert!(!file_path.exists());
    assert_eq!(item.original_path, "src/note.txt");
    assert_eq!(item.name, "note.txt");

    let listed = repo_trash_list_in_root(dir.path()).expect("list trash");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, item.id);

    let restored = repo_trash_restore_in_root(dir.path(), &item.id).expect("restore");
    assert_eq!(restored, "src/note.txt");
    assert_eq!(fs::read(&file_path).expect("read"), b"important content");
    assert!(
        repo_trash_list_in_root(dir.path())
            .expect("empty")
            .is_empty()
    );

    // Delete again and permanently purge
    let item2 = repo_delete_file_in_root(dir.path(), "src/note.txt").expect("move again");
    let purged = repo_trash_purge_in_root(dir.path(), Some(&item2.id)).expect("purge");
    assert_eq!(purged, 1);
    assert!(!file_path.exists());
    assert!(
        repo_trash_list_in_root(dir.path())
            .expect("empty")
            .is_empty()
    );

    // Path traversal / .alpha rejected
    assert!(repo_delete_file_in_root(dir.path(), "../outside.txt").is_err());
    assert!(repo_trash_restore_in_root(dir.path(), "../bad").is_err());
}

#[test]
fn replace_identity_rewraps_and_verifies_repos_without_auto_deleting_old() {
    let id_dir = tempfile::tempdir().expect("id_dir");
    let repo1 = tempfile::tempdir().expect("repo1");
    let repo2 = tempfile::tempdir().expect("repo2");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let old_created = identity_init_labeled_inner(&vault, Some("old-key")).expect("init old");
    let _ = repo_init_inner(&mut vault, &repo1.path().to_string_lossy(), "", 1, true).expect("r1");
    let _ = repo_init_inner(&mut vault, &repo2.path().to_string_lossy(), "", 1, true).expect("r2");

    let extra = vec![
        repo1.path().to_string_lossy().into_owned(),
        repo2.path().to_string_lossy().into_owned(),
    ];
    let report = identity_replace_inner(&mut vault, Some("rotated-key"), &extra).expect("replace");
    assert_ne!(report.old_id, report.new_id);
    assert_ne!(report.old_node_id, report.new_node_id);
    assert!(report.can_retire_old);
    assert_eq!(report.repos.len(), 2);
    assert!(
        report
            .repos
            .iter()
            .all(|r| r.status == "rewrapped_and_verified")
    );

    // Old identity is NOT automatically deleted
    let listed = identity_list_inner(&vault).expect("list");
    assert_eq!(listed.identities.len(), 2);
    assert_eq!(listed.active_id.as_deref(), Some(report.new_id.as_str()));

    // Both repos unlock with the new identity
    repo_unlock_inner(&mut vault, &repo1.path().to_string_lossy(), "").expect("unlock r1");
    repo_unlock_inner(&mut vault, &repo2.path().to_string_lossy(), "").expect("unlock r2");

    // Cannot retire active identity, can retire old identity explicitly
    assert!(identity_retire_inner(&vault, &report.new_id).is_err());
    assert!(identity_retire_inner(&vault, &old_created.node_id).expect("retire old"));
    assert_eq!(
        identity_list_inner(&vault).expect("list2").identities.len(),
        1
    );
}

#[test]
fn rename_copy_and_search_enforce_repo_root_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("src")).expect("mkdir");
    fs::write(
        dir.path().join("src/a.rs"),
        "pub fn alpha_magic() -> i32 { 42 }\n",
    )
    .expect("write");

    repo_copy_path_in_root(dir.path(), "src/a.rs", "src/a_copy.rs").expect("copy");
    assert!(dir.path().join("src/a_copy.rs").exists());

    repo_rename_path_in_root(dir.path(), "src/a_copy.rs", "src/b.rs").expect("rename");
    assert!(!dir.path().join("src/a_copy.rs").exists());
    assert!(dir.path().join("src/b.rs").exists());

    let hits = repo_search_files_in_root(dir.path(), "alpha_magic", true).expect("search");
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].line, 1);
    assert_eq!(hits[0].match_len, "alpha_magic".len());

    let pct_hits = repo_search_files_in_root(dir.path(), "% alpha_magic", true).expect("% search");
    assert_eq!(pct_hits.len(), 2);

    let fuzzy = repo_fuzzy_files_in_root(dir.path(), "src/b", None).expect("fuzzy");
    assert!(fuzzy.iter().any(|f| f.path == "src/b.rs"));

    assert!(repo_rename_path_in_root(dir.path(), "src/b.rs", "../escape.rs").is_err());
    assert!(repo_copy_path_in_root(dir.path(), "src/b.rs", ".alpha/secret").is_err());
}

#[test]
fn branch_commit_permissions_enforced_in_rust_and_pending_for_non_owner() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let _owner = identity_init_labeled_inner(&vault, Some("owner")).expect("owner");
    let _ = repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "", 1, true).expect("init");
    fs::write(dir.path().join("README.md"), b"init\n").expect("write");
    let owner_snap = repo_snapshot_inner(&mut vault, "owner commit").expect("owner snap");
    assert!(!owner_snap.pending);

    // Add a Reader member and switch repo keystore to Reader's identity
    let reader = identity_init_labeled_inner(&vault, Some("reader")).expect("reader");
    let reader_nid = reader
        .node_id
        .strip_prefix("alpha-id:")
        .unwrap_or(&reader.node_id)
        .to_string();
    let _ = identity_switch_inner(&vault, "owner").expect("back to owner");
    {
        let s = require_session(&mut vault).expect("sess");
        let id_keys = s.repo.keystore().get_identity_keys().expect("keys");
        let owner_nid = hex_encode(&id_keys.signing_public);
        let mut pol = alpha_store::load_or_init_policy(
            &s.repo.alpha_dir(),
            &owner_nid,
            &id_keys.signing_secret,
            1000,
        )
        .expect("load policy");
        pol.members.push(alpha_store::MemberRecord {
            node_id: reader_nid,
            display_name: "Read Only".to_string(),
            role: alpha_store::Role::Reader,
            teams: vec![],
            branch_scopes: vec![],
            added_by: owner_nid.clone(),
            added_at_ms: 1001,
        });
        pol.version += 1;
        alpha_store::save_policy(
            &s.repo.alpha_dir(),
            &mut pol,
            &owner_nid,
            &id_keys.signing_secret,
        )
        .expect("save policy");
    }

    // Re-wrap temp repo to reader so reader opens it directly
    let reader_seed = vault_keychain_store(&vault)
        .switch_identity("reader")
        .and_then(|_| vault_keychain_store(&vault).load_seed())
        .expect("load")
        .expect("seed");
    let reader_keys = identity_from_seed(reader_seed.expose_secret());
    {
        let s = require_session(&mut vault).expect("sess");
        s.repo
            .rewrap_to_identity(&mut OsRng, &reader_keys)
            .expect("rewrap");
    }
    repo_unlock_inner(&mut vault, &dir.path().to_string_lossy(), "").expect("unlock as reader");

    let st = repo_status_inner(&mut vault).expect("status");
    assert!(!st.can_commit_active_branch);
    assert!(st.commit_block_reason.is_some());

    // Reader can edit locally, but Rust backend rejects commit to main
    fs::write(dir.path().join("README.md"), b"reader local edit\n").expect("edit");
    let err = repo_snapshot_inner(&mut vault, "should fail").expect_err("reader blocked");
    assert!(err.message.contains("ALPHA-E-AUTH-003"));
}

#[test]
fn last_owner_cannot_be_demoted_or_removed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let _ = identity_init_labeled_inner(&vault, Some("owner")).expect("owner");
    let _ = repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "", 1, true).expect("init");
    let s = require_session(&mut vault).expect("sess");
    let id_keys = s.repo.keystore().get_identity_keys().expect("keys");
    let owner_nid = hex_encode(&id_keys.signing_public);
    let alpha_dir = s.repo.alpha_dir();

    // Demoting the sole Owner fails
    let demote_err = policy_set_member_in_dir(
        &alpha_dir,
        &owner_nid,
        &id_keys.signing_secret,
        PolicyMemberInput {
            node_id: &owner_nid,
            display_name: "Owner",
            role: "Writer",
            teams: vec![],
            branch_scopes: vec![],
        },
    )
    .expect_err("demote last owner");
    assert!(demote_err.message.contains("ALPHA-E-AUTH-004"));

    // Removing the sole Owner fails
    let remove_err =
        policy_remove_member_in_dir(&alpha_dir, &owner_nid, &id_keys.signing_secret, &owner_nid)
            .expect_err("remove last owner");
    assert!(remove_err.message.contains("ALPHA-E-AUTH-004"));

    // Retiring an identity that is still an Owner fails
    let (_, list) = vault_keychain_store(&vault)
        .list_identities()
        .expect("list");
    let owner_rec = list.first().expect("owner rec");
    let retire_err = identity_retire_inner(&vault, &owner_rec.id).expect_err("retire owner");
    assert!(retire_err.message.contains("ALPHA-E-AUTH-005"));
}

#[test]
fn finder_icon_file_ignored_by_worktree_search_and_codemap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };
    let path_str = dir.path().to_str().expect("utf8 path");
    repo_init_inner(&mut vault, path_str, "pass-1234", 1, true).expect("init");

    // Simulate macOS Finder custom icon file + .git/info/exclude
    std::fs::write(dir.path().join("Icon\r"), b"icns-stub").expect("write Icon\\r");
    std::fs::write(
        dir.path().join("main.rs"),
        "fn alpha_unique_finder_test() {}\n",
    )
    .expect("write main.rs");
    std::fs::create_dir_all(dir.path().join(".git")).expect("create .git");
    ensure_git_exclude_icon(dir.path());

    let exclude = std::fs::read_to_string(dir.path().join(".git/info/exclude")).expect("exclude");
    assert!(exclude.contains("Icon\r"));
    // Calling again should not duplicate
    ensure_git_exclude_icon(dir.path());
    let exclude2 = std::fs::read_to_string(dir.path().join(".git/info/exclude")).expect("exclude2");
    assert_eq!(exclude, exclude2);

    // Working tree must ignore Icon\r (only main.rs shows as uncommitted)
    let status = repo_status_inner(&mut vault).expect("status");
    assert_eq!(status.changes.len(), 1);
    assert_eq!(status.changes[0].path, "main.rs");

    // Search and fuzzy file list must ignore Icon\r
    let fuzzy = repo_fuzzy_files_in_root(dir.path(), "Icon", None).expect("fuzzy");
    assert!(fuzzy.is_empty());
    let matches = repo_search_files_in_root(dir.path(), "icns-stub", false).expect("search");
    assert!(matches.is_empty());

    // Code map excludes dot-folders by default and includes when toggled
    std::fs::create_dir_all(dir.path().join(".agents")).expect("mkdir .agents");
    std::fs::write(
        dir.path().join(".agents/helper.ts"),
        "export const x = 1;\n",
    )
    .expect("write .agents/helper.ts");
    let graph_default = repo_dependency_graph_from_path_opts(dir.path(), false).expect("graph");
    assert!(
        !graph_default
            .nodes
            .iter()
            .any(|n| n.id.starts_with(".agents/"))
    );
    let graph_with_dots =
        repo_dependency_graph_from_path_opts(dir.path(), true).expect("graph dots");
    assert!(
        graph_with_dots
            .nodes
            .iter()
            .any(|n| n.id == ".agents/helper.ts")
    );
}

#[test]
fn search_finds_function_only_inside_file_and_respects_alphaignore() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join(".alphaignore"), "ignored_dir/\n*.secret\n")
        .expect("write .alphaignore");
    std::fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
    std::fs::create_dir_all(dir.path().join("ignored_dir")).expect("mkdir ignored_dir");
    std::fs::write(
        dir.path().join("src/engine.rs"),
        "pub fn compute_merkle_root_v2() -> u64 {\n    42\n}\n",
    )
    .expect("write engine.rs");
    std::fs::write(
        dir.path().join("ignored_dir/skip.rs"),
        "pub fn compute_merkle_root_v2() -> u64 { 0 }\n",
    )
    .expect("write skip.rs");
    std::fs::write(
        dir.path().join("src/notes.secret"),
        "compute_merkle_root_v2\n",
    )
    .expect("write notes.secret");
    std::fs::write(
        dir.path().join("src/bin.dat"),
        b"compute_merkle_root_v2\x00binary",
    )
    .expect("write bin.dat");

    let hits =
        repo_search_files_in_root(dir.path(), "compute_merkle_root_v2", false).expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "src/engine.rs");
    assert_eq!(hits[0].line, 1);
    assert!(hits[0].preview.contains("compute_merkle_root_v2"));
}

#[test]
fn projects_remove_and_repo_leave_cleanly_remove_index_policy_and_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let path_str = dir.path().to_string_lossy().to_string();
    fs::write(dir.path().join("main.rs"), b"fn main() {}\n").expect("write source");

    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };

    let _ = identity_init_inner(&vault).expect("init identity");
    let _ = repo_init_inner(&mut vault, &path_str, "", 1, true).expect("init repo");
    assert_eq!(projects_list_inner(&vault).expect("list").len(), 1);

    // Add a second Owner so self-removal from policy succeeds without deleting `.alpha`.
    let other_keys = alpha_crypto::identity_from_seed(&[99u8; 32]);
    let other_nid = hex_encode(&other_keys.signing_public);
    let alpha_dir = dir.path().join(REPO_DIR_NAME);
    let (my_nid, my_sk) = {
        let s = vault.session.as_ref().expect("session");
        let id = s.repo.keystore().get_identity_keys().expect("id");
        (
            hex_encode(&id.signing_public),
            SecretKey::from_bytes(*id.signing_secret.expose_secret()),
        )
    };
    let pm = policy_set_member_in_dir(
        &alpha_dir,
        &my_nid,
        &my_sk,
        PolicyMemberInput {
            node_id: &other_nid,
            display_name: "Co-Owner",
            role: "Owner",
            teams: vec![],
            branch_scopes: vec![],
        },
    )
    .expect("add co-owner");
    assert_eq!(pm.members.len(), 2);

    let rep = repo_leave_and_remove_inner(&mut vault, true, false).expect("leave");
    assert!(rep.removed_from_index);
    assert!(!rep.removed_from_policy);
    assert!(!rep.vault_deleted);
    assert!(
        rep.note
            .as_deref()
            .is_some_and(|n| n.contains("independently left"))
    );
    assert!(vault.session.is_none());
    assert!(projects_list_inner(&vault).expect("list").is_empty());
    assert!(alpha_dir.exists());

    // Re-init / re-register and verify leaving with `delete_vault = true` removes `.alpha` and keeps working files.
    let del = projects_remove_inner(&mut vault, &path_str, true).expect("delete vault");
    assert!(del.vault_deleted);
    assert!(!alpha_dir.exists());
    assert!(dir.path().join("main.rs").exists());
}

#[test]
fn repo_unlock_refuses_to_open_when_device_auth_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let path_str = dir.path().to_string_lossy().to_string();
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };

    let _ = identity_init_inner(&vault).expect("init identity");
    let _ = repo_init_inner(&mut vault, &path_str, "", 1, true).expect("init repo");
    assert!(LocalRepo::is_identity_wrapped(dir.path()));
    vault.lock();
    assert!(vault.session.is_none());

    let err = repo_unlock_with_auth(&mut vault, &path_str, "", true, |_| {
        Err("Biometric authentication failed".to_string())
    })
    .expect_err("failed fingerprint must block repo unlock");
    assert!(err.code == "ALPHA-E-AUTH-002");
    assert!(
        vault.session.is_none(),
        "vault session must remain locked after failed fingerprint"
    );

    let ok = repo_unlock_with_auth(&mut vault, &path_str, "", true, |_| Ok(()))
        .expect("matching fingerprint unlocks repo");
    assert!(ok.unlocked);
    assert!(vault.session.is_some());
}

#[test]
fn locked_vault_refuses_runner_and_topology_commands() {
    let mut locked = SessionVault {
        session: None,
        argon_params: None,
        identity_dir_override: None,
    };
    let err1 = runner_list_presets_inner(&mut locked).expect_err("locked presets");
    assert_eq!(err1.code, "ALPHA-E-STORE-006");
    let err2 = runner_prepare_start_inner(&mut locked, runner::RunnerPresetId::RustTest, None)
        .expect_err("locked start");
    assert_eq!(err2.code, "ALPHA-E-STORE-006");
    let err3 = backup_topology_status_inner(&mut locked, 1000).expect_err("locked topology");
    assert_eq!(err3.code, "ALPHA-E-STORE-006");
}

#[test]
fn backup_topology_reports_real_local_bytes_and_honest_unknown_stale_states() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id_dir = tempfile::tempdir().expect("id_dir");
    let path_str = dir.path().to_string_lossy().to_string();
    let mut vault = SessionVault {
        session: None,
        argon_params: Some(Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }),
        identity_dir_override: Some(id_dir.path().to_path_buf()),
    };

    let _ = repo_init_inner(&mut vault, &path_str, "pw", 1, true).expect("init");
    fs::write(dir.path().join("secret-filename.txt"), b"hello alpha").expect("write");
    let _ = repo_snapshot_inner(&mut vault, "commit").expect("snap");
    let _ = storage_add_inner(&mut vault, "sim-node", "us-east", None).expect("sim add");
    let _ = storage_add_inner(
        &mut vault,
        "remote-node",
        "eu-west",
        Some("https://replica.example.invalid"),
    )
    .expect("remote add");

    let base_now = 1_700_000_000_000u64;
    let initial = backup_topology_status_inner(&mut vault, base_now).expect("topology");
    assert!(initial.local_vault_bytes > 0);
    assert_eq!(initial.snapshot_count, 1);
    assert!(initial.object_count > 0);
    assert!(initial.chunk_count > 0);
    assert_eq!(initial.nodes.len(), 3);
    assert_eq!(initial.nodes[0].heartbeat_state, "live");
    assert_eq!(initial.nodes[0].used_bytes, Some(initial.local_vault_bytes));
    assert_eq!(initial.nodes[0].capacity_bytes, None);

    // Neither simulated nor unverified remote peers fabricate heartbeats or capacity.
    assert_eq!(initial.nodes[1].heartbeat_state, "unknown");
    assert_eq!(initial.nodes[2].heartbeat_state, "unknown");
    assert_eq!(initial.nodes[2].used_bytes, None);
    assert_eq!(initial.nodes[2].capacity_bytes, None);

    // Mark a recent verification timestamp -> remote transitions live within window, stale after 5m.
    {
        let s = vault.session.as_mut().expect("session");
        s.last_verified_ms = Some(base_now);
        s.last_verified_ok = Some(true);
    }
    let fresh = backup_topology_status_inner(&mut vault, base_now + 60_000).expect("fresh");
    assert_eq!(fresh.nodes[2].heartbeat_state, "live");
    assert_eq!(fresh.nodes[2].health, "healthy");

    let stale = backup_topology_status_inner(&mut vault, base_now + 600_000).expect("stale");
    assert_eq!(stale.nodes[2].heartbeat_state, "stale");
    assert_eq!(stale.nodes[2].health, "stale");

    let serialized = serde_json::to_string(&stale).expect("json");
    assert!(!serialized.contains("secret-filename.txt"));
}
