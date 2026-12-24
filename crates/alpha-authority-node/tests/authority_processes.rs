//! F2-7 Real-process authority cluster test:
//! Spawns 3 real OS `alpha-authorityd` processes on localhost, pushes seq=1 through the leader,
//! sends `SIGKILL` (`Child::kill`) to the leader, and verifies seq=2 push succeeds after failover.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").to_string()
}

struct ProcNode {
    id: u64,
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
}

impl Drop for ProcNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_daemon(id: u64, addr: &str, data_dir: &std::path::Path, peers: &str) -> ProcNode {
    let bin = env!("CARGO_BIN_EXE_alpha-authorityd");
    let mut child = Command::new(bin)
        .args([&id.to_string(), addr, &data_dir.to_string_lossy(), peers])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn alpha-authorityd");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read READY");
    assert!(line.starts_with("READY "), "unexpected daemon line: {line}");
    ProcNode { id, child, stdout }
}

fn query_leader(node: &mut ProcNode) -> u64 {
    let stdin = node.child.stdin.as_mut().expect("stdin");
    writeln!(stdin, "IS_LEADER").expect("write");
    stdin.flush().expect("flush");
    let mut line = String::new();
    node.stdout.read_line(&mut line).expect("read leader");
    line.trim()
        .strip_prefix("LEADER=")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn propose_seq(node: &mut ProcNode, seq: u64) -> String {
    let stdin = node.child.stdin.as_mut().expect("stdin");
    writeln!(stdin, "PROPOSE {seq}").expect("write");
    stdin.flush().expect("flush");
    let mut line = String::new();
    node.stdout.read_line(&mut line).expect("read propose");
    line.trim().to_string()
}

#[test]
fn f2_7_three_real_processes_sigkill_leader_and_failover_push_succeeds() {
    let a1 = free_addr();
    let a2 = free_addr();
    let a3 = free_addr();
    let peers = format!("{a1},{a2},{a3}");

    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let d3 = tempfile::tempdir().unwrap();

    let n2 = spawn_daemon(2, &a2, d2.path(), &peers);
    let n3 = spawn_daemon(3, &a3, d3.path(), &peers);
    let n1 = spawn_daemon(1, &a1, d1.path(), &peers);

    let mut nodes = vec![n1, n2, n3];
    let mut leader_idx = None;
    for _ in 0..80 {
        for (idx, n) in nodes.iter_mut().enumerate() {
            let lid = query_leader(n);
            if lid == n.id {
                leader_idx = Some(idx);
                break;
            }
        }
        if leader_idx.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let l_idx = leader_idx.expect("leader elected");

    // Push #1 through leader process
    let res1 = propose_seq(&mut nodes[l_idx], 1);
    assert_eq!(res1, "OK seq=1", "push #1 failed: {res1}");

    // SIGKILL the leader process
    let mut dead = nodes.remove(l_idx);
    dead.child.kill().expect("SIGKILL leader");
    let _ = dead.child.wait();

    // Wait for one of the surviving 2 processes to win election
    let mut new_l_idx = None;
    for _ in 0..100 {
        for (idx, n) in nodes.iter_mut().enumerate() {
            let lid = query_leader(n);
            if lid == n.id {
                new_l_idx = Some(idx);
                break;
            }
        }
        if new_l_idx.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let nl_idx = new_l_idx.expect("new leader elected after SIGKILL");

    // Push #2 through the new leader succeeds!
    let res2 = propose_seq(&mut nodes[nl_idx], 2);
    assert_eq!(res2, "OK seq=2", "push #2 after failover failed: {res2}");

    for n in &mut nodes {
        if let Some(stdin) = n.child.stdin.as_mut() {
            let _ = writeln!(stdin, "QUIT");
        }
    }
}
