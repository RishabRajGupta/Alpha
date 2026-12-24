//! `alpha` CLI binary entrypoint (P1-4, ADR-0022).
#![forbid(unsafe_code)]

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_cli::{run_cli, CliEnv};
use alpha_crypto::{Clock, Rng};

struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

struct OsRng;

impl Rng for OsRng {
    fn fill(&mut self, dest: &mut [u8]) {
        if let Err(err) = getrandom::fill(dest) {
            eprintln!("ALPHA-E-CRYPTO-000: OS CSPRNG failed: {err}");
            std::process::exit(1);
        }
    }
}

fn main() {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let mut env = CliEnv::new(
        cwd,
        Box::new(SystemClock),
        Box::new(OsRng),
        Box::new(|prompt| {
            if let Ok(pw) = std::env::var("ALPHA_PASSPHRASE") {
                return Ok(pw.into_bytes());
            }
            eprint!("{prompt}");
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            Ok(line.trim_end_matches(['\r', '\n']).as_bytes().to_vec())
        }),
    );

    let code = run_cli(std::env::args(), &mut env);
    let _ = std::io::stdout().write_all(&env.stdout);
    let _ = std::io::stderr().write_all(&env.stderr);
    std::process::exit(code);
}
