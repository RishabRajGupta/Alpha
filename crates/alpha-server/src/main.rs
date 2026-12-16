#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use alpha_server::{spawn_server, ServerConfig};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut bind_str = String::from("0.0.0.0:8787");
    let mut data_dir = PathBuf::from("./alpha-server-data");
    let mut failure_domain = String::from("relay-primary");

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind_str = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--failure-domain" if i + 1 < args.len() => {
                failure_domain = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let bind_addr: SocketAddr = match bind_str.parse() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("invalid --bind address `{bind_str}`: {e}");
            std::process::exit(2);
        }
    };

    let cfg = ServerConfig::from_data_dir(bind_addr, data_dir, failure_domain);
    match spawn_server(cfg).await {
        Ok((addr, handle)) => {
            println!("alpha-server listening on http://{addr}");
            let _ = handle.await;
        }
        Err(e) => {
            eprintln!("failed to start alpha-server: {e}");
            std::process::exit(1);
        }
    }
}
