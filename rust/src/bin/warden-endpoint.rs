//! WARDEN Rust analysis endpoint backed by the trained URL model.

use std::process::ExitCode;
use warden::analysis_endpoint::{default_model_path, serve, ServerOptions};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("warden-endpoint: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut host = "127.0.0.1".to_string();
    let mut port = 8787u16;
    let mut secret = "devsecret".to_string();
    let mut token = String::new();
    let mut workers = 32usize;
    let mut model_path = default_model_path();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--host" => host = value(&mut args, "--host")?,
            "--port" => {
                port = value(&mut args, "--port")?
                    .parse()
                    .map_err(|_| "--port must be between 0 and 65535")?
            }
            "--secret" => secret = value(&mut args, "--secret")?,
            "--token" => token = value(&mut args, "--token")?,
            "--workers" => {
                workers = value(&mut args, "--workers")?
                    .parse()
                    .map_err(|_| "--workers must be a positive integer")?
            }
            "--model" => model_path = value(&mut args, "--model")?.into(),
            "-h" | "--help" => {
                println!("WARDEN Rust analysis endpoint\n\nUSAGE:\n    warden-endpoint [OPTIONS]\n\nOPTIONS:\n    --host <HOST>       Bind address (default 127.0.0.1)\n    --port <PORT>       Listen port (default 8787)\n    --secret <SECRET>   HMAC signing secret (default devsecret)\n    --token <TOKEN>     Optional required bearer token\n    --model <PATH>      Trained ml_weights.json path\n    --workers <COUNT>   Maximum concurrent requests (default 32)\n");
                return Ok(());
            }
            other => return Err(format!("unknown option {other}; use --help")),
        }
    }
    serve(ServerOptions {
        host,
        port,
        secret,
        token,
        workers,
        model_path,
    })
}

fn value(args: &mut impl Iterator<Item = String>, option: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}
