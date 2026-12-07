#![forbid(unsafe_code)]

//! Persistent stdio JSON-line subprocess worker for `cra-csaf-openvex-linter`.

use std::env;
use std::io::{self, BufRead, BufWriter, Write};

use cra_csaf_worker::{
    extract_json_id, extract_json_str, json_escape, parse_purl, semver_matches,
};

const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const WORKER_VERSION: &str = "1.0.0";

fn handle_request(line: &str) -> String {
    let id = extract_json_id(line);
    let op = extract_json_str(line, "op").unwrap_or_default();

    match op.as_str() {
        "ping" => format!(
            "{{\"id\":{id},\"ok\":true,\"result\":{{\"status\":\"pong\",\"version\":\"{WORKER_VERSION}\"}}}}"
        ),
        "parse_purl" => {
            let raw = extract_json_str(line, "purl").unwrap_or_default();
            match parse_purl(&raw) {
                Ok(parsed) => {
                    let ns = match parsed.namespace {
                        Some(ref n) => json_escape(n),
                        None => "null".to_string(),
                    };
                    let ver = match parsed.version {
                        Some(ref v) => json_escape(v),
                        None => "null".to_string(),
                    };
                    format!(
                        "{{\"id\":{id},\"ok\":true,\"result\":{{\"type\":{},\"namespace\":{ns},\"name\":{},\"version\":{ver},\"canonical\":{}}}}}",
                        json_escape(&parsed.ptype),
                        json_escape(&parsed.name),
                        json_escape(&parsed.canonical)
                    )
                }
                Err(err) => format!(
                    "{{\"id\":{id},\"ok\":false,\"error\":{}}}",
                    json_escape(&err)
                ),
            }
        }
        "semver_matches" => {
            let version = extract_json_str(line, "version").unwrap_or_default();
            let range = extract_json_str(line, "range").unwrap_or_default();
            match semver_matches(&version, &range) {
                Ok(matched) => format!(
                    "{{\"id\":{id},\"ok\":true,\"result\":{{\"matched\":{matched}}}}}"
                ),
                Err(err) => format!(
                    "{{\"id\":{id},\"ok\":false,\"error\":{}}}",
                    json_escape(&err)
                ),
            }
        }
        _ => format!(
            "{{\"id\":{id},\"ok\":false,\"error\":{}}}",
            json_escape(&format!("Unsupported op: {op}"))
        ),
    }
}

fn run_worker() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    let mut buf = String::new();

    loop {
        buf.clear();
        let bytes = reader.read_line(&mut buf)?;
        if bytes == 0 {
            break;
        }
        if bytes > MAX_LINE_BYTES {
            let id = extract_json_id(&buf);
            writeln!(
                writer,
                "{{\"id\":{id},\"ok\":false,\"error\":\"Frame exceeds 4 MiB limit\"}}"
            )?;
            writer.flush()?;
            continue;
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = handle_request(trimmed);
        writeln!(writer, "{resp}")?;
        writer.flush()?;
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cra-csaf-worker {WORKER_VERSION}");
        return;
    }
    if args.iter().any(|a| a == "--worker") {
        if let Err(err) = run_worker() {
            eprintln!("cra-csaf-worker error: {err}");
            std::process::exit(1);
        }
        return;
    }
    println!("cra-csaf-worker {WORKER_VERSION} (pass --worker for JSON-line stdio IPC)");
}
