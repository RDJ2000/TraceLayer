//! DEVELOPMENT ONLY: a tiny localhost HTTP bridge so the UI can be previewed in a normal browser.
//! The desktop app does not use it. It binds 127.0.0.1 only and answers only the dev UI origin.

use crate::api::dispatch;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

const ALLOWED_ORIGIN: &str = "http://localhost:4200";

pub fn run(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    println!("DEV bridge on http://127.0.0.1:{port} (UI origin {ALLOWED_ORIGIN} only). Ctrl+C to stop.");
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let _ = handle(stream);
        });
    }
    Ok(())
}

fn respond(s: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
    write!(
        s,
        "HTTP/1.1 {status}\r\nAccess-Control-Allow-Origin: {ALLOWED_ORIGIN}\r\nAccess-Control-Allow-Headers: content-type\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn handle(mut s: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(s.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut len = 0usize;
    let mut origin_ok = false;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h)?;
        if h.trim().is_empty() {
            break;
        }
        let lower = h.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        if let Some(v) = lower.strip_prefix("origin:") {
            origin_ok = v.trim() == ALLOWED_ORIGIN;
        }
    }
    if request_line.starts_with("OPTIONS") {
        return respond(&mut s, "204 No Content", "");
    }
    // Browsers always send Origin on cross-site POSTs. Without this check any web page could drive
    // the bridge (including starting scans) with a "simple" request that needs no preflight.
    if !origin_ok {
        return respond(&mut s, "403 Forbidden", "{\"error\":\"origin not allowed\"}");
    }
    if len > 1_000_000 {
        return respond(&mut s, "413 Payload Too Large", "{}");
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let reply = match serde_json::from_slice::<Value>(&body) {
        Ok(req) => {
            let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
            match dispatch(cmd, req.get("args").unwrap_or(&Value::Null)) {
                Ok(v) => json!({ "ok": v }),
                Err(e) => json!({ "error": e }),
            }
        }
        Err(e) => json!({ "error": e.to_string() }),
    };
    respond(&mut s, "200 OK", &reply.to_string())
}
