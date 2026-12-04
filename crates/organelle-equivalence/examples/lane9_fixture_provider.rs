//! Lane 9 probe fixture provider: a standalone OpenAI-compatible
//! HTTP server process. Usage:
//!   lane9_fixture_provider <port_file> <request_log>
//! Binds 127.0.0.1:0, writes the chosen port to <port_file>, appends
//! every raw request to <request_log>, and answers each POST with a
//! fixed chat completion. Pure std — it shares no code with the host
//! under test, so its request log is independent evidence.

use std::io::{Read, Write};
use std::net::TcpListener;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port_file = &args[1];
    let request_log = &args[2];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::fs::write(port_file, port.to_string()).expect("write port file");
    for conn in listener.incoming() {
        let mut s = match conn {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut content_length = 0usize;
        loop {
            let n = s.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                for line in head.lines() {
                    if let Some(v) = line.strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                if buf.len() >= pos + 4 + content_length {
                    break;
                }
            }
        }
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(request_log)
            .expect("open request log");
        log.write_all(&buf).unwrap();
        log.write_all(b"\n===END-REQUEST===\n").unwrap();
        let body = "{\"id\":\"chatcmpl-lane9\",\"object\":\"chat.completion\",\"model\":\"fixture-model-1\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"fixture-hello\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes());
    }
}
