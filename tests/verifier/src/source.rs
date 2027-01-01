// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Where relay objects come from: a data directory or a running relay.

use crate::Res;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

pub enum Source {
    Tree(PathBuf),
    /// `host:port`
    Http(String),
}

impl Source {
    pub fn http(url: &str) -> Res<Self> {
        let host = url
            .strip_prefix("http://")
            .ok_or("only http:// URLs are supported")?;
        Ok(Self::Http(host.trim_end_matches('/').to_string()))
    }

    /// The bytes at a relay path such as `v1/log/head` or `v1/msg/<id>`.
    pub fn get(&self, path: &str) -> Res<Vec<u8>> {
        match self {
            Self::Tree(dir) => {
                let file = if path == "v1/log/head" {
                    "v1/log/head.json"
                } else {
                    path
                };
                std::fs::read(dir.join(file)).map_err(|e| format!("{file}: {e}"))
            }
            Self::Http(host) => http_get(host, path).map_err(|e| format!("GET /{path}: {e}")),
        }
    }

    /// Chunk files beyond the signed head, which only a data directory can show.
    pub fn stray_chunk(&self, head_index: Option<u32>) -> Res<Option<String>> {
        let Self::Tree(dir) = self else {
            return Ok(None);
        };
        let list = std::fs::read_dir(dir.join("v1/log")).map_err(|e| format!("v1/log: {e}"))?;
        for entry in list {
            let name = entry
                .map_err(|e| e.to_string())?
                .file_name()
                .to_string_lossy()
                .into_owned();
            let index = name
                .strip_suffix(".jsonl")
                .and_then(|s| s.parse::<u32>().ok());
            if index.is_some_and(|i| head_index.is_none_or(|h| i > h)) {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }
}

fn http_get(host: &str, path: &str) -> Res<Vec<u8>> {
    let io = |e: std::io::Error| e.to_string();
    let mut conn = TcpStream::connect(host).map_err(io)?;
    conn.set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(io)?;
    write!(
        conn,
        "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .map_err(io)?;
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw).map_err(io)?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end of response head")?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|e| e.to_string())?;
    let status = head.lines().next().unwrap_or_default();
    if !status.starts_with("HTTP/1.1 200 ") {
        return Err(format!("unexpected status '{status}'"));
    }
    let length: usize = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .ok_or("no Content-Length")?;
    let body = raw.split_off(split + 4);
    if body.len() != length {
        return Err(format!(
            "body has {} bytes, Content-Length is {length}",
            body.len()
        ));
    }
    Ok(body)
}
