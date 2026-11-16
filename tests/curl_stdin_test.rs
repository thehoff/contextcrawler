//! `contextcrawler curl -d @-` must forward stdin. `exec_capture` gives the
//! child an immediate EOF, so the server used to see `Content-Length: 0`.
//! Upstream rtk 3fd7fc8b.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;

fn read_one_request_body(listener: TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().expect("accept connection");

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).expect("read request");
        assert!(n > 0, "connection closed before headers were complete");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length: usize = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .expect("Content-Length header");

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).expect("read body");
        assert!(n > 0, "connection closed before body was complete");
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        .expect("write response");
    body
}

#[test]
fn curl_forwards_piped_stdin_body() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let server = std::thread::spawn(move || read_one_request_body(listener));

    let body = b"{\"via\":\"stdin\"}";
    let mut child = Command::new(env!("CARGO_BIN_EXE_contextcrawler"))
        .args([
            "curl",
            "-sS",
            "-X",
            "PUT",
            "-H",
            "Content-Type: application/json",
            "-d",
            "@-",
            &format!("http://127.0.0.1:{port}/t"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn contextcrawler curl");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(body)
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait for curl");
    assert!(
        output.status.success(),
        "contextcrawler curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let received = server.join().expect("server thread");
    assert_eq!(received, body, "server must receive the exact stdin body");
}

#[test]
fn curl_compacts_valid_ndjson_in_the_real_binary() {
    let response_body = include_bytes!("fixtures/curl/ndjson_pretty.jsonl").to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = stream.read(&mut chunk).expect("read request");
            assert!(n > 0, "client closed before sending HTTP headers");
            request.extend_from_slice(&chunk[..n]);
        }

        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        )
        .expect("write response headers");
        stream
            .write_all(&response_body)
            .expect("write response body");
    });

    let output = Command::new(env!("CARGO_BIN_EXE_contextcrawler"))
        .args(["curl", &format!("http://127.0.0.1:{port}/events")])
        .env("CONTEXTCRAWLER_TEST_MODE", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run contextcrawler curl");
    server.join().expect("server thread");

    assert!(
        output.status.success(),
        "contextcrawler curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actual = String::from_utf8(output.stdout).expect("UTF-8 response");
    let expected = concat!(
        "{\"id\":1,\"event\":\"created\",\"message\":\"first record\"}\n",
        "\n",
        "{\"id\":2,\"event\":\"updated\",\"message\":\"second record\"}\n",
        "{\"id\":3,\"event\":\"deleted\",\"message\":\"third record\"}\n",
        "\n"
    );
    assert_eq!(
        actual, expected,
        "real CLI must preserve records and blank lines"
    );
}
