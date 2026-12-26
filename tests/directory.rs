use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hx4fs_oss::{fetch_recipient_key, load_grant};
use tempfile::tempdir;

fn serve_once(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    format!("http://{addr}")
}

#[test]
fn grant_file_must_hold_file_session_grant() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("grant.txt");
    std::fs::write(&path, "not-a-grant\n").unwrap();
    assert!(load_grant(&path).is_err());
}

#[test]
fn named_lookup_reads_active_mlkem_public_key() {
    let pk = "11".repeat(1568);
    let body = Box::leak(
        format!(r#"{{"qkey_pub_hex":"{pk}","status":"active","purpose":"hx4g-file-v1"}}"#)
            .into_boxed_str(),
    );
    let origin = serve_once(body);
    let key = fetch_recipient_key(
        &origin,
        "hx4_fs_testgrantvalue",
        Some("hx4fk_tesrecipient"),
        None,
        "hx4g-file-v1",
    )
    .unwrap();
    assert_eq!(key.bytes.len(), 1568);
}

#[test]
fn revoked_directory_key_fails_closed() {
    let pk = "11".repeat(1568);
    let body = Box::leak(
        format!(r#"{{"qkey_pub_hex":"{pk}","status":"revoked","purpose":"hx4g-file-v1"}}"#)
            .into_boxed_str(),
    );
    let origin = serve_once(body);
    let err = fetch_recipient_key(
        &origin,
        "hx4_fs_testgrantvalue",
        Some("hx4fk_tesrecipient"),
        None,
        "hx4g-file-v1",
    )
    .unwrap_err();
    assert!(err.to_string().contains("revoked"));
}
