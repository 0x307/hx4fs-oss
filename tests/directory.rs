use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hx4fs_oss::{
    fetch_recipient_key, generate_keypair, load_grant, load_public_key, open_dir,
    public_key_fingerprint, seal_dir, write_keypair,
};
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

#[test]
fn lookalike_loopback_origins_never_receive_the_grant() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    // The text starts like a loopback address, but the host is what follows the "@".
    let origins = [
        format!("http://localhost:1@127.0.0.1:{port}"),
        "http://localhost.example.invalid".to_string(),
        "http://127.0.0.1.example.invalid".to_string(),
        "http://files.example.invalid".to_string(),
        "https://user@files.example.invalid".to_string(),
        "https://files.example.invalid/other?x=1".to_string(),
        "ftp://localhost".to_string(),
    ];
    let mut accepted = Vec::new();
    for origin in origins {
        let handle = {
            let origin = origin.clone();
            thread::spawn(move || {
                fetch_recipient_key(
                    &origin,
                    "hx4_fs_testgrantvalue",
                    Some("hx4fk_testrecipient"),
                    None,
                    "hx4g-file-v1",
                )
            })
        };
        while !handle.is_finished() {
            if let Ok((stream, _)) = listener.accept() {
                accepted.push(format!("{origin} (connected)"));
                drop(stream);
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        let err = handle.join().unwrap().unwrap_err().to_string();
        if !err.contains("files origin") {
            accepted.push(origin);
        }
    }
    assert!(accepted.is_empty(), "origins not rejected: {accepted:?}");
}

#[test]
fn directory_fingerprint_must_match_its_key() {
    let pk = "11".repeat(1568);
    let body = Box::leak(
        format!(r#"{{"qkey_pub_hex":"{pk}","qkey_fingerprint":"sha3-256:00","status":"active"}}"#)
            .into_boxed_str(),
    );
    let err = fetch_recipient_key(
        &serve_once(body),
        "hx4_fs_testgrantvalue",
        Some("hx4fk_testrecipient"),
        None,
        "hx4g-file-v1",
    )
    .unwrap_err();
    assert!(err.to_string().contains("fingerprint"));
}

/// Run `share` through the binary against a directory that returns `key`.
fn share_by_name(root: &std::path::Path, key: &str, fingerprint: Option<&str>) -> (bool, String) {
    let body =
        Box::leak(format!(r#"{{"qkey_pub_hex":"{key}","status":"active"}}"#).into_boxed_str());
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_hx4fs-oss"));
    cmd.arg("share")
        .arg("--in")
        .arg(root.join("sealed.qobjdir"))
        .arg("--owner-sk")
        .arg(root.join("owner.sk"))
        .args([
            "--recipient-key-id",
            "hx4fk_testrecipient",
            "--files-origin",
        ])
        .arg(serve_once(body))
        .arg("--grant-file")
        .arg(root.join("grant.txt"));
    if let Some(fp) = fingerprint {
        cmd.args(["--recipient-fingerprint", fp]);
    }
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn share_by_name_needs_the_recipients_fingerprint() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    for who in ["owner", "friend", "attacker"] {
        write_keypair(
            &root.join(format!("{who}.pk")),
            &root.join(format!("{who}.sk")),
            &generate_keypair().unwrap(),
        )
        .unwrap();
    }
    std::fs::write(root.join("grant.txt"), "hx4_fs_testgrantvalue").unwrap();
    std::fs::create_dir(root.join("plain")).unwrap();
    std::fs::write(root.join("plain/a.txt"), b"hello").unwrap();
    let sealed = root.join("sealed.qobjdir");
    seal_dir(&root.join("plain"), &sealed, &root.join("owner.pk")).unwrap();

    let friend = load_public_key(&root.join("friend.pk")).unwrap();
    let friend_hex = hex::encode(&friend.bytes);
    let attacker_hex = hex::encode(std::fs::read(root.join("attacker.pk")).unwrap());
    let expected = public_key_fingerprint(&friend);

    let (ok, stderr) = share_by_name(root, &friend_hex, None);
    assert!(!ok && stderr.contains(&expected), "{stderr}");
    let (ok, stderr) = share_by_name(root, &attacker_hex, Some(&expected));
    assert!(!ok && stderr.contains("does not match"), "{stderr}");
    for who in ["friend", "attacker"] {
        let out = root.join(format!("{who}-early"));
        assert!(open_dir(&sealed, &out, &root.join(format!("{who}.sk"))).is_err());
    }

    let (ok, stderr) = share_by_name(root, &friend_hex, Some(&expected));
    assert!(ok, "{stderr}");
    open_dir(&sealed, &root.join("out"), &root.join("friend.sk")).unwrap();
    assert_eq!(std::fs::read(root.join("out/a.txt")).unwrap(), b"hello");
}
