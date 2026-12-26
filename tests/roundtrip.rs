use std::fs;

use hx4fs_oss::{
    acquire_mount_lock, generate_keypair, open_dir, seal_dir, share_dir, unlock_folder,
    write_keypair,
};
use tempfile::tempdir;

fn write_keys(tmp: &tempfile::TempDir, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let pk = tmp.path().join(format!("{name}.pk"));
    let sk = tmp.path().join(format!("{name}.sk"));
    write_keypair(&pk, &sk, &generate_keypair().unwrap()).unwrap();
    (pk, sk)
}

#[test]
fn seal_open_share_range_and_fail_closed() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs").join("readme.txt"), b"hello hx4fs").unwrap();
    fs::write(src.join("root.bin"), b"root-bytes").unwrap();
    let big: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    fs::write(src.join("big.bin"), &big).unwrap();

    let (owner_pk, owner_sk) = write_keys(&tmp, "owner");
    let sealed = tmp.path().join("src.qobjdir");
    seal_dir(&src, &sealed, &owner_pk).unwrap();

    let opened = tmp.path().join("opened");
    open_dir(&sealed, &opened, &owner_sk).unwrap();
    assert_eq!(
        fs::read(opened.join("docs").join("readme.txt")).unwrap(),
        b"hello hx4fs"
    );
    assert_eq!(fs::read(opened.join("root.bin")).unwrap(), b"root-bytes");
    assert_eq!(fs::read(opened.join("big.bin")).unwrap(), big);

    let (other_pk, other_sk) = write_keys(&tmp, "other");
    share_dir(&sealed, &owner_sk, &other_pk).unwrap();
    let shared = tmp.path().join("shared");
    open_dir(&sealed, &shared, &other_sk).unwrap();
    assert_eq!(
        fs::read(shared.join("docs").join("readme.txt")).unwrap(),
        b"hello hx4fs"
    );

    let (_stranger_pk, stranger_sk) = write_keys(&tmp, "stranger");
    let denied = tmp.path().join("denied");
    assert!(open_dir(&sealed, &denied, &stranger_sk).is_err());

    let mut unlocked = unlock_folder(&sealed, &owner_sk).unwrap();
    assert_eq!(unlocked.read_file("root.bin").unwrap(), b"root-bytes");
    assert_eq!(unlocked.read_range("root.bin", 0, 4).unwrap(), b"root");
    assert_eq!(
        unlocked.read_range("big.bin", 65_530, 65_550).unwrap(),
        &big[65_530..65_550]
    );
    unlocked.mkdir("empty").unwrap();
    unlocked.write_file("empty/note.txt", b"note").unwrap();
    assert_eq!(unlocked.read_file("empty/note.txt").unwrap(), b"note");
    unlocked.write_file("empty/note.txt", b"note-2").unwrap();
    assert_eq!(unlocked.read_file("empty/note.txt").unwrap(), b"note-2");
    unlocked
        .rename("empty/note.txt", "empty/renamed.txt")
        .unwrap();
    assert_eq!(unlocked.read_file("empty/renamed.txt").unwrap(), b"note-2");
    unlocked.write_file("empty/other.txt", b"other").unwrap();
    unlocked
        .rename("empty/renamed.txt", "empty/other.txt")
        .unwrap();
    assert_eq!(unlocked.read_file("empty/other.txt").unwrap(), b"note-2");
    assert!(unlocked.read_file("empty/renamed.txt").is_err());
    unlocked.flush().unwrap();
    assert!(unlocked.rmdir("empty").is_err());
    unlocked.remove_file("empty/other.txt").unwrap();
    unlocked.rmdir("empty").unwrap();

    let lock = acquire_mount_lock(&sealed).unwrap();
    assert!(acquire_mount_lock(&sealed).is_err());
    drop(lock);
    fs::write(sealed.join("HX4LOCK"), b"stale").unwrap();
    let _lock = acquire_mount_lock(&sealed).unwrap();

    for entry in fs::read_dir(sealed.join("obj")).unwrap() {
        let object = entry.unwrap().path();
        let mut bytes = fs::read(&object).unwrap();
        bytes.truncate(bytes.len() / 2);
        fs::write(&object, bytes).unwrap();
    }
    let truncated = unlock_folder(&sealed, &owner_sk).unwrap();
    assert!(truncated.read_file("docs/readme.txt").is_err());
    assert!(truncated.read_file("root.bin").is_err());
    assert!(truncated.read_range("big.bin", 0, 16).is_err());
}
