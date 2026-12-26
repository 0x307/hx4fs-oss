//! Renamed files keep their object, so ids must not depend on the path.
use hx4fs_oss::{UnlockedFolder, generate_keypair, seal_dir, unlock_folder, write_keypair};
use std::fs;
use std::path::PathBuf;

struct Fixture {
    _tmp: tempfile::TempDir,
    sealed: PathBuf,
    sk: PathBuf,
}

impl Fixture {
    fn new(files: &[(&str, &[u8])]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (pk, sk) = (tmp.path().join("k.pk"), tmp.path().join("k.sk"));
        write_keypair(&pk, &sk, &generate_keypair().unwrap()).unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        for (name, bytes) in files {
            fs::write(src.join(name), bytes).unwrap();
        }
        let sealed = tmp.path().join("sealed");
        seal_dir(&src, &sealed, &pk).unwrap();
        Self {
            _tmp: tmp,
            sealed,
            sk,
        }
    }

    fn unlock(&self) -> UnlockedFolder {
        unlock_folder(&self.sealed, &self.sk).unwrap()
    }

    fn objects(&self) -> usize {
        fs::read_dir(self.sealed.join("obj")).unwrap().count()
    }
}

#[test]
fn repeated_temp_file_saves_keep_the_latest_data() {
    let fx = Fixture::new(&[]);
    let mut folder = fx.unlock();
    for version in [b"v1", b"v2", b"v3"] {
        folder.write_file("doc.tmp", version).unwrap();
        folder.rename("doc.tmp", "doc").unwrap();
        assert_eq!(folder.read_file("doc").unwrap(), version);
    }
    assert_eq!(fx.unlock().read_file("doc").unwrap(), b"v3");
    assert_eq!(fx.objects(), 1);
}

#[test]
fn reusing_a_renamed_name_keeps_both_files() {
    // "a" comes from seal_dir, so this covers its ids as well as write_file's.
    let fx = Fixture::new(&[("a", b"original")]);
    let mut folder = fx.unlock();
    folder.rename("a", "a.bak").unwrap();
    folder.write_file("a", b"new").unwrap();
    let reopened = fx.unlock();
    assert_eq!(reopened.read_file("a.bak").unwrap(), b"original");
    assert_eq!(reopened.read_file("a").unwrap(), b"new");
}

#[test]
fn removing_a_reused_name_keeps_the_renamed_file() {
    let fx = Fixture::new(&[("a", b"original")]);
    let mut folder = fx.unlock();
    folder.rename("a", "a.bak").unwrap();
    folder.write_file("a", b"new").unwrap();
    folder.remove_file("a").unwrap();
    assert_eq!(fx.unlock().read_file("a.bak").unwrap(), b"original");
    assert_eq!(fx.objects(), 1);
}

#[test]
fn overwriting_leaves_no_orphan_objects() {
    let fx = Fixture::new(&[("a", b"1")]);
    let mut folder = fx.unlock();
    folder.write_file("a", b"2").unwrap();
    folder.write_file("a", b"3").unwrap();
    assert_eq!(fx.unlock().read_file("a").unwrap(), b"3");
    assert_eq!(fx.objects(), 1);
}
