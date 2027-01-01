//! Property tests: a sealed folder behaves like a plain in-memory file tree,
//! and a changed byte on disk is never read back as file content.

use hx4fs_oss::{
    UnlockedFolder, generate_keypair, open_dir, seal_dir, unlock_folder, write_keypair,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

/// What the folder should contain: a file's bytes, or `None` for a directory.
type Model = BTreeMap<String, Option<Vec<u8>>>;

#[derive(Debug, Clone)]
enum Op {
    Write(String, Vec<u8>),
    Mkdir(String),
    Rmdir(String),
    Remove(String),
    Rename(String, String),
}

/// Few names, mostly short, so that changes often meet each other.
fn path() -> impl Strategy<Value = String> {
    prop_oneof![
        2 => "[ab]".prop_map(String::from),
        1 => prop::collection::vec("[ab]", 2..4).prop_map(|parts| parts.join("/")),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    let bytes = prop::collection::vec(any::<u8>(), 0..200);
    prop_oneof![
        4 => (path(), bytes).prop_map(|(p, b)| Op::Write(p, b)),
        2 => path().prop_map(Op::Mkdir),
        1 => path().prop_map(Op::Rmdir),
        1 => path().prop_map(Op::Remove),
        4 => (path(), path()).prop_map(|(a, b)| Op::Rename(a, b)),
    ]
}

fn parents(path: &str) -> Vec<String> {
    path.match_indices('/')
        .map(|(i, _)| path[..i].to_string())
        .collect()
}

fn inside<'a>(model: &'a Model, dir: &str) -> impl Iterator<Item = &'a String> + use<'a> {
    let prefix = format!("{dir}/");
    model.keys().filter(move |k| k.starts_with(&prefix))
}

/// A path can only be created if nothing above it is a file.
fn reachable(model: &Model, path: &str) -> bool {
    parents(path)
        .iter()
        .all(|p| !matches!(model.get(p), Some(Some(_))))
}

/// Applies `op` to the model. Returns whether the folder should accept it.
fn apply(model: &mut Model, op: &Op) -> bool {
    match op {
        Op::Write(p, bytes) => {
            if model.get(p) == Some(&None) || !reachable(model, p) {
                return false;
            }
            for dir in parents(p) {
                model.entry(dir).or_insert(None);
            }
            model.insert(p.clone(), Some(bytes.clone()));
        }
        Op::Mkdir(p) => {
            if model.contains_key(p) || !reachable(model, p) {
                return false;
            }
            for dir in parents(p) {
                model.entry(dir).or_insert(None);
            }
            model.insert(p.clone(), None);
        }
        Op::Rmdir(p) => {
            if model.get(p) != Some(&None) || inside(model, p).next().is_some() {
                return false;
            }
            model.remove(p);
        }
        Op::Remove(p) => {
            if !matches!(model.get(p), Some(Some(_))) {
                return false;
            }
            model.remove(p);
        }
        Op::Rename(from, to) => {
            if !model.contains_key(from) {
                // Renaming a name to itself changes nothing, even if it is missing.
                return from == to;
            }
            if from == to {
                return true;
            }
            if to.starts_with(&format!("{from}/")) || !reachable(model, to) {
                return false;
            }
            match (&model[from], model.get(to)) {
                (_, None) | (Some(_), Some(Some(_))) => {}
                (None, Some(None)) if inside(model, to).next().is_none() => {}
                _ => return false,
            }
            for dir in parents(to) {
                model.entry(dir).or_insert(None);
            }
            let moved: Vec<String> = inside(model, from).cloned().chain([from.clone()]).collect();
            let taken: Vec<_> = moved
                .iter()
                .map(|k| (k, model.remove(k).unwrap()))
                .collect();
            for (key, value) in taken {
                model.insert(format!("{to}{}", &key[from.len()..]), value);
            }
        }
    }
    true
}

fn run(folder: &mut UnlockedFolder, op: &Op) -> bool {
    match op {
        Op::Write(p, bytes) => folder.write_file(p, bytes),
        Op::Mkdir(p) => folder.mkdir(p),
        Op::Rmdir(p) => folder.rmdir(p),
        Op::Remove(p) => folder.remove_file(p),
        Op::Rename(from, to) => folder.rename(from, to),
    }
    .is_ok()
}

fn contents(folder: &UnlockedFolder) -> Model {
    let list = folder.list();
    let model: Model = list
        .iter()
        .map(|(p, is_dir, size)| {
            let bytes = (!is_dir).then(|| folder.read_file(p).unwrap());
            assert_eq!(bytes.as_ref().map_or(0, |b| b.len() as u64), *size);
            (p.clone(), bytes)
        })
        .collect();
    assert_eq!(model.len(), list.len(), "two entries share a name");
    model
}

/// One key pair for every case: making keys is the slow part.
fn keys() -> &'static (tempfile::TempDir, PathBuf, PathBuf) {
    static KEYS: OnceLock<(tempfile::TempDir, PathBuf, PathBuf)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let (pk, sk) = (tmp.path().join("k.pk"), tmp.path().join("k.sk"));
        write_keypair(&pk, &sk, &generate_keypair().unwrap()).unwrap();
        (tmp, pk, sk)
    })
}

/// An empty sealed folder.
fn empty() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let (src, sealed) = (tmp.path().join("src"), tmp.path().join("sealed"));
    fs::create_dir(&src).unwrap();
    seal_dir(&src, &sealed, &keys().1).unwrap();
    (tmp, sealed)
}

fn unlock(sealed: &std::path::Path) -> UnlockedFolder {
    unlock_folder(sealed, &keys().2).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]

    /// Any run of changes leaves exactly what a plain file tree would hold, in
    /// memory, after reopening, and after opening to a normal directory.
    #[test]
    fn a_sealed_folder_behaves_like_a_file_tree(ops in prop::collection::vec(op(), 1..16)) {
        let (tmp, sealed) = empty();
        let mut folder = unlock(&sealed);
        let mut model = Model::new();
        for op in &ops {
            let expected = apply(&mut model, op);
            prop_assert_eq!(run(&mut folder, op), expected, "{:?}", op);
            prop_assert_eq!(&contents(&folder), &model, "{:?}", op);
        }
        prop_assert_eq!(&contents(&unlock(&sealed)), &model);
        let files = model.values().filter(|v| v.is_some()).count();
        prop_assert_eq!(fs::read_dir(sealed.join("obj")).unwrap().count(), files);

        let out = tmp.path().join("out");
        open_dir(&sealed, &out, &keys().2).unwrap();
        for (path, value) in &model {
            match value {
                Some(bytes) => prop_assert_eq!(&fs::read(out.join(path)).unwrap(), bytes),
                None => prop_assert!(out.join(path).is_dir()),
            }
        }
    }

    /// A range read returns the same bytes as slicing the whole file.
    #[test]
    fn a_range_is_a_slice_of_the_file(
        bytes in prop::collection::vec(any::<u8>(), 0..20_000),
        a in 0u64..21_000,
        b in 0u64..21_000,
    ) {
        let (_tmp, sealed) = empty();
        let mut folder = unlock(&sealed);
        folder.write_file("f", &bytes).unwrap();
        let expected = (a <= b).then(|| bytes.get(a as usize..b as usize)).flatten().map(<[u8]>::to_vec);
        prop_assert_eq!(folder.read_range("f", a, b).ok(), expected);
    }

    /// One changed byte anywhere on disk is an error, never different content.
    #[test]
    fn a_changed_byte_is_never_read_as_content(
        bytes in prop::collection::vec(any::<u8>(), 1..9_000),
        in_map: bool,
        at: prop::sample::Index,
        flip in 1u8..,
    ) {
        let (_tmp, sealed) = empty();
        unlock(&sealed).write_file("f", &bytes).unwrap();
        let target = if in_map {
            sealed.join("map")
        } else {
            fs::read_dir(sealed.join("obj")).unwrap().next().unwrap().unwrap().path()
        };
        let mut raw = fs::read(&target).unwrap();
        let at = at.index(raw.len());
        raw[at] ^= flip;
        fs::write(&target, raw).unwrap();
        if let Ok(folder) = unlock_folder(&sealed, &keys().2) {
            prop_assert!(!in_map, "a changed map was accepted");
            prop_assert!(folder.read_file("f").is_err());
        }
    }

    /// Names that could point outside the folder are refused.
    #[test]
    fn unsafe_names_are_refused(
        before in "([ab]/){0,2}",
        bad in prop::sample::select(vec!["..", ".", "", "a\\b", "..\\x"]),
        after in "(/[ab]){0,2}",
    ) {
        let (_tmp, sealed) = empty();
        let mut folder = unlock(&sealed);
        let name = format!("{before}{bad}{after}");
        prop_assert!(folder.write_file(&name, b"x").is_err(), "{}", name);
        prop_assert!(folder.mkdir(&name).is_err(), "{}", name);
        folder.write_file("ok", b"x").unwrap();
        prop_assert!(folder.rename("ok", &name).is_err(), "{}", name);
        prop_assert_eq!(folder.list().len(), 1);
    }
}

/// A folder from someone else must not write outside the output directory,
/// whatever its entries are called. On Windows `C:name` leaves it.
#[test]
fn opening_never_writes_outside_the_output_directory() {
    let (tmp, sealed) = empty();
    unlock(&sealed)
        .write_file("C:escaped-hx4fs-test", b"x")
        .unwrap();
    let out = tmp.path().join("out");
    let opened = open_dir(&sealed, &out, &keys().2);
    let escaped = PathBuf::from("escaped-hx4fs-test");
    let did_escape = escaped.exists();
    let _ = fs::remove_file(&escaped);
    assert!(
        !did_escape,
        "a file was written outside the output directory"
    );
    // Where the name is an ordinary one, the file is simply there.
    assert_eq!(opened.is_ok(), cfg!(not(windows)));
}
