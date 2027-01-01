use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use pqc_kem::fips203::MlKem1024Keypair;
use pqc_kem::pure_aead_wrap::{
    RecipientDekBox, unwrap_dek_ml_kem_1024_multi, wrap_dek_ml_kem_1024_multi,
};
use pqc_kem::types::KemPublicKey;
use pqc_qobj::{
    EpochKek, QobjConfig, QobjHeader, decrypt_physical_blocks_for_range, open_bytes_with_epoch,
    seal_bytes_with_epoch, sha3_256,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Hx4fsError, Result};
use crate::keys::{load_public_key, load_secret_key};

const HEADER_NAME: &str = "HX4FDIR";
const LOCK_NAME: &str = "HX4LOCK";
const MAP_OBJECT_PATH: &str = "map";
const WRAP_CONTEXT: &[u8] = b"hx4fs-oss-folder-v1";
const MAGIC: &str = "HX4FDIR1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FolderHeader {
    magic: String,
    key_epoch_id_hex: String,
    wraps: Vec<RecipientDekBox>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NameMap {
    entries: Vec<MapEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MapEntry {
    path: String,
    kind: EntryKind,
    object: Option<String>,
    size: u64,
    content_sha3_256_hex: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum EntryKind {
    Dir,
    File,
}

pub struct UnlockedFolder {
    root: PathBuf,
    epoch: EpochKek,
    map: NameMap,
}

impl UnlockedFolder {
    pub fn list(&self) -> Vec<(String, bool, u64)> {
        self.map
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.kind == EntryKind::Dir, e.size))
            .collect()
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let entry = self
            .map
            .entries
            .iter()
            .find(|e| e.path == path && e.kind == EntryKind::File)
            .ok_or_else(|| Hx4fsError::InvalidInput(format!("no file named {path}")))?;
        let object = entry
            .object
            .as_ref()
            .ok_or_else(|| Hx4fsError::Tamper("file entry missing object id".into()))?;
        let object_path = format!("obj/{object}");
        let sealed = fs::read(self.root.join("obj").join(object))?;
        let (_, opened) = open_bytes_with_epoch(&self.epoch, &object_path, &sealed)?;
        if opened.len() as u64 != entry.size {
            return Err(Hx4fsError::Tamper(
                "opened size does not match name map".into(),
            ));
        }
        let digest = hex::encode(sha3_256(opened.as_slice()));
        if digest != entry.content_sha3_256_hex {
            return Err(Hx4fsError::Tamper(
                "opened content digest does not match name map".into(),
            ));
        }
        Ok(opened.to_vec())
    }

    pub fn read_range(&self, path: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        let entry = self
            .map
            .entries
            .iter()
            .find(|e| e.path == path && e.kind == EntryKind::File)
            .ok_or_else(|| Hx4fsError::InvalidInput(format!("no file named {path}")))?;
        if start > end || end > entry.size {
            return Err(Hx4fsError::InvalidInput(format!(
                "range {start}..{end} out of bounds for {path} size {}",
                entry.size
            )));
        }
        if start == end {
            return Ok(Vec::new());
        }
        let object = entry
            .object
            .as_ref()
            .ok_or_else(|| Hx4fsError::Tamper("file entry missing object id".into()))?;
        let object_path = format!("obj/{object}");
        let mut file = File::open(self.root.join("obj").join(object))?;
        let mut prefix = [0u8; 8];
        file.read_exact(&mut prefix)?;
        let header_len = QobjHeader::peek_header_bytes(&prefix)?;
        file.seek(SeekFrom::Start(0))?;
        let mut header_bytes = vec![0u8; header_len];
        file.read_exact(&mut header_bytes)?;
        let header = QobjHeader::parse_unverified(&header_bytes)?;
        if file.metadata()?.len() != header.total_physical_bytes() {
            return Err(Hx4fsError::Tamper(
                "QOBJ object length does not match header".into(),
            ));
        }
        let fdek = header.verify_and_unlock_with_epoch(&self.epoch, &object_path)?;
        let (phys, first_block, last_block) = header.physical_range_for_logical(start..end)?;
        let mut physical = vec![0u8; (phys.end - phys.start) as usize];
        file.seek(SeekFrom::Start(phys.start))?;
        file.read_exact(&mut physical)?;
        let opened = decrypt_physical_blocks_for_range(
            &header,
            &fdek,
            start..end,
            first_block,
            last_block,
            &physical,
        )?;
        Ok(opened.to_vec())
    }

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        let path = normalize_rel_path(path)?;
        if self.map.entries.iter().any(|e| e.path == path) {
            return Err(Hx4fsError::InvalidInput(format!("{path} already exists")));
        }
        ensure_parent_dirs(&mut self.map, &path)?;
        self.map.entries.push(MapEntry {
            path,
            kind: EntryKind::Dir,
            object: None,
            size: 0,
            content_sha3_256_hex: hex::encode([0u8; 32]),
        });
        persist_map(&self.root, &self.epoch, &self.map)?;
        Ok(())
    }

    pub fn rmdir(&mut self, path: &str) -> Result<()> {
        let path = normalize_rel_path(path)?;
        if self
            .map
            .entries
            .iter()
            .any(|e| e.path.starts_with(&format!("{path}/")))
        {
            return Err(Hx4fsError::InvalidInput(format!("{path} is not empty")));
        }
        let before = self.map.entries.len();
        self.map
            .entries
            .retain(|e| !(e.path == path && e.kind == EntryKind::Dir));
        if self.map.entries.len() == before {
            return Err(Hx4fsError::InvalidInput(format!(
                "no directory named {path}"
            )));
        }
        persist_map(&self.root, &self.epoch, &self.map)?;
        Ok(())
    }

    pub fn write_file(&mut self, path: &str, plaintext: &[u8]) -> Result<()> {
        let path = normalize_rel_path(path)?;
        if self
            .map
            .entries
            .iter()
            .any(|e| e.path == path && e.kind == EntryKind::Dir)
        {
            return Err(Hx4fsError::InvalidInput(format!("{path} is a directory")));
        }
        ensure_parent_dirs(&mut self.map, &path)?;
        let previous = self.object_of(&path);
        // Seal into a new object, then repoint the map. The old object stays
        // readable until the new map is on disk.
        let object = new_object_id();
        let object_path = format!("obj/{object}");
        let cfg = file_config(self.epoch.key_epoch_id);
        let (_, sealed) = seal_bytes_with_epoch(&self.epoch, &object_path, plaintext, &cfg)?;
        atomic_write(&self.root.join("obj").join(&object), &sealed)?;
        upsert_file(&mut self.map, &path, &object, plaintext);
        persist_map(&self.root, &self.epoch, &self.map)?;
        self.remove_unreferenced(previous)
    }

    pub fn remove_file(&mut self, path: &str) -> Result<()> {
        let path = normalize_rel_path(path)?;
        let object = self.object_of(&path);
        let before = self.map.entries.len();
        self.map
            .entries
            .retain(|e| !(e.path == path && e.kind == EntryKind::File));
        if self.map.entries.len() == before {
            return Err(Hx4fsError::InvalidInput(format!("no file named {path}")));
        }
        persist_map(&self.root, &self.epoch, &self.map)?;
        self.remove_unreferenced(object)
    }

    fn object_of(&self, path: &str) -> Option<String> {
        self.map
            .entries
            .iter()
            .find(|e| e.path == path && e.kind == EntryKind::File)
            .and_then(|e| e.object.clone())
    }

    /// Delete an object file unless a map entry still points at it. Folders
    /// written by 0.1.0 can hold two entries that share one object.
    fn remove_unreferenced(&self, object: Option<String>) -> Result<()> {
        let Some(object) = object else {
            return Ok(());
        };
        if self
            .map
            .entries
            .iter()
            .any(|e| e.object.as_ref() == Some(&object))
        {
            return Ok(());
        }
        let object_path = self.root.join("obj").join(object);
        if object_path.exists() {
            fs::remove_file(object_path)?;
        }
        Ok(())
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let from = normalize_rel_path(from)?;
        let to = normalize_rel_path(to)?;
        if from == to {
            return Ok(());
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(Hx4fsError::InvalidInput(format!(
                "cannot move {from} inside itself"
            )));
        }
        let from_kind = self
            .map
            .entries
            .iter()
            .find(|e| e.path == from)
            .map(|e| e.kind)
            .ok_or_else(|| Hx4fsError::InvalidInput(format!("no entry named {from}")))?;
        ensure_parent_dirs(&mut self.map, &to)?;
        let mut replaced = None;
        if let Some(dest_kind) = self
            .map
            .entries
            .iter()
            .find(|e| e.path == to)
            .map(|e| e.kind)
        {
            match (from_kind, dest_kind) {
                (EntryKind::File, EntryKind::File) => {
                    // Drop the old target in the same map write as the rename,
                    // so a crash leaves either the old file or the new one.
                    replaced = self.object_of(&to);
                    self.map
                        .entries
                        .retain(|e| !(e.path == to && e.kind == EntryKind::File));
                }
                (EntryKind::Dir, EntryKind::Dir) => {
                    if self
                        .map
                        .entries
                        .iter()
                        .any(|e| e.path.starts_with(&format!("{to}/")))
                    {
                        return Err(Hx4fsError::InvalidInput(format!("{to} is not empty")));
                    }
                    self.rmdir(&to)?;
                }
                _ => {
                    return Err(Hx4fsError::InvalidInput(format!(
                        "cannot rename {from} onto {to}"
                    )));
                }
            }
        }
        let mut found = false;
        for entry in &mut self.map.entries {
            if entry.path == from {
                entry.path = to.clone();
                found = true;
            } else if entry.path.starts_with(&format!("{from}/")) {
                entry.path = format!("{to}{}", &entry.path[from.len()..]);
            }
        }
        if !found {
            return Err(Hx4fsError::InvalidInput(format!("no entry named {from}")));
        }
        persist_map(&self.root, &self.epoch, &self.map)?;
        self.remove_unreferenced(replaced)
    }

    pub fn flush(&self) -> Result<()> {
        fsync_path(&self.root.join(MAP_OBJECT_PATH))?;
        fsync_path(&self.root.join(HEADER_NAME))?;
        let obj_dir = self.root.join("obj");
        if obj_dir.is_dir() {
            for entry in fs::read_dir(&obj_dir)? {
                let path = entry?.path();
                if path.is_file() {
                    fsync_path(&path)?;
                }
            }
            fsync_dir(&obj_dir)?;
        }
        fsync_dir(&self.root)?;
        Ok(())
    }
}

pub fn seal_dir(input: &Path, output: &Path, recipient_pk: &Path) -> Result<()> {
    if !input.is_dir() {
        return Err(Hx4fsError::InvalidInput(format!(
            "{} is not a directory",
            input.display()
        )));
    }
    if output.exists() {
        return Err(Hx4fsError::InvalidInput(format!(
            "{} already exists",
            output.display()
        )));
    }
    let pk = load_public_key(recipient_pk)?;
    fs::create_dir_all(output.join("obj"))?;

    let key_epoch_id = pqc_qobj::random_bytes::<32>();
    let folder_kek = Zeroizing::new(pqc_qobj::random_bytes::<32>());
    let epoch = EpochKek::from_raw_kek(key_epoch_id, *folder_kek);
    let wraps = wrap_folder_kek(&folder_kek, &[("owner", &pk)])?;

    let mut map = NameMap {
        entries: Vec::new(),
    };
    walk_and_seal(input, input, output, &epoch, &mut map)?;
    persist_map(output, &epoch, &map)?;
    write_header(
        output,
        &FolderHeader {
            magic: MAGIC.into(),
            key_epoch_id_hex: hex::encode(key_epoch_id),
            wraps,
        },
    )?;
    Ok(())
}

pub fn open_dir(input: &Path, output: &Path, recipient_sk: &Path) -> Result<()> {
    if output.exists() {
        return Err(Hx4fsError::InvalidInput(format!(
            "{} already exists",
            output.display()
        )));
    }
    let unlocked = unlock_folder(input, recipient_sk)?;
    // Check every name before writing anything: the folder may come from
    // someone else.
    let mut dests = Vec::with_capacity(unlocked.map.entries.len());
    for entry in &unlocked.map.entries {
        dests.push(output.join(path_from_rel(&entry.path)?));
    }
    fs::create_dir_all(output)?;
    for (entry, dest) in unlocked.map.entries.iter().zip(dests) {
        match entry.kind {
            EntryKind::Dir => fs::create_dir_all(&dest)?,
            EntryKind::File => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let bytes = unlocked.read_file(&entry.path)?;
                fs::write(dest, bytes)?;
            }
        }
    }
    Ok(())
}

pub fn share_dir(input: &Path, owner_sk: &Path, recipient_pk: &Path) -> Result<()> {
    let pk = load_public_key(recipient_pk)?;
    share_dir_with_key(input, owner_sk, &pk)
}

pub fn share_dir_with_key(input: &Path, owner_sk: &Path, pk: &KemPublicKey) -> Result<()> {
    let keypair = load_secret_key(owner_sk)?;
    let mut header = read_header(input)?;
    let folder_kek = unwrap_folder_kek(&keypair, &header)?;
    let new_wraps = wrap_folder_kek(&folder_kek, &[("shared", pk)])?;
    header.wraps.extend(new_wraps);
    write_header(input, &header)?;
    Ok(())
}

pub struct FolderLock {
    path: PathBuf,
    file: File,
}

impl Drop for FolderLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        let _ = fs::remove_file(&self.path);
    }
}

pub fn acquire_mount_lock(root: &Path) -> Result<FolderLock> {
    let path = root.join(LOCK_NAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(FolderLock { path, file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(Hx4fsError::InvalidInput(format!(
            "{} is already mounted or locked",
            root.display()
        ))),
        Err(std::fs::TryLockError::Error(err)) => Err(Hx4fsError::Io(err)),
    }
}

pub fn unlock_folder(input: &Path, recipient_sk: &Path) -> Result<UnlockedFolder> {
    let keypair = load_secret_key(recipient_sk)?;
    let header = read_header(input)?;
    let folder_kek = unwrap_folder_kek(&keypair, &header)?;
    let epoch_id = decode_epoch_id(&header.key_epoch_id_hex)?;
    let epoch = EpochKek::from_raw_kek(epoch_id, *folder_kek);
    let map = load_map(input, &epoch)?;
    Ok(UnlockedFolder {
        root: input.to_path_buf(),
        epoch,
        map,
    })
}

/// Object ids are random, never derived from the path: a renamed file keeps its
/// object, so a path-derived id would collide when the old name is reused.
fn new_object_id() -> String {
    hex::encode(pqc_qobj::random_bytes::<32>())
}

fn file_config(key_epoch_id: [u8; 32]) -> QobjConfig {
    QobjConfig::hx4fs_file(key_epoch_id)
}

fn wrap_folder_kek(
    folder_kek: &[u8; 32],
    recipients: &[(&str, &KemPublicKey)],
) -> Result<Vec<RecipientDekBox>> {
    wrap_dek_ml_kem_1024_multi(
        &mut OsRng,
        folder_kek,
        recipients,
        WRAP_CONTEXT,
        MAGIC.as_bytes(),
    )
    .map_err(Into::into)
}

fn unwrap_folder_kek(
    keypair: &MlKem1024Keypair,
    header: &FolderHeader,
) -> Result<Zeroizing<[u8; 32]>> {
    unwrap_dek_ml_kem_1024_multi(keypair, &header.wraps, WRAP_CONTEXT, MAGIC.as_bytes())
        .map_err(|_| Hx4fsError::UnlockFailed)
}

fn walk_and_seal(
    root: &Path,
    current: &Path,
    output: &Path,
    epoch: &EpochKek,
    map: &mut NameMap,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let rel = relative_unix(root, &path)?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            map.entries.push(MapEntry {
                path: rel,
                kind: EntryKind::Dir,
                object: None,
                size: 0,
                content_sha3_256_hex: hex::encode([0u8; 32]),
            });
            walk_and_seal(root, &path, output, epoch, map)?;
        } else if meta.is_file() {
            let plaintext = fs::read(&path)?;
            let object = new_object_id();
            let object_path = format!("obj/{object}");
            let cfg = file_config(epoch.key_epoch_id);
            let (_, sealed) = seal_bytes_with_epoch(epoch, &object_path, &plaintext, &cfg)?;
            atomic_write(&output.join("obj").join(&object), &sealed)?;
            map.entries.push(MapEntry {
                path: rel,
                kind: EntryKind::File,
                object: Some(object),
                size: plaintext.len() as u64,
                content_sha3_256_hex: hex::encode(sha3_256(&plaintext)),
            });
        } else {
            return Err(Hx4fsError::InvalidInput(format!(
                "unsupported path {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn persist_map(root: &Path, epoch: &EpochKek, map: &NameMap) -> Result<()> {
    let json = serde_json::to_vec(map)?;
    let cfg = file_config(epoch.key_epoch_id);
    let (_, sealed) = seal_bytes_with_epoch(epoch, MAP_OBJECT_PATH, &json, &cfg)?;
    atomic_write(&root.join(MAP_OBJECT_PATH), &sealed)
}

fn load_map(root: &Path, epoch: &EpochKek) -> Result<NameMap> {
    let sealed = fs::read(root.join(MAP_OBJECT_PATH))?;
    let (_, opened) = open_bytes_with_epoch(epoch, MAP_OBJECT_PATH, &sealed)?;
    let map: NameMap = serde_json::from_slice(opened.as_slice())?;
    for entry in &map.entries {
        normalize_rel_path(&entry.path)?;
    }
    Ok(map)
}

fn write_header(root: &Path, header: &FolderHeader) -> Result<()> {
    if header.magic != MAGIC {
        return Err(Hx4fsError::Tamper("folder header magic mismatch".into()));
    }
    let json = serde_json::to_vec_pretty(header)?;
    atomic_write(&root.join(HEADER_NAME), &json)
}

fn read_header(root: &Path) -> Result<FolderHeader> {
    let bytes = fs::read(root.join(HEADER_NAME))?;
    let header: FolderHeader = serde_json::from_slice(&bytes)?;
    if header.magic != MAGIC {
        return Err(Hx4fsError::Tamper("folder header magic mismatch".into()));
    }
    decode_epoch_id(&header.key_epoch_id_hex)?;
    if header.wraps.is_empty() {
        return Err(Hx4fsError::Tamper(
            "folder header has no recipient wraps".into(),
        ));
    }
    Ok(header)
}

fn decode_epoch_id(hex_id: &str) -> Result<[u8; 32]> {
    let bytes =
        hex::decode(hex_id).map_err(|_| Hx4fsError::Tamper("folder epoch id is not hex".into()))?;
    bytes
        .try_into()
        .map_err(|_| Hx4fsError::Tamper("folder epoch id must be 32 bytes".into()))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    fsync_path(path)?;
    if let Some(parent) = path.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

fn fsync_path(path: &Path) -> Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()?;
    Ok(())
}

fn fsync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn relative_unix(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| Hx4fsError::InvalidInput("path escaped input directory".into()))?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            _ => {
                return Err(Hx4fsError::InvalidInput(format!(
                    "unsupported path component in {}",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(Hx4fsError::InvalidInput("empty relative path".into()));
    }
    Ok(parts.join("/"))
}

fn normalize_rel_path(path: &str) -> Result<String> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return Err(Hx4fsError::InvalidInput(format!(
            "invalid relative path {path}"
        )));
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Hx4fsError::InvalidInput(format!(
                "invalid relative path {path}"
            )));
        }
        parts.push(part);
    }
    Ok(parts.join("/"))
}

/// Turn a stored name into a path on this system. Every part must be a plain
/// file name here: on Windows `C:x` would leave the output directory.
fn path_from_rel(path: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.split('/') {
        let mut components = Path::new(part).components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(_)), None) => out.push(part),
            _ => {
                return Err(Hx4fsError::InvalidInput(format!(
                    "{path} is not a valid file name on this system"
                )));
            }
        }
    }
    Ok(out)
}

/// Add any missing directories above `path`. Changes nothing on error.
fn ensure_parent_dirs(map: &mut NameMap, path: &str) -> Result<()> {
    if let Some(file) = map
        .entries
        .iter()
        .find(|e| e.kind == EntryKind::File && path.starts_with(&format!("{}/", e.path)))
    {
        return Err(Hx4fsError::InvalidInput(format!(
            "{} is not a directory",
            file.path
        )));
    }
    let mut current = String::new();
    let parts: Vec<&str> = path.split('/').collect();
    for part in &parts[..parts.len() - 1] {
        if current.is_empty() {
            current = (*part).to_string();
        } else {
            current = format!("{current}/{part}");
        }
        if !map.entries.iter().any(|e| e.path == current) {
            map.entries.push(MapEntry {
                path: current.clone(),
                kind: EntryKind::Dir,
                object: None,
                size: 0,
                content_sha3_256_hex: hex::encode([0u8; 32]),
            });
        }
    }
    Ok(())
}

fn upsert_file(map: &mut NameMap, path: &str, object: &str, plaintext: &[u8]) {
    if let Some(entry) = map.entries.iter_mut().find(|e| e.path == path) {
        entry.kind = EntryKind::File;
        entry.object = Some(object.to_string());
        entry.size = plaintext.len() as u64;
        entry.content_sha3_256_hex = hex::encode(sha3_256(plaintext));
        return;
    }
    map.entries.push(MapEntry {
        path: path.to_string(),
        kind: EntryKind::File,
        object: Some(object.to_string()),
        size: plaintext.len() as u64,
        content_sha3_256_hex: hex::encode(sha3_256(plaintext)),
    });
}

pub fn children_of(folder: &UnlockedFolder, dir: &str) -> Vec<(String, bool, u64)> {
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let mut seen = BTreeMap::new();
    for entry in &folder.map.entries {
        let rest = if prefix.is_empty() {
            entry.path.as_str()
        } else if let Some(stripped) = entry.path.strip_prefix(&prefix) {
            stripped
        } else {
            continue;
        };
        if rest.is_empty() || rest.contains('/') {
            continue;
        }
        seen.insert(rest.to_string(), (entry.kind == EntryKind::Dir, entry.size));
    }
    seen.into_iter()
        .map(|(name, (is_dir, size))| (name, is_dir, size))
        .collect()
}

pub fn entry_kind(folder: &UnlockedFolder, path: &str) -> Option<(bool, u64)> {
    if path.is_empty() {
        return Some((true, 0));
    }
    folder
        .map
        .entries
        .iter()
        .find(|e| e.path == path)
        .map(|e| (e.kind == EntryKind::Dir, e.size))
}
