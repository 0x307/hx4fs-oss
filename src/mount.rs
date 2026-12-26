use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    LockOwner, MountOption, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, SetAttr, WriteFlags,
};

use crate::error::{Hx4fsError, Result};
use crate::folder::{
    FolderLock, UnlockedFolder, acquire_mount_lock, children_of, entry_kind, unlock_folder,
};

const TTL: Duration = Duration::from_secs(1);

struct InodeTable {
    next: u64,
    path_to_ino: HashMap<String, u64>,
    ino_to_path: HashMap<u64, String>,
}

impl InodeTable {
    fn new() -> Self {
        let mut table = Self {
            next: 2,
            path_to_ino: HashMap::new(),
            ino_to_path: HashMap::new(),
        };
        table.path_to_ino.insert(String::new(), INodeNo::ROOT.0);
        table.ino_to_path.insert(INodeNo::ROOT.0, String::new());
        table
    }

    fn ino_for(&mut self, path: &str) -> u64 {
        if let Some(ino) = self.path_to_ino.get(path) {
            return *ino;
        }
        let ino = self.next;
        self.next += 1;
        self.path_to_ino.insert(path.to_string(), ino);
        self.ino_to_path.insert(ino, path.to_string());
        ino
    }

    fn forget_path(&mut self, path: &str) {
        let doomed: Vec<String> = self
            .path_to_ino
            .keys()
            .filter(|candidate| *candidate == path || candidate.starts_with(&format!("{path}/")))
            .cloned()
            .collect();
        for candidate in doomed {
            if let Some(ino) = self.path_to_ino.remove(&candidate) {
                self.ino_to_path.remove(&ino);
            }
        }
    }

    fn rename_path(&mut self, from: &str, to: &str) {
        self.forget_path(to);
        let moving: Vec<(String, u64)> = self
            .path_to_ino
            .iter()
            .filter(|(candidate, _)| {
                *candidate == from || candidate.starts_with(&format!("{from}/"))
            })
            .map(|(candidate, ino)| (candidate.clone(), *ino))
            .collect();
        for (candidate, ino) in moving {
            self.path_to_ino.remove(&candidate);
            let renamed = if candidate == from {
                to.to_string()
            } else {
                format!("{to}{}", &candidate[from.len()..])
            };
            self.path_to_ino.insert(renamed.clone(), ino);
            self.ino_to_path.insert(ino, renamed);
        }
    }
}

struct Hx4fsMount {
    folder: Mutex<UnlockedFolder>,
    inodes: Mutex<InodeTable>,
    _lock: FolderLock,
}

impl Hx4fsMount {
    fn path_for(&self, ino: INodeNo) -> Option<String> {
        self.inodes.lock().ok()?.ino_to_path.get(&ino.0).cloned()
    }

    fn attr_for(&self, path: &str) -> Option<FileAttr> {
        let folder = self.folder.lock().ok()?;
        let (is_dir, size) = entry_kind(&folder, path)?;
        let ino = self.inodes.lock().ok()?.ino_for(path);
        Some(file_attr(ino, is_dir, size))
    }
}

impl Filesystem for Hx4fsMount {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let child = join_path(&parent_path, &name.to_string_lossy());
        match self.attr_for(&child) {
            Some(attr) => reply.entry(&TTL, &attr, Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(path) = self.path_for(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.attr_for(&path) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        match entry_kind(&folder, &path) {
            Some((true, _)) => reply.error(Errno::EISDIR),
            Some((false, _)) => reply.opened(FileHandle(0), FopenFlags::empty()),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        let mut entries = vec![
            (ino.0, FileType::Directory, ".".to_string()),
            (ino.0, FileType::Directory, "..".to_string()),
        ];
        for (name, is_dir, _) in children_of(&folder, &path) {
            let child = join_path(&path, &name);
            let child_ino = self
                .inodes
                .lock()
                .map(|mut table| table.ino_for(&child))
                .unwrap_or(0);
            entries.push((
                child_ino,
                if is_dir {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
                name,
            ));
        }
        for (i, entry) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(entry.0), (i + 1) as u64, entry.1, entry.2) {
                break;
            }
        }
        reply.ok();
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        let file_size = entry_kind(&folder, &path)
            .map(|(_, size)| size)
            .unwrap_or(0);
        if offset >= file_size {
            reply.data(&[]);
            return;
        }
        let end = (offset + u64::from(size)).min(file_size);
        match folder.read_range(&path, offset, end) {
            Ok(bytes) => reply.data(&bytes),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let mut folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        // A failed read must fail the write. Treating it as an empty file would
        // overwrite content that is still on disk.
        let Ok(mut current) = folder.read_file(&path) else {
            reply.error(Errno::EIO);
            return;
        };
        let start = offset as usize;
        if start > current.len() {
            current.resize(start, 0);
        }
        let end = start + data.len();
        if end > current.len() {
            current.resize(end, 0);
        }
        current[start..end].copy_from_slice(data);
        match folder.write_file(&path, &current) {
            Ok(()) => reply.written(data.len() as u32),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let child = join_path(&parent_path, &name.to_string_lossy());
        let mut folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        let size = match entry_kind(&folder, &child) {
            Some((true, _)) => {
                reply.error(Errno::EISDIR);
                return;
            }
            Some((false, size)) => {
                if flags.0 & libc::O_TRUNC != 0 {
                    if folder.write_file(&child, &[]).is_err() {
                        reply.error(Errno::EIO);
                        return;
                    }
                    0
                } else {
                    size
                }
            }
            None => {
                if folder.write_file(&child, &[]).is_err() {
                    reply.error(Errno::EIO);
                    return;
                }
                0
            }
        };
        drop(folder);
        let ino = self
            .inodes
            .lock()
            .map(|mut table| table.ino_for(&child))
            .unwrap_or(0);
        reply.created(
            &TTL,
            &file_attr(ino, false, size),
            Generation(0),
            FileHandle(0),
            FopenFlags::empty(),
        );
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let child = join_path(&parent_path, &name.to_string_lossy());
        let mut folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        if folder.mkdir(&child).is_err() {
            reply.error(Errno::EIO);
            return;
        }
        drop(folder);
        match self.attr_for(&child) {
            Some(attr) => reply.entry(&TTL, &attr, Generation(0)),
            None => reply.error(Errno::EIO),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let child = join_path(&parent_path, &name.to_string_lossy());
        let mut folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        match folder.rmdir(&child) {
            Ok(()) => {
                if let Ok(mut table) = self.inodes.lock() {
                    table.forget_path(&child);
                }
                reply.ok();
            }
            Err(_) => reply.error(Errno::ENOTEMPTY),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let child = join_path(&parent_path, &name.to_string_lossy());
        let mut folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        match folder.remove_file(&child) {
            Ok(()) => {
                if let Ok(mut table) = self.inodes.lock() {
                    table.forget_path(&child);
                }
                reply.ok();
            }
            Err(_) => reply.error(Errno::ENOENT),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<fuser::Owner>,
        reply: ReplyEmpty,
    ) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let Some(new_parent_path) = self.path_for(newparent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let from = join_path(&parent_path, &name.to_string_lossy());
        let to = join_path(&new_parent_path, &newname.to_string_lossy());
        let mut folder = match self.folder.lock() {
            Ok(folder) => folder,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        match folder.rename(&from, &to) {
            Ok(()) => {
                if let Ok(mut table) = self.inodes.lock() {
                    table.rename_path(&from, &to);
                }
                reply.ok();
            }
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if let Some(size) = changes.size {
            let mut folder = match self.folder.lock() {
                Ok(folder) => folder,
                Err(_) => {
                    reply.error(Errno::EIO);
                    return;
                }
            };
            let Ok(mut current) = folder.read_file(&path) else {
                reply.error(Errno::EIO);
                return;
            };
            current.resize(size as usize, 0);
            if folder.write_file(&path, &current).is_err() {
                reply.error(Errno::EIO);
                return;
            }
            drop(folder);
        }
        match self.attr_for(&path) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        match self.folder.lock() {
            Ok(folder) => match folder.flush() {
                Ok(()) => reply.ok(),
                Err(_) => reply.error(Errno::EIO),
            },
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.folder.lock() {
            Ok(folder) => match folder.flush() {
                Ok(()) => reply.ok(),
                Err(_) => reply.error(Errno::EIO),
            },
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.folder.lock() {
            Ok(folder) => match folder.flush() {
                Ok(()) => reply.ok(),
                Err(_) => reply.error(Errno::EIO),
            },
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn destroy(&self) {
        if let Ok(folder) = self.folder.lock()
            && let Err(err) = folder.flush()
        {
            eprintln!("hx4fs-oss unmount flush failed: {err}");
        }
    }
}

fn file_attr(ino: u64, is_dir: bool, size: u64) -> FileAttr {
    FileAttr {
        ino: INodeNo(ino),
        size,
        blocks: size.div_ceil(512),
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: if is_dir {
            FileType::Directory
        } else {
            FileType::RegularFile
        },
        perm: if is_dir { 0o755 } else { 0o644 },
        nlink: if is_dir { 2 } else { 1 },
        uid: current_id("Uid:"),
        gid: current_id("Gid:"),
        rdev: 0,
        blksize: 512,
        flags: 0,
    }
}

fn current_id(label: &str) -> u32 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(label)
            && let Some(value) = rest.split_whitespace().next()
        {
            return value.parse().unwrap_or(0);
        }
    }
    0
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

pub fn mount_folder(sealed: &Path, mountpoint: &Path, recipient_sk: &Path) -> Result<()> {
    let lock = acquire_mount_lock(sealed)?;
    let folder = unlock_folder(sealed, recipient_sk)?;
    let fs = Hx4fsMount {
        folder: Mutex::new(folder),
        inodes: Mutex::new(InodeTable::new()),
        _lock: lock,
    };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("hx4fs-oss".into()),
        MountOption::DefaultPermissions,
    ];
    fuser::mount(fs, mountpoint, &config).map_err(Hx4fsError::Io)
}

pub fn umount_folder(mountpoint: &Path) -> Result<()> {
    let status = std::process::Command::new("fusermount3")
        .arg("-u")
        .arg(mountpoint)
        .status()
        .or_else(|_| {
            std::process::Command::new("fusermount")
                .arg("-u")
                .arg(mountpoint)
                .status()
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(Hx4fsError::InvalidInput(format!(
            "unmount failed for {}",
            mountpoint.display()
        )))
    }
}
