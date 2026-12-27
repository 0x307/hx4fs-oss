#![forbid(unsafe_code)]

//! Apache-2.0 Hx4FS folder tool. Seals a host directory into QOBJ objects.

pub mod directory;
pub mod error;
pub mod folder;
pub mod keys;
#[cfg(target_os = "linux")]
pub mod mount;

pub use directory::{DEFAULT_FILES_ORIGIN, DEFAULT_PURPOSE, fetch_recipient_key, load_grant};
pub use error::{Hx4fsError, Result};
pub use folder::{
    FolderLock, UnlockedFolder, acquire_mount_lock, open_dir, seal_dir, share_dir,
    share_dir_with_key, unlock_folder,
};
pub use folder::{children_of, entry_kind};
pub use keys::{
    check_fingerprint, generate_keypair, load_public_key, load_secret_key, public_key_fingerprint,
    write_keypair,
};
