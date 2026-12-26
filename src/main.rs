use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use hx4fs_oss::{
    DEFAULT_FILES_ORIGIN, DEFAULT_PURPOSE, Hx4fsError, check_fingerprint, fetch_recipient_key,
    generate_keypair, load_grant, load_public_key, open_dir, public_key_fingerprint, seal_dir,
    share_dir_with_key, write_keypair,
};

#[derive(Parser)]
#[command(
    name = "hx4fs-oss",
    about = "Seal, open, share, and mount an Hx4FS OSS folder"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate an ML-KEM-1024 recipient keypair
    Keygen {
        #[arg(long)]
        out_pk: PathBuf,
        #[arg(long)]
        out_sk: PathBuf,
    },
    /// Seal a host directory
    Seal {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        recipient_pk: PathBuf,
    },
    /// Open a sealed folder to a host directory
    Open {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        recipient_sk: PathBuf,
    },
    /// Wrap the folder key to another ML-KEM-1024 recipient
    Share(ShareArgs),
    /// Print the fingerprint of a public-key file
    Fingerprint {
        #[arg(long)]
        pk: PathBuf,
    },
    /// Mount a sealed folder through Linux FUSE
    Mount {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        mount: PathBuf,
        #[arg(long)]
        recipient_sk: PathBuf,
    },
    /// Unmount a previously mounted folder
    Umount {
        #[arg(long)]
        mount: PathBuf,
    },
    /// Print the man page
    Man {
        /// Emit roff for man(1)
        #[arg(long)]
        roff: bool,
    },
}

#[derive(Args)]
struct ShareArgs {
    #[arg(long = "in")]
    input: PathBuf,
    #[arg(long)]
    owner_sk: PathBuf,
    /// Local recipient public-key file. Optional when a directory lookup is used.
    #[arg(long)]
    recipient_pk: Option<PathBuf>,
    /// Directory key id on files.hx4.io
    #[arg(long)]
    recipient_key_id: Option<String>,
    /// Directory handle on files.hx4.io
    #[arg(long)]
    recipient_handle: Option<String>,
    /// Fingerprint the recipient gave you; required with a directory lookup
    #[arg(long)]
    recipient_fingerprint: Option<String>,
    /// File-session grant for directory lookup
    #[arg(long)]
    grant_file: Option<PathBuf>,
    /// Directory purpose for handle lookup
    #[arg(long, default_value = DEFAULT_PURPOSE)]
    purpose: String,
    /// Directory origin
    #[arg(long, default_value = DEFAULT_FILES_ORIGIN)]
    files_origin: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Keygen { out_pk, out_sk } => {
            let keypair = generate_keypair()?;
            write_keypair(&out_pk, &out_sk, &keypair)?;
        }
        Commands::Seal {
            input,
            out,
            recipient_pk,
        } => seal_dir(&input, &out, &recipient_pk)?,
        Commands::Open {
            input,
            out,
            recipient_sk,
        } => open_dir(&input, &out, &recipient_sk)?,
        Commands::Share(args) => share_cmd(&args)?,
        Commands::Fingerprint { pk } => {
            println!("{}", public_key_fingerprint(&load_public_key(&pk)?));
        }
        Commands::Mount {
            input,
            mount,
            recipient_sk,
        } => mount_cmd(&input, &mount, &recipient_sk)?,
        Commands::Umount { mount } => umount_cmd(&mount)?,
        Commands::Man { roff } => {
            if !roff {
                return Err(Hx4fsError::InvalidInput("man requires --roff".into()).into());
            }
            print_man_roff();
        }
    }
    Ok(())
}

fn print_man_roff() {
    print!(
        "\
.TH HX4FS-OSS 1
.SH NAME
hx4fs-oss \\- seal, open, share, and mount an Hx4FS OSS folder
.SH SYNOPSIS
.B hx4fs-oss
.I command
.RI [ options ]
.SH DESCRIPTION
hx4fs-oss seals a host directory into QOBJ objects.
It does not replace the host filesystem.
Private keys stay in local key files.
.SH COMMANDS
.TP
.B keygen --out-pk FILE --out-sk FILE
Generate an ML-KEM-1024 recipient keypair.
.TP
.B seal --in DIR --out DIR.qobjdir --recipient-pk FILE
Seal a host directory.
.TP
.B open --in DIR.qobjdir --out DIR --recipient-sk FILE
Open a sealed folder.
.TP
.B share --in DIR.qobjdir --owner-sk FILE --recipient-pk FILE
Wrap the folder key to another recipient.
.TP
.B share --in DIR.qobjdir --owner-sk FILE --recipient-key-id ID --recipient-fingerprint FP --grant-file FILE
Look up a recipient ML-KEM-1024 public key on files.hx4.io, check it against the fingerprint the recipient gave you, then wrap the folder key.
.TP
.B share --in DIR.qobjdir --owner-sk FILE --recipient-handle NAME --recipient-fingerprint FP --grant-file FILE
Look up a listed directory handle on files.hx4.io, check the fingerprint, then wrap the folder key.
.TP
.B fingerprint --pk FILE
Print the fingerprint of a public-key file, to give to someone who will share with you.
.TP
.B mount --in DIR.qobjdir --mount PATH --recipient-sk FILE
Mount a sealed folder on Linux through FUSE.
.TP
.B umount --mount PATH
Unmount a sealed folder.
.SH SEE ALSO
Host filesystems remain FAT, NTFS, or Linux.
"
    );
}

fn share_cmd(args: &ShareArgs) -> Result<(), Box<dyn std::error::Error>> {
    let named = args.recipient_key_id.is_some() as u8 + args.recipient_handle.is_some() as u8;
    match (&args.recipient_pk, named) {
        (Some(path), 0) => {
            let pk = load_public_key(path)?;
            if args.recipient_fingerprint.is_some() {
                check_fingerprint(&pk, args.recipient_fingerprint.as_deref())?;
            }
            share_dir_with_key(&args.input, &args.owner_sk, &pk)?;
        }
        (None, 1) => {
            let grant_file = args.grant_file.as_deref().ok_or_else(|| {
                Hx4fsError::InvalidInput("named directory lookup requires --grant-file".into())
            })?;
            let grant = load_grant(grant_file)?;
            let pk = fetch_recipient_key(
                &args.files_origin,
                &grant,
                args.recipient_key_id.as_deref(),
                args.recipient_handle.as_deref(),
                &args.purpose,
            )?;
            check_fingerprint(&pk, args.recipient_fingerprint.as_deref())?;
            share_dir_with_key(&args.input, &args.owner_sk, &pk)?;
        }
        _ => {
            return Err(Hx4fsError::InvalidInput(
                "share needs exactly one of --recipient-pk, --recipient-key-id, or --recipient-handle"
                    .into(),
            )
            .into());
        }
    }
    Ok(())
}

fn mount_cmd(
    input: &std::path::Path,
    mount: &std::path::Path,
    recipient_sk: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        hx4fs_oss::mount::mount_folder(input, mount, recipient_sk)?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (input, mount, recipient_sk);
        Err("Linux FUSE mount is required for this command".into())
    }
}

fn umount_cmd(mount: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        hx4fs_oss::mount::umount_folder(mount)?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount;
        Err("Linux FUSE umount is required for this command".into())
    }
}
