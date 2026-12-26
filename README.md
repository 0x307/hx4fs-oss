# hx4fs-oss

Apache-2.0 folder tool for sealing a host directory into QOBJ objects.

It does not replace FAT, NTFS, or Linux. Private keys stay in local key files.

Linux FUSE `mount` is part of the first user release. Windows WinFsp is later.

## Requirements

- Rust 1.89 or newer
- Linux mount: `fuse3` and `/dev/fuse`

## Build

```text
cargo build --release
```

## Commands

```text
hx4fs-oss keygen --out-pk owner.pk --out-sk owner.sk
hx4fs-oss seal   --in DIR --out DIR.qobjdir --recipient-pk owner.pk
hx4fs-oss open   --in DIR.qobjdir --out DIR --recipient-sk owner.sk
hx4fs-oss share  --in DIR.qobjdir --owner-sk owner.sk --recipient-pk other.pk
hx4fs-oss share  --in DIR.qobjdir --owner-sk owner.sk --recipient-key-id KEY --recipient-fingerprint FP --grant-file grant.txt
hx4fs-oss share  --in DIR.qobjdir --owner-sk owner.sk --recipient-handle NAME --recipient-fingerprint FP --grant-file grant.txt
hx4fs-oss fingerprint --pk owner.pk
hx4fs-oss mount  --in DIR.qobjdir --mount PATH --recipient-sk owner.sk
hx4fs-oss umount --mount PATH
hx4fs-oss man --roff
```

A drop without Linux FUSE `mount` is a developer drop, not the user release.

Share still works with a local recipient public-key file. Named lookup through live `https://files.hx4.io` is optional and needs a file-session grant.

A named lookup also needs `--recipient-fingerprint`. The recipient runs `hx4fs-oss fingerprint --pk FILE` and sends you the result over another channel, so a wrong key in the directory cannot receive your folder.

## License

Apache-2.0
