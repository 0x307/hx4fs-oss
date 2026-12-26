# hx4fs-oss

Apache-2.0 folder tool for sealing a host directory into QOBJ objects.

It does not replace FAT, NTFS, or Linux. It does not link `axion-slate`. Private keys stay in local key files.

Linux FUSE `mount` is part of the first user release. Windows WinFsp is later.

## Requirements

- Rust 1.89 or newer
- Linux mount: `fuse3` and `/dev/fuse`

`pqc-qobj` 0.2.5 is pinned from `https://github.com/0x307/pqc-qobj` at `3a52f9f7159ad22b52f004c6c0be12318b65387a` until that version is on crates.io.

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
hx4fs-oss mount  --in DIR.qobjdir --mount PATH --recipient-sk owner.sk
hx4fs-oss umount --mount PATH
hx4fs-oss man --roff
```

A drop without Linux FUSE `mount` is a developer drop, not the user release.

## License

Apache-2.0
