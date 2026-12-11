//! Deterministic gzip-compressed Linux initramfs (SVR4 `newc` CPIO format) builder.

use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Args;
use flate2::Compression;
use flate2::GzBuilder;
use tempfile::NamedTempFile;

use crate::hash::sha256_file_with_size;

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

/// CLI arguments for `build-initrd`.
#[derive(Debug, Args)]
pub(crate) struct BuildInitrdArgs {
    /// Path to static Linux `guest-sandbox-guest-agent` ELF binary.
    #[arg(long)]
    pub(crate) agent: PathBuf,

    /// Destination path for `initrd.cpio.gz`.
    #[arg(long)]
    pub(crate) output: PathBuf,

    /// Optional path to static Linux `mke2fs` ELF binary.
    #[arg(long)]
    pub(crate) mke2fs: Option<PathBuf>,

    /// Optional path to write `<sha256>  <filename>` checksum.
    #[arg(long)]
    pub(crate) sha256_output: Option<PathBuf>,
}

fn read_elf_binary(path: &Path, label: &str) -> Result<Vec<u8>> {
    if !path.is_file() {
        bail!("error: {label} binary not found: {}", path.display());
    }
    let data = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    if data.len() < 4 || &data[..4] != b"\x7fELF" {
        let magic = &data[..data.len().min(4)];
        bail!(
            "error: {label} ({}) is not a Linux ELF binary (magic={magic:?}); cross-compile for Linux first",
            path.display()
        );
    }
    Ok(data)
}

fn push_pad4(buf: &mut Vec<u8>) {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), 0);
    }
}

fn cpio_newc_entry(ino: u32, mode: u32, nlink: u32, name: &str, data: &[u8]) -> Result<Vec<u8>> {
    let name_len = u32::try_from(name.len() + 1).context("CPIO entry name too long")?;
    let data_len = u32::try_from(data.len()).context("CPIO entry payload exceeds 4 GiB")?;

    let mut header = String::with_capacity(110);
    let _ = write!(
        header,
        "070701{ino:08x}{mode:08x}{:08x}{:08x}{nlink:08x}{:08x}{data_len:08x}{:08x}{:08x}{:08x}{:08x}{name_len:08x}{:08x}",
        0u32, // uid
        0u32, // gid
        0u32, // mtime = 0 for reproducibility
        0u32, // devmajor
        0u32, // devminor
        0u32, // rdevmajor
        0u32, // rdevminor
        0u32, // check
    );
    debug_assert_eq!(header.len(), 110);

    let mut entry = Vec::with_capacity(110 + name.len() + 1 + 3 + data.len() + 3);
    entry.extend_from_slice(header.as_bytes());
    entry.extend_from_slice(name.as_bytes());
    entry.push(0);
    push_pad4(&mut entry);
    entry.extend_from_slice(data);
    push_pad4(&mut entry);
    Ok(entry)
}

fn build_cpio_archive(agent_bytes: &[u8], mke2fs_bytes: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut entries: Vec<(&str, u32, u32, &[u8])> = vec![
        ("bin", S_IFDIR | 0o755, 2, b""),
        ("dev", S_IFDIR | 0o755, 2, b""),
        ("etc", S_IFDIR | 0o755, 2, b""),
        ("init", S_IFREG | 0o755, 1, agent_bytes),
        ("mnt", S_IFDIR | 0o755, 2, b""),
        ("mnt/layers", S_IFDIR | 0o755, 2, b""),
        ("mnt/rosetta", S_IFDIR | 0o755, 2, b""),
        ("mnt/target", S_IFDIR | 0o755, 2, b""),
        ("newroot", S_IFDIR | 0o755, 2, b""),
        ("proc", S_IFDIR | 0o755, 2, b""),
        ("run", S_IFDIR | 0o755, 2, b""),
        ("sys", S_IFDIR | 0o755, 2, b""),
        ("tmp", S_IFDIR | 0o1777, 2, b""),
    ];

    if let Some(mke2fs) = mke2fs_bytes {
        entries.push(("bin/mke2fs", S_IFREG | 0o755, 1, mke2fs));
        entries.push(("bin/mkfs.ext4", S_IFLNK | 0o777, 1, b"mke2fs"));
    }

    entries.sort_by_key(|item| item.0);

    let mut archive = Vec::new();
    for (idx, (path, mode, nlink, data)) in entries.into_iter().enumerate() {
        let ino = u32::try_from(idx + 1).context("too many CPIO entries")?;
        archive.extend_from_slice(&cpio_newc_entry(ino, mode, nlink, path, data)?);
    }
    archive.extend_from_slice(&cpio_newc_entry(0, 0, 1, "TRAILER!!!", b"")?);
    Ok(archive)
}

/// Runs the `build-initrd` subcommand.
pub(crate) fn run_build_initrd(args: &BuildInitrdArgs) -> Result<()> {
    let agent_bytes = read_elf_binary(&args.agent, "--agent")?;
    let mke2fs_bytes = match &args.mke2fs {
        Some(path) => Some(read_elf_binary(path, "--mke2fs")?),
        None => None,
    };

    let cpio_bytes = build_cpio_archive(&agent_bytes, mke2fs_bytes.as_deref())?;

    let out_dir = args
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".initrd-")
        .suffix(".cpio.gz")
        .tempfile_in(out_dir)
        .context("failed to create temporary initrd file")?;

    {
        let mut gz = GzBuilder::new()
            .mtime(0)
            .write(tmp.as_file_mut(), Compression::best());
        gz.write_all(&cpio_bytes)
            .context("failed to write gzip-compressed CPIO archive")?;
        gz.finish().context("failed to finalize gzip stream")?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o644))?;
    }

    persist_temp_file(tmp, &args.output)?;

    let (digest, size) = sha256_file_with_size(&args.output)?;
    if let Some(sha_out) = &args.sha256_output {
        if let Some(parent) = sha_out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let filename = args
            .output
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        fs::write(sha_out, format!("{digest}  {filename}\n"))
            .with_context(|| format!("failed to write {}", sha_out.display()))?;
    }

    let mke2fs_status = if mke2fs_bytes.is_some() {
        "included"
    } else {
        "omitted"
    };
    println!(
        "Built initrd: {} ({size} bytes, sha256={digest}, mke2fs={mke2fs_status})",
        args.output.display()
    );
    Ok(())
}

fn persist_temp_file(tmp: NamedTempFile, dest: &Path) -> Result<()> {
    tmp.persist(dest)
        .map_err(|err| err.error)
        .with_context(|| format!("failed to move initrd into place at {}", dest.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;
    use tempfile::TempDir;

    fn parse_cpio_names(bytes: &[u8]) -> Vec<String> {
        let mut names = Vec::new();
        let mut pos = 0usize;
        while pos + 110 <= bytes.len() {
            assert_eq!(&bytes[pos..pos + 6], b"070701");
            let filesize =
                usize::from_str_radix(std::str::from_utf8(&bytes[pos + 54..pos + 62]).unwrap(), 16)
                    .unwrap();
            let namesize = usize::from_str_radix(
                std::str::from_utf8(&bytes[pos + 94..pos + 102]).unwrap(),
                16,
            )
            .unwrap();
            let name_start = pos + 110;
            let name_end = name_start + namesize - 1;
            let name = std::str::from_utf8(&bytes[name_start..name_end])
                .unwrap()
                .to_string();
            pos = (name_start + namesize + 3) & !3;
            pos = (pos + filesize + 3) & !3;
            if name == "TRAILER!!!" {
                break;
            }
            names.push(name);
        }
        names
    }

    #[test]
    fn builds_deterministic_initrd_with_and_without_mke2fs() {
        let tmp = TempDir::new().expect("tempdir");
        let agent = tmp.path().join("agent");
        let mke2fs = tmp.path().join("mke2fs");
        fs::write(&agent, b"\x7fELFagent-payload").expect("write agent");
        fs::write(&mke2fs, b"\x7fELFmke2fs-payload").expect("write mke2fs");

        let out1 = tmp.path().join("initrd1.cpio.gz");
        let out2 = tmp.path().join("initrd2.cpio.gz");
        let sha1 = tmp.path().join("initrd1.cpio.gz.sha256");

        run_build_initrd(&BuildInitrdArgs {
            agent: agent.clone(),
            output: out1.clone(),
            mke2fs: Some(mke2fs.clone()),
            sha256_output: Some(sha1.clone()),
        })
        .expect("build 1");

        run_build_initrd(&BuildInitrdArgs {
            agent,
            output: out2.clone(),
            mke2fs: Some(mke2fs),
            sha256_output: None,
        })
        .expect("build 2");

        let b1 = fs::read(&out1).expect("read 1");
        let b2 = fs::read(&out2).expect("read 2");
        assert_eq!(b1, b2, "initrd output must be deterministic");

        let mut decoder = GzDecoder::new(&b1[..]);
        let mut cpio = Vec::new();
        decoder.read_to_end(&mut cpio).expect("gunzip");
        let names = parse_cpio_names(&cpio);
        assert_eq!(
            names,
            vec![
                "bin",
                "bin/mke2fs",
                "bin/mkfs.ext4",
                "dev",
                "etc",
                "init",
                "mnt",
                "mnt/layers",
                "mnt/rosetta",
                "mnt/target",
                "newroot",
                "proc",
                "run",
                "sys",
                "tmp"
            ]
        );

        let sha_contents = fs::read_to_string(&sha1).expect("read sha");
        assert!(sha_contents.ends_with("  initrd1.cpio.gz\n"));
    }

    #[test]
    fn rejects_non_elf_binary() {
        let tmp = TempDir::new().expect("tempdir");
        let bad = tmp.path().join("not-elf");
        fs::write(&bad, b"#!/bin/sh\n").expect("write bad");
        let err = run_build_initrd(&BuildInitrdArgs {
            agent: bad,
            output: tmp.path().join("out.cpio.gz"),
            mke2fs: None,
            sha256_output: None,
        })
        .expect_err("must reject non-ELF");
        assert!(err.to_string().contains("not a Linux ELF binary"));
    }
}
