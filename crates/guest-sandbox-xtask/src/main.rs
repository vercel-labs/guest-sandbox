//! Workspace maintenance, release packaging, compliance, and verification CLI (`cargo xtask`).

mod ci_helpers;
mod hash;
mod initrd;
mod notices;
mod runtime_source;
mod sync_scb;
mod vz_runner_test;
mod xml;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "guest-sandbox-xtask",
    about = "Workspace automation, compliance notice generation, initrd packaging, and CI verification tasks."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate `THIRD_PARTY_NOTICES.txt` from locked Cargo metadata and cached crate sources.
    GenerateThirdPartyNotices(notices::GenerateNoticesArgs),

    /// Generate Firecracker's `THIRD_PARTY_NOTICES.txt` from upstream notices and `Cargo.lock`.
    GenerateFirecrackerNotices(notices::GenerateFirecrackerNoticesArgs),

    /// Build a deterministic gzip-compressed Linux initramfs (SVR4 `newc` CPIO format).
    BuildInitrd(initrd::BuildInitrdArgs),

    /// Collect Complete Corresponding Source (AL2023 SRPMs + Node.js) for `runtime-node24`.
    CollectRuntimeSource(runtime_source::CollectRuntimeSourceArgs),

    /// Merge arm64 and `x86_64` corresponding source archives into one multi-arch bundle.
    MergeRuntimeSources(runtime_source::MergeRuntimeSourcesArgs),

    /// Print `[package].version` from a `Cargo.toml` manifest.
    CrateVersion(ci_helpers::CrateVersionArgs),

    /// Validate an extracted uncompressed `vmlinux` kernel image header.
    VerifyKernel(ci_helpers::VerifyKernelArgs),

    /// Validate an ext4 filesystem superblock magic (`0xEF53` at `0x438`).
    VerifyExt4(ci_helpers::VerifyExt4Args),

    /// Print a sorted JSON array of `{file, sha256, size}` entries for a directory.
    HashDirFiles(ci_helpers::HashDirFilesArgs),

    /// Verify remote OCI manifest layer digests against a local `SHA256SUMS` file.
    VerifyOciManifestChecksums(ci_helpers::VerifyOciManifestChecksumsArgs),

    /// Materialize Apple Developer ID signing and notarization files from environment secrets.
    PrepareAppleSigning(ci_helpers::PrepareAppleSigningArgs),

    /// Validate `guest-sandbox-vz --version-json` from stdin and print `protocol_version`.
    VerifyVzVersion(ci_helpers::VerifyVzVersionArgs),

    /// Run automated protocol and live `Virtualization.framework` tests against `guest-sandbox-vz`.
    TestVzRunner(vz_runner_test::TestVzRunnerArgs),

    /// Synchronize or verify pinned SCB v0.1 schemas and conformance fixtures (`scb-conformance.lock.json`).
    SyncScb(sync_scb::SyncScbArgs),
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::GenerateThirdPartyNotices(args) => notices::run_generate_notices(&args),
        Commands::GenerateFirecrackerNotices(args) => {
            notices::run_generate_firecracker_notices(&args)
        }
        Commands::BuildInitrd(args) => initrd::run_build_initrd(&args),
        Commands::CollectRuntimeSource(args) => runtime_source::run_collect_runtime_source(&args),
        Commands::MergeRuntimeSources(args) => runtime_source::run_merge_runtime_sources(&args),
        Commands::CrateVersion(args) => ci_helpers::run_crate_version(&args),
        Commands::VerifyKernel(args) => ci_helpers::run_verify_kernel(&args),
        Commands::VerifyExt4(args) => ci_helpers::run_verify_ext4(&args),
        Commands::HashDirFiles(args) => ci_helpers::run_hash_dir_files(&args),
        Commands::VerifyOciManifestChecksums(args) => {
            ci_helpers::run_verify_oci_manifest_checksums(&args)
        }
        Commands::PrepareAppleSigning(args) => ci_helpers::run_prepare_apple_signing(&args),
        Commands::VerifyVzVersion(args) => ci_helpers::run_verify_vz_version(&args),
        Commands::TestVzRunner(args) => vz_runner_test::run_test_vz_runner(&args),
        Commands::SyncScb(args) => sync_scb::run_sync_scb(&args),
    }
}
