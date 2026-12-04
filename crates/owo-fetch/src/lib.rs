//! Zone B2 isolated zero-TCC artifact fetcher and Zone B3 offline air-gap verifier for
//! **The OwO Line** (`OwO-Workshop/owo-control`).

pub mod allowlist;
pub mod error;
pub mod fetch;
pub mod sha256;
pub mod staging;
pub mod verify;

pub use allowlist::ValidatedUrl;
pub use error::FetchError;
pub use fetch::{DigestSpec, FetchReport, FetchRequest, FetchSource, run_fetch};
pub use sha256::{
    Sha256, constant_time_eq, normalize_sha256_hex, sha256_file_nofollow, sha256_hex,
};
pub use staging::{StagingDir, default_stage_root};
pub use verify::{
    VerificationReport, inspect_tar_archive_safety, inspect_zip_archive_safety,
    lookup_sha256sum_in_file, parse_sha256sums, verify_artifact, verify_codesign, verify_sha256,
    verify_stapler,
};
