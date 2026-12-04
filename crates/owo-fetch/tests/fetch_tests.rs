use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_fetch::{
    DigestSpec, FetchError, FetchRequest, FetchSource, ValidatedUrl, parse_sha256sums, run_fetch,
    sha256_hex,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_temp_dir(name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/test-tmp"));
    fs::create_dir_all(&base)?;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!(
        "owo-fetch-test-{name}-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn create_tar_gz(
    archive_path: &Path,
    work_dir: &Path,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("/usr/bin/tar")
        .arg("-czf")
        .arg(archive_path)
        .arg("-C")
        .arg(work_dir)
        .args(args)
        .status()?;
    assert!(status.success(), "tar failed creating test archive");
    Ok(())
}

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let big = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&big),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn allowlist_accepts_only_pinned_https_hosts_and_rejects_abuse() {
    // Allowed URLs
    assert!(
        ValidatedUrl::parse(
            "https://github.com/OwO-Workshop/owo-control/releases/download/v0.1.0/owo-0.1.0.tar.gz"
        )
        .is_ok()
    );
    assert!(ValidatedUrl::parse(
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345/owo.dmg"
    )
    .is_ok());
    assert!(ValidatedUrl::parse(
        "https://release-assets.githubusercontent.com/github-production-release-asset/42/pkg.owo-pkg"
    )
    .is_ok());
    assert!(
        ValidatedUrl::parse(
            "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.en.bin"
        )
        .is_ok()
    );
    assert!(ValidatedUrl::parse("https://cdn-lfs.hf.co/repos/ab/cd/model.bin").is_ok());

    // Disallowed URLs
    let bad_urls = [
        "http://github.com/OwO-Workshop/owo-control/releases/download/v0.1.0/owo.tar.gz",
        "file:///etc/passwd",
        "ftp://github.com/OwO-Workshop/file.tar.gz",
        "https://github.com/other-org/owo-control/releases/download/v0.1.0/owo.tar.gz",
        "https://evil.example.com/OwO-Workshop/owo.tar.gz",
        "https://github.com/OwO-Workshop/../other-org/owo.tar.gz",
        "https://github.com/OwO-Workshop/%2e%2e/other-org/owo.tar.gz",
        "https://user:pass@github.com/OwO-Workshop/owo-control/file.tar.gz",
        "https://github.com:443/OwO-Workshop/owo-control/file.tar.gz",
        "https://127.0.0.1/OwO-Workshop/file.tar.gz",
        "https://huggingface.co/random-user/unpinned/resolve/main/model.bin",
        "https://github.com/OwO-Workshop/owo-control/file.tar.gz#frag",
        "https://github.com/OwO-Workshop/owo-control/file.tar.gz\n",
    ];
    for u in bad_urls {
        assert!(
            ValidatedUrl::parse(u).is_err(),
            "expected disallowed URL to be rejected: {u}"
        );
    }
}

#[test]
fn parse_sha256sums_validates_entries_and_rejects_traversal() {
    let valid_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let text =
        format!("# comment\n{valid_hash}  owo-0.1.0.owo-pkg\n{valid_hash} *OwOControl.dmg\n");
    let parsed = parse_sha256sums(&text);
    assert!(parsed.is_ok());
    if let Ok(map) = parsed {
        assert_eq!(
            map.get("owo-0.1.0.owo-pkg").map(String::as_str),
            Some(valid_hash)
        );
        assert_eq!(
            map.get("OwOControl.dmg").map(String::as_str),
            Some(valid_hash)
        );
    }

    let traversal = format!("{valid_hash}  ../evil.owo-pkg\n");
    assert!(parse_sha256sums(&traversal).is_err());

    let bad_len = "deadbeef  owo.owo-pkg\n";
    assert!(parse_sha256sums(bad_len).is_err());
}

#[test]
fn air_gap_from_file_verifies_safe_owo_pkg_and_commits_0600()
-> Result<(), Box<dyn std::error::Error>> {
    let root = test_temp_dir("airgap-ok")?;
    let payload_dir = root.join("payload");
    fs::create_dir_all(payload_dir.join("bin"))?;
    fs::write(payload_dir.join("bin/hello.txt"), b"owo offline payload\n")?;

    let pkg_path = root.join("sample.owo-pkg");
    create_tar_gz(&pkg_path, &payload_dir, &["bin/hello.txt"])?;

    let pkg_bytes = fs::read(&pkg_path)?;
    let expected_sha = sha256_hex(&pkg_bytes);
    let sums_path = root.join("SHA256SUMS.txt");
    fs::write(&sums_path, format!("{expected_sha}  sample.owo-pkg\n"))?;

    let stage_root = root.join("stage");
    let out_dir = root.join("out");
    fs::create_dir_all(&out_dir)?;
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700))?;
    let out_path = out_dir.join("verified.owo-pkg");

    let report = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(pkg_path),
        digest: DigestSpec::Sha256SumsFile(sums_path),
        output_path: Some(out_path.clone()),
        stage_root: Some(stage_root),
        verify_codesign: false,
        verify_stapler: false,
    })?;

    assert_eq!(report.mode, "air-gap-file");
    assert_eq!(report.verification.sha256, expected_sha);
    assert!(report.verification.archive_checked);
    assert!(report.verification.archive_entry_count >= 1);
    let out_mode = fs::symlink_metadata(&out_path)?.permissions().mode() & 0o777;
    assert_eq!(out_mode, 0o600);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn air_gap_rejects_checksum_mismatch_symlinks_and_unsafe_tar_entries()
-> Result<(), Box<dyn std::error::Error>> {
    let root = test_temp_dir("airgap-reject")?;
    let stage_root = root.join("stage");
    let out_dir = root.join("out");
    fs::create_dir_all(&out_dir)?;
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700))?;

    // 1. Checksum mismatch fails closed and does not create output.
    let raw_file = root.join("artifact.bin");
    fs::write(&raw_file, b"legit bytes")?;
    let bad_out = out_dir.join("should-not-exist.bin");
    let err = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(raw_file.clone()),
        digest: DigestSpec::Hex("0".repeat(64)),
        output_path: Some(bad_out.clone()),
        stage_root: Some(stage_root.clone()),
        verify_codesign: false,
        verify_stapler: false,
    });
    assert!(matches!(err, Err(FetchError::ChecksumMismatch { .. })));
    assert!(!bad_out.exists());

    // 2. Symlink input path is refused.
    let link_path = root.join("link.bin");
    symlink(&raw_file, &link_path)?;
    let err_link = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(link_path),
        digest: DigestSpec::Hex(sha256_hex(b"legit bytes")),
        output_path: None,
        stage_root: Some(stage_root.clone()),
        verify_codesign: false,
        verify_stapler: false,
    });
    assert!(matches!(err_link, Err(FetchError::SymlinkRefused(_))));

    // 3. Tar archive containing a symlink entry is rejected.
    let sym_work = root.join("sym-work");
    fs::create_dir_all(&sym_work)?;
    symlink("/etc/passwd", sym_work.join("evil-link"))?;
    let sym_pkg = root.join("evil-sym.owo-pkg");
    create_tar_gz(&sym_pkg, &sym_work, &["evil-link"])?;
    let sym_sha = sha256_hex(&fs::read(&sym_pkg)?);
    let err_sym = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(sym_pkg),
        digest: DigestSpec::Hex(sym_sha),
        output_path: None,
        stage_root: Some(stage_root.clone()),
        verify_codesign: false,
        verify_stapler: false,
    });
    assert!(matches!(err_sym, Err(FetchError::UnsafeArchive { .. })));

    // 4. Tar archive containing a `..` traversal entry is rejected.
    let trav_parent = root.join("trav");
    let trav_sub = trav_parent.join("sub");
    fs::create_dir_all(&trav_sub)?;
    fs::write(trav_parent.join("escape.txt"), b"escape")?;
    let trav_pkg = root.join("evil-trav.tar.gz");
    create_tar_gz(&trav_pkg, &trav_sub, &["../escape.txt"])?;
    let trav_sha = sha256_hex(&fs::read(&trav_pkg)?);
    let err_trav = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(trav_pkg),
        digest: DigestSpec::Hex(trav_sha),
        output_path: None,
        stage_root: Some(stage_root),
        verify_codesign: false,
        verify_stapler: false,
    });
    assert!(matches!(err_trav, Err(FetchError::UnsafeArchive { .. })));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn https_fetch_rejects_disallowed_url_before_network() -> Result<(), Box<dyn std::error::Error>> {
    let root = test_temp_dir("https-disallow")?;
    let err = run_fetch(&FetchRequest {
        source: FetchSource::HttpsUrl("https://evil.example.com/payload.tar.gz".into()),
        digest: DigestSpec::Hex("0".repeat(64)),
        output_path: None,
        stage_root: Some(root.join("stage")),
        verify_codesign: false,
        verify_stapler: false,
    });
    assert!(matches!(err, Err(FetchError::DisallowedUrl { .. })));
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn entitlements_templates_enforce_zone_b1_and_b2_separation()
-> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve repo root")?;

    let b2 = fs::read_to_string(repo_root.join("entitlements/owo-fetch.plist"))?;
    assert!(b2.contains("com.apple.security.app-sandbox"));
    assert!(b2.contains("com.apple.security.network.client"));
    assert!(!b2.contains("com.apple.security.network.server"));
    assert!(!b2.contains("audio-input"));
    assert!(!b2.contains("files.user-selected"));

    // Standalone SwiftUI OwO Control.app and entitlements/owo-control.plist are retired.
    assert!(!repo_root.join("entitlements/owo-control.plist").exists());
    assert!(!repo_root.join("app-macos").exists());
    Ok(())
}
