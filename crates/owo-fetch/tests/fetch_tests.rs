use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_fetch::{
    DigestSpec, EntitlementPolicy, FetchError, FetchRequest, FetchSource,
    GITHUB_ACTIONS_OIDC_ISSUER, ValidatedUrl, lint_entitlements_plist, parse_codesign_team_id,
    parse_sha256sums, run_fetch, sha256_hex, verify_codesign, verify_entitlements,
    verify_slsa_bundle_str, verify_slsa_bundle_str_with_repo,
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
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: None,
    })?;

    assert_eq!(report.mode, "air-gap-file");
    assert_eq!(report.verification.sha256, expected_sha);
    assert!(report.verification.archive_checked);
    assert!(report.verification.archive_entry_count >= 1);
    assert_eq!(report.verification.team_id_verified, None);
    assert_eq!(report.verification.slsa_verified, None);
    assert_eq!(report.verification.entitlements_verified, None);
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
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: None,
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
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: None,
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
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: None,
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
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: None,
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
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: None,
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

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_valid_sigstore_bundle(
    work_dir: &Path,
    subject_name: &str,
    subject_sha256: &str,
    predicate_type: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    build_sigstore_bundle_with_cert_ext(
        work_dir,
        subject_name,
        subject_sha256,
        predicate_type,
        Some(
            "https://github.com/OwO-Workshop/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        Some("https://github.com/OwO-Workshop/owo-control"),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_sigstore_bundle_with_cert_ext(
    work_dir: &Path,
    subject_name: &str,
    subject_sha256: &str,
    predicate_type: &str,
    san_uri: Option<&str>,
    oidc_issuer: Option<&str>,
    source_repo_uri: Option<&str>,
    use_v1_issuer_oid: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let key_path = work_dir.join(format!("ec-key-{seq}.pem"));
    let ext_path = work_dir.join(format!("cert-ext-{seq}.cnf"));
    let cert_der_path = work_dir.join(format!("cert-{seq}.der"));
    let pae_path = work_dir.join(format!("pae-{seq}.bin"));
    let sig_path = work_dir.join(format!("pae-{seq}.sig"));

    let gen_key = Command::new("/usr/bin/openssl")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
        ])
        .arg(&key_path)
        .status()?;
    assert!(gen_key.success(), "openssl ecparam failed");

    let mut ext_lines = vec![
        "[req]".to_string(),
        "distinguished_name = dn".to_string(),
        "x509_extensions = v3_ext".to_string(),
        "prompt = no".to_string(),
        "[dn]".to_string(),
        "CN = owo-test-slsa".to_string(),
        "[v3_ext]".to_string(),
        "basicConstraints = CA:FALSE".to_string(),
    ];
    if let Some(uri) = san_uri {
        ext_lines.push(format!("subjectAltName = URI:{uri}"));
    }
    if let Some(issuer) = oidc_issuer {
        if use_v1_issuer_oid {
            ext_lines.push(format!("1.3.6.1.4.1.57264.1.1 = ASN1:UTF8String:{issuer}"));
        } else {
            ext_lines.push(format!("1.3.6.1.4.1.57264.1.8 = ASN1:UTF8String:{issuer}"));
        }
    }
    if let Some(repo_uri) = source_repo_uri {
        ext_lines.push(format!(
            "1.3.6.1.4.1.57264.1.12 = ASN1:UTF8String:{repo_uri}"
        ));
    }
    fs::write(&ext_path, ext_lines.join("\n"))?;

    let gen_cert = Command::new("/usr/bin/openssl")
        .args(["req", "-new", "-x509", "-key"])
        .arg(&key_path)
        .arg("-config")
        .arg(&ext_path)
        .args(["-outform", "DER", "-out"])
        .arg(&cert_der_path)
        .args(["-days", "1"])
        .status()?;
    assert!(gen_cert.success(), "openssl req x509 failed");

    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": subject_name,
                "digest": {
                    "sha256": subject_sha256
                }
            }
        ],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1"
            }
        }
    });
    let payload_type = "application/vnd.in-toto+json";
    let payload_bytes = statement.to_string().into_bytes();
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut pae = Vec::with_capacity(header.len() + payload_bytes.len());
    pae.extend_from_slice(header.as_bytes());
    pae.extend_from_slice(&payload_bytes);
    fs::write(&pae_path, &pae)?;

    let sign = Command::new("/usr/bin/openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(&key_path)
        .arg("-out")
        .arg(&sig_path)
        .arg(&pae_path)
        .status()?;
    assert!(sign.success(), "openssl dgst -sign failed");

    let cert_der = fs::read(&cert_der_path)?;
    let sig_bytes = fs::read(&sig_path)?;
    let bundle = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {
                "rawBytes": encode_base64(&cert_der)
            },
            "tlogEntries": [
                {
                    "logIndex": "123456",
                    "logId": {
                        "keyId": encode_base64(b"rekor-log-key-id")
                    },
                    "inclusionPromise": {
                        "signedEntryTimestamp": encode_base64(b"rekor-set-signature")
                    }
                }
            ]
        },
        "dsseEnvelope": {
            "payloadType": payload_type,
            "payload": encode_base64(&payload_bytes),
            "signatures": [
                {
                    "sig": encode_base64(&sig_bytes)
                }
            ]
        }
    });
    Ok(bundle.to_string())
}

#[test]
fn codesign_team_id_pinning_rejects_adhoc_and_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    let dev_id_output = "Executable=/Applications/OwO.app/Contents/MacOS/OwO\n\
        Identifier=dev.constdecimalserrno.owo\n\
        Authority=Developer ID Application: OwO Workshop (AB12CD34EF)\n\
        TeamIdentifier=AB12CD34EF\n";
    assert_eq!(parse_codesign_team_id(dev_id_output)?, "AB12CD34EF");

    let adhoc_output = "Executable=/tmp/sample\n\
        Signature=adhoc\n\
        TeamIdentifier=AB12CD34EF\n";
    assert!(matches!(
        parse_codesign_team_id(adhoc_output),
        Err(FetchError::TeamIdMismatch { .. })
    ));

    let not_set_output = "Executable=/bin/ls\nTeamIdentifier=not set\n";
    assert!(matches!(
        parse_codesign_team_id(not_set_output),
        Err(FetchError::TeamIdMismatch { .. })
    ));

    let missing_output = "Executable=/bin/ls\nIdentifier=com.apple.ls\n";
    assert!(matches!(
        parse_codesign_team_id(missing_output),
        Err(FetchError::TeamIdMismatch { .. })
    ));

    // Non-Developer-ID authority (e.g. Apple Development) fails closed even with valid Team ID.
    let dev_cert_output = "Executable=/tmp/sample\n\
        Authority=Apple Development: dev@example.com (AB12CD34EF)\n\
        TeamIdentifier=AB12CD34EF\n";
    assert!(matches!(
        parse_codesign_team_id(dev_cert_output),
        Err(FetchError::TeamIdMismatch { .. })
    ));

    // Duplicate TeamIdentifier lines fail closed.
    let dup_output = "Authority=Developer ID Application: OwO Workshop (AB12CD34EF)\n\
        TeamIdentifier=AB12CD34EF\n\
        TeamIdentifier=ZX98YW76VU\n";
    assert!(matches!(
        parse_codesign_team_id(dup_output),
        Err(FetchError::TeamIdMismatch { .. })
    ));

    // Real ad-hoc signed binary on macOS: passes without Team ID pin, fails closed with pin.
    let root = test_temp_dir("codesign-teamid")?;
    let bin_copy = root.join("ls-adhoc");
    fs::copy("/bin/ls", &bin_copy)?;
    let status = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&bin_copy)
        .status()?;
    assert!(status.success(), "codesign ad-hoc signing failed");

    assert!(verify_codesign(&bin_copy, None).is_ok());
    let err = verify_codesign(&bin_copy, Some("AB12CD34EF"));
    assert!(matches!(err, Err(FetchError::TeamIdMismatch { .. })));

    let malformed_err = verify_codesign(&bin_copy, Some("bad!"));
    assert!(matches!(
        malformed_err,
        Err(FetchError::TeamIdMismatch { .. })
    ));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn entitlements_lint_enforces_zone_b1_zero_network_and_zone_b2_exception()
-> Result<(), Box<dyn std::error::Error>> {
    // Empty entitlements pass Zone B1 zero-network, but fail Zone B2 (requires app-sandbox).
    assert!(lint_entitlements_plist("", EntitlementPolicy::ZoneB1ZeroNetwork).is_ok());
    assert!(matches!(
        lint_entitlements_plist("", EntitlementPolicy::ZoneB2Fetcher),
        Err(FetchError::ForbiddenEntitlement { .. })
    ));

    let sandbox_only = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
</dict></plist>"#;
    assert!(lint_entitlements_plist(sandbox_only, EntitlementPolicy::ZoneB1ZeroNetwork).is_ok());

    let net_client_false = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.network.client</key><false/>
</dict></plist>"#;
    assert!(
        lint_entitlements_plist(net_client_false, EntitlementPolicy::ZoneB1ZeroNetwork).is_ok()
    );

    let net_client_true = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
    <key>com.apple.security.network.client</key><true/>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(net_client_true, EntitlementPolicy::ZoneB1ZeroNetwork),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement == "com.apple.security.network.client"
    ));
    assert!(lint_entitlements_plist(net_client_true, EntitlementPolicy::ZoneB2Fetcher).is_ok());

    let net_server_true = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.network.server</key><true/>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(net_server_true, EntitlementPolicy::ZoneB1ZeroNetwork),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement == "com.apple.security.network.server"
    ));
    assert!(matches!(
        lint_entitlements_plist(net_server_true, EntitlementPolicy::ZoneB2Fetcher),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement == "com.apple.security.network.server"
    ));

    let tcc_audio = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
    <key>com.apple.security.device.audio-input</key><true/>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(tcc_audio, EntitlementPolicy::ZoneB2Fetcher),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement == "com.apple.security.device.audio-input"
    ));

    // Unlisted entitlement (allowlist enforcement) is rejected under Zone B2.
    let unlisted_b2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
    <key>com.apple.security.personal-information.addressbook</key><true/>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(unlisted_b2, EntitlementPolicy::ZoneB2Fetcher),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement == "com.apple.security.personal-information.addressbook"
    ));

    // Comment-smuggling inside string values cannot hide a forbidden key from plutil.
    let smuggled = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.example.a</key><string>&lt;!--</string>
    <key>com.apple.security.network.client</key><true/>
    <key>com.example.b</key><string>--&gt;</string>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(smuggled, EntitlementPolicy::ZoneB1ZeroNetwork),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement == "com.apple.security.network.client"
    ));

    let commented_out = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <!-- <key>com.apple.security.network.client</key><true/> -->
    <key>com.apple.security.app-sandbox</key><true/>
</dict></plist>"#;
    assert!(lint_entitlements_plist(commented_out, EntitlementPolicy::ZoneB1ZeroNetwork).is_ok());

    // Malformed XML fails closed.
    assert!(
        lint_entitlements_plist("<not-a-plist>", EntitlementPolicy::ZoneB1ZeroNetwork).is_err()
    );

    // Repo's own Zone B2 entitlements/owo-fetch.plist: rejected as Zone B1, accepted as Zone B2.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve repo root")?;
    let b2_plist_path = repo_root.join("entitlements/owo-fetch.plist");
    let b2_plist = fs::read_to_string(&b2_plist_path)?;
    assert!(lint_entitlements_plist(&b2_plist, EntitlementPolicy::ZoneB1ZeroNetwork).is_err());
    assert!(lint_entitlements_plist(&b2_plist, EntitlementPolicy::ZoneB2Fetcher).is_ok());

    // End-to-end codesign entitlements extraction on an ad-hoc signed binary.
    let root = test_temp_dir("entitlements-bin")?;
    let bin_copy = root.join("ls-with-net");
    fs::copy("/bin/ls", &bin_copy)?;
    let status = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&b2_plist_path)
        .arg(&bin_copy)
        .status()?;
    assert!(status.success(), "codesign with entitlements failed");

    assert!(matches!(
        verify_entitlements(&bin_copy, EntitlementPolicy::ZoneB1ZeroNetwork),
        Err(FetchError::ForbiddenEntitlement { .. })
    ));
    assert!(verify_entitlements(&bin_copy, EntitlementPolicy::ZoneB2Fetcher).is_ok());

    // End-to-end run_fetch reports entitlements_verified == Some(true).
    let bin_sha = sha256_hex(&fs::read(&bin_copy)?);
    let report = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(bin_copy),
        digest: DigestSpec::Hex(bin_sha),
        output_path: None,
        stage_root: Some(root.join("stage")),
        verify_codesign: true,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: Some(EntitlementPolicy::ZoneB2Fetcher),
    })?;
    assert_eq!(report.verification.codesign_verified, Some(true));
    assert_eq!(report.verification.entitlements_verified, Some(true));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn entitlements_lint_enforces_zone_b1_p2p_scoped_allowlist()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        EntitlementPolicy::parse("zone-b1-p2p")?,
        EntitlementPolicy::ZoneB1ScopedP2p
    );
    assert_eq!(EntitlementPolicy::ZoneB1ScopedP2p.as_str(), "zone-b1-p2p");
    assert!(EntitlementPolicy::parse("zone-b3").is_err());

    // Empty plist fails closed (app-sandbox is mandatory).
    assert!(matches!(
        lint_entitlements_plist("", EntitlementPolicy::ZoneB1ScopedP2p),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, ref policy })
            if entitlement.contains("com.apple.security.app-sandbox") && policy == "zone-b1-p2p"
    ));

    // Missing app-sandbox fails closed even when only network entitlements are present.
    let missing_sandbox = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.network.client</key><true/>
    <key>com.apple.security.network.server</key><true/>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(missing_sandbox, EntitlementPolicy::ZoneB1ScopedP2p),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement.contains("com.apple.security.app-sandbox")
    ));

    // Explicitly false app-sandbox fails closed.
    let sandbox_false = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><false/>
    <key>com.apple.security.network.client</key><true/>
    <key>com.apple.security.network.server</key><true/>
</dict></plist>"#;
    assert!(matches!(
        lint_entitlements_plist(sandbox_false, EntitlementPolicy::ZoneB1ScopedP2p),
        Err(FetchError::ForbiddenEntitlement { ref entitlement, .. })
            if entitlement.contains("com.apple.security.app-sandbox")
    ));

    // Minimal sandbox-only and full scoped P2P allowlist both pass.
    let sandbox_only = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
</dict></plist>"#;
    assert!(lint_entitlements_plist(sandbox_only, EntitlementPolicy::ZoneB1ScopedP2p).is_ok());

    let p2p_valid = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
    <key>com.apple.security.network.client</key><true/>
    <key>com.apple.security.network.server</key><true/>
</dict></plist>"#;
    assert!(lint_entitlements_plist(p2p_valid, EntitlementPolicy::ZoneB1ScopedP2p).is_ok());
    // Must remain rejected under Zone B1 zero-network and Zone B2 fetcher.
    assert!(lint_entitlements_plist(p2p_valid, EntitlementPolicy::ZoneB1ZeroNetwork).is_err());
    assert!(lint_entitlements_plist(p2p_valid, EntitlementPolicy::ZoneB2Fetcher).is_err());

    // Explicitly false unlisted entitlement is not enabled and passes.
    let p2p_false_tcc = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
    <key>com.apple.security.network.client</key><true/>
    <key>com.apple.security.network.server</key><true/>
    <key>com.apple.security.device.audio-input</key><false/>
</dict></plist>"#;
    assert!(lint_entitlements_plist(p2p_false_tcc, EntitlementPolicy::ZoneB1ScopedP2p).is_ok());

    // Any enabled TCC or dangerous entitlement outside the 3-key allowlist fails closed.
    for forbidden_key in [
        "com.apple.security.device.audio-input",
        "com.apple.security.device.camera",
        "com.apple.security.automation.apple-events",
        "com.apple.security.files.user-selected.read-write",
        "com.apple.security.cs.allow-jit",
        "com.apple.security.personal-information.addressbook",
    ] {
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>com.apple.security.app-sandbox</key><true/>
    <key>com.apple.security.network.client</key><true/>
    <key>com.apple.security.network.server</key><true/>
    <key>{forbidden_key}</key><true/>
</dict></plist>"#
        );
        assert!(
            matches!(
                lint_entitlements_plist(&plist, EntitlementPolicy::ZoneB1ScopedP2p),
                Err(FetchError::ForbiddenEntitlement { ref entitlement, ref policy })
                    if entitlement == forbidden_key && policy == "zone-b1-p2p"
            ),
            "expected {forbidden_key} to be rejected under zone-b1-p2p"
        );
    }

    // Malformed XML fails closed.
    assert!(lint_entitlements_plist("<not-a-plist>", EntitlementPolicy::ZoneB1ScopedP2p).is_err());

    // End-to-end codesign extraction + run_fetch with zone-b1-p2p policy.
    let root = test_temp_dir("entitlements-p2p-bin")?;
    let p2p_plist_path = root.join("owo-roomd.plist");
    fs::write(&p2p_plist_path, p2p_valid)?;
    let bin_copy = root.join("ls-with-p2p");
    fs::copy("/bin/ls", &bin_copy)?;
    let status = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&p2p_plist_path)
        .arg(&bin_copy)
        .status()?;
    assert!(status.success(), "codesign with p2p entitlements failed");

    assert!(verify_entitlements(&bin_copy, EntitlementPolicy::ZoneB1ScopedP2p).is_ok());
    assert!(matches!(
        verify_entitlements(&bin_copy, EntitlementPolicy::ZoneB1ZeroNetwork),
        Err(FetchError::ForbiddenEntitlement { .. })
    ));
    assert!(matches!(
        verify_entitlements(&bin_copy, EntitlementPolicy::ZoneB2Fetcher),
        Err(FetchError::ForbiddenEntitlement { .. })
    ));

    let bin_sha = sha256_hex(&fs::read(&bin_copy)?);
    let report = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(bin_copy),
        digest: DigestSpec::Hex(bin_sha),
        output_path: None,
        stage_root: Some(root.join("stage")),
        verify_codesign: true,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: None,
        entitlement_policy: Some(EntitlementPolicy::ZoneB1ScopedP2p),
    })?;
    assert_eq!(report.verification.codesign_verified, Some(true));
    assert_eq!(report.verification.entitlements_verified, Some(true));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn slsa_sigstore_bundle_verifies_valid_and_rejects_failure_modes()
-> Result<(), Box<dyn std::error::Error>> {
    let root = test_temp_dir("slsa-e2e")?;
    let payload = b"verified release artifact bytes\n";
    let expected_sha = sha256_hex(payload);
    let valid_bundle = build_valid_sigstore_bundle(
        &root,
        "owo-0.1.0.bin",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
    )?;

    assert!(verify_slsa_bundle_str(&valid_bundle, &expected_sha).is_ok());

    // 1. Forged/tampered DSSE signature fails cryptographic verification.
    let mut forged_sig: serde_json::Value = serde_json::from_str(&valid_bundle)?;
    if let Some(dsse) = forged_sig
        .get_mut("dsseEnvelope")
        .and_then(serde_json::Value::as_object_mut)
    {
        dsse.insert(
            "signatures".into(),
            serde_json::json!([{"sig": encode_base64(b"forged-signature-bytes")}]),
        );
    }
    assert!(matches!(
        verify_slsa_bundle_str(&forged_sig.to_string(), &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 2. Subject SHA-256 mismatch fails closed.
    assert!(matches!(
        verify_slsa_bundle_str(&valid_bundle, &"0".repeat(64)),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 3. Wrong mediaType fails closed.
    let bad_media = valid_bundle.replace(
        "application/vnd.dev.sigstore.bundle.v0.3+json",
        "application/json",
    );
    assert!(matches!(
        verify_slsa_bundle_str(&bad_media, &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 4. Missing tlogEntries fails closed.
    let mut no_tlog: serde_json::Value = serde_json::from_str(&valid_bundle)?;
    if let Some(vm) = no_tlog
        .get_mut("verificationMaterial")
        .and_then(serde_json::Value::as_object_mut)
    {
        vm.insert("tlogEntries".into(), serde_json::json!([]));
    }
    assert!(matches!(
        verify_slsa_bundle_str(&no_tlog.to_string(), &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 5. Empty DSSE signatures fails closed.
    let mut no_sig: serde_json::Value = serde_json::from_str(&valid_bundle)?;
    if let Some(dsse) = no_sig
        .get_mut("dsseEnvelope")
        .and_then(serde_json::Value::as_object_mut)
    {
        dsse.insert("signatures".into(), serde_json::json!([]));
    }
    assert!(matches!(
        verify_slsa_bundle_str(&no_sig.to_string(), &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 6. Non-SLSA predicateType (even validly signed) fails closed.
    let non_slsa_bundle = build_valid_sigstore_bundle(
        &root,
        "owo-0.1.0.bin",
        &expected_sha,
        "https://example.com/not-slsa/v1",
    )?;
    assert!(matches!(
        verify_slsa_bundle_str(&non_slsa_bundle, &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 7. End-to-end air-gap fetch with valid bundle, missing bundle, and symlinked bundle.
    let artifact = root.join("owo-0.1.0.bin");
    fs::write(&artifact, payload)?;
    let bundle_path = root.join("owo-0.1.0.bin.sigstore.json");
    fs::write(&bundle_path, &valid_bundle)?;

    let report = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(artifact.clone()),
        digest: DigestSpec::Hex(expected_sha.clone()),
        output_path: None,
        stage_root: Some(root.join("stage")),
        verify_codesign: false,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: Some(bundle_path.clone()),
        slsa_repo: Some("OwO-Workshop/owo-control".into()),
        entitlement_policy: None,
    })?;
    assert_eq!(report.verification.slsa_verified, Some(true));

    // Missing bundle fails closed.
    let missing_err = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(artifact.clone()),
        digest: DigestSpec::Hex(expected_sha.clone()),
        output_path: None,
        stage_root: Some(root.join("stage2")),
        verify_codesign: false,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: Some(root.join("does-not-exist.sigstore.json")),
        slsa_repo: Some("OwO-Workshop/owo-control".into()),
        entitlement_policy: None,
    });
    assert!(missing_err.is_err());

    // Symlinked bundle fails closed with SymlinkRefused.
    let sym_bundle = root.join("symlink.sigstore.json");
    symlink(&bundle_path, &sym_bundle)?;
    let sym_err = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(artifact),
        digest: DigestSpec::Hex(expected_sha),
        output_path: None,
        stage_root: Some(root.join("stage3")),
        verify_codesign: false,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: Some(sym_bundle),
        slsa_repo: Some("OwO-Workshop/owo-control".into()),
        entitlement_policy: None,
    });
    assert!(matches!(sym_err, Err(FetchError::SymlinkRefused(_))));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn slsa_sigstore_bundle_pins_fulcio_oidc_issuer_and_repo_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let root = test_temp_dir("slsa-identity")?;
    let payload = b"release tarball payload\n";
    let expected_sha = sha256_hex(payload);

    // 1. Valid Fulcio v2 issuer + OwO-Workshop/owo-control SAN URI passes.
    let valid_v2 = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        Some("https://github.com/OwO-Workshop/owo-control"),
        false,
    )?;
    assert!(
        verify_slsa_bundle_str_with_repo(&valid_v2, &expected_sha, Some("owo-control")).is_ok()
    );

    // 2. Valid Fulcio v1 issuer OID (1.3.6.1.4.1.57264.1.1) also passes.
    let valid_v1 = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        None,
        true,
    )?;
    assert!(
        verify_slsa_bundle_str_with_repo(&valid_v1, &expected_sha, Some("owo-control")).is_ok()
    );

    // 2b. Reusable OwO-Workshop/.github workflow SAN with sourceRepositoryURI proving owo-control passes.
    let valid_reusable = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/.github/.github/workflows/attest-and-verify-release.yml@refs/heads/main",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        Some("https://github.com/OwO-Workshop/owo-control"),
        false,
    )?;
    assert!(
        verify_slsa_bundle_str_with_repo(&valid_reusable, &expected_sha, Some("owo-control"))
            .is_ok()
    );

    // 3. Wrong OIDC issuer fails closed.
    let wrong_issuer = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some("https://accounts.google.com"),
        Some("https://github.com/OwO-Workshop/owo-control"),
        false,
    )?;
    assert!(matches!(
        verify_slsa_bundle_str_with_repo(&wrong_issuer, &expected_sha, Some("owo-control")),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 4. Missing Fulcio OIDC issuer extension fails closed.
    let missing_issuer = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        None,
        Some("https://github.com/OwO-Workshop/owo-control"),
        false,
    )?;
    assert!(matches!(
        verify_slsa_bundle_str(&missing_issuer, &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 5. Wrong GitHub org fails closed even under default policy.
    let wrong_org = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/evil-org/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        Some("https://github.com/evil-org/owo-control"),
        false,
    )?;
    assert!(matches!(
        verify_slsa_bundle_str(&wrong_org, &expected_sha),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 6. Different OwO-Workshop repo fails closed when pinned to owo-control.
    let other_owo_repo = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/owo-speak/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        Some("https://github.com/OwO-Workshop/owo-speak"),
        false,
    )?;
    assert!(matches!(
        verify_slsa_bundle_str_with_repo(&other_owo_repo, &expected_sha, Some("owo-control")),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 7. Conflicting Fulcio sourceRepositoryURI extension fails closed.
    let conflicting_repo_ext = build_sigstore_bundle_with_cert_ext(
        &root,
        "owo-0.1.0-aarch64-apple-darwin.tar.gz",
        &expected_sha,
        "https://slsa.dev/provenance/v1",
        Some(
            "https://github.com/OwO-Workshop/owo-control/.github/workflows/release.yml@refs/tags/v0.1.0",
        ),
        Some(GITHUB_ACTIONS_OIDC_ISSUER),
        Some("https://github.com/OwO-Workshop/owo-speak"),
        false,
    )?;
    assert!(matches!(
        verify_slsa_bundle_str_with_repo(&conflicting_repo_ext, &expected_sha, Some("owo-control")),
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 7b. Specifying slsa_repo without slsa_bundle fails closed.
    let artifact = root.join("owo-0.1.0-aarch64-apple-darwin.bin");
    fs::write(&artifact, payload)?;
    let repo_without_bundle = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(artifact.clone()),
        digest: DigestSpec::Hex(expected_sha.clone()),
        output_path: None,
        stage_root: Some(root.join("stage-no-bundle")),
        verify_codesign: false,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: None,
        slsa_repo: Some("owo-control".into()),
        entitlement_policy: None,
    });
    assert!(matches!(
        repo_without_bundle,
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    // 8. End-to-end air-gap run_fetch rejects wrong repo identity and tampered artifact.
    let other_bundle = root.join("other-repo.sigstore.json");
    fs::write(&other_bundle, &other_owo_repo)?;
    let wrong_repo_err = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(artifact.clone()),
        digest: DigestSpec::Hex(expected_sha.clone()),
        output_path: None,
        stage_root: Some(root.join("stage-wrong-repo")),
        verify_codesign: false,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: Some(other_bundle),
        slsa_repo: Some("owo-control".into()),
        entitlement_policy: None,
    });
    assert!(matches!(
        wrong_repo_err,
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    let valid_bundle = root.join("valid.sigstore.json");
    fs::write(&valid_bundle, &valid_v2)?;
    let tampered = root.join("tampered.bin");
    fs::write(&tampered, b"tampered bytes\n")?;
    let tampered_sha = sha256_hex(b"tampered bytes\n");
    let tampered_err = run_fetch(&FetchRequest {
        source: FetchSource::FromFile(tampered),
        digest: DigestSpec::Hex(tampered_sha),
        output_path: None,
        stage_root: Some(root.join("stage-tampered")),
        verify_codesign: false,
        expected_team_id: None,
        verify_stapler: false,
        slsa_bundle: Some(valid_bundle),
        slsa_repo: Some("OwO-Workshop/owo-control".into()),
        entitlement_policy: None,
    });
    assert!(matches!(
        tampered_err,
        Err(FetchError::SlsaVerificationFailed(_))
    ));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn check_release_validates_repo_slug_and_parses_tag_urls() {
    assert_eq!(
        owo_fetch::validate_owo_repo_name("owo-control").ok(),
        Some("owo-control".to_string())
    );
    assert_eq!(
        owo_fetch::validate_owo_repo_name("OwO-Workshop/owo-mux").ok(),
        Some("owo-mux".to_string())
    );
    assert!(owo_fetch::validate_owo_repo_name("../evil").is_err());
    assert!(owo_fetch::validate_owo_repo_name("other-org/owo-control").is_err());
    assert!(owo_fetch::validate_owo_repo_name("").is_err());

    assert_eq!(
        owo_fetch::parse_release_tag_from_url(
            "https://github.com/OwO-Workshop/owo-control/releases/tag/v0.2.1",
            "owo-control"
        ),
        Some("v0.2.1".to_string())
    );
    assert_eq!(
        owo_fetch::parse_release_tag_from_url(
            "https://github.com/OwO-Workshop/owo-control/releases",
            "owo-control"
        ),
        None
    );
    assert_eq!(
        owo_fetch::parse_release_tag_from_url(
            "https://github.com/OwO-Workshop/owo-speak/releases/tag/v0.2.1",
            "owo-control"
        ),
        None
    );
    assert_eq!(
        owo_fetch::parse_release_tag_from_url(
            "https://evil.example/OwO-Workshop/owo-control/releases/tag/v0.2.1",
            "owo-control"
        ),
        None
    );
}
