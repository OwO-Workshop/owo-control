use std::path::PathBuf;
use std::process::ExitCode;

use owo_fetch::{
    DigestSpec, EntitlementPolicy, FetchRequest, FetchSource, ValidatedUrl, check_latest_release,
    run_fetch,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("owo-fetch: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> &'static str {
    "owo-fetch — Zone B2 isolated zero-TCC downloader & Zone B3 air-gap verifier\n\n\
Usage:\n\
  owo-fetch --from-file <path> (--sha256 <hex> | --sha256sums <file>) [--out <path>] [--stage-dir <dir>] [--verify-codesign] [--team-id <id>] [--verify-stapler] [--slsa-bundle <path>] [--slsa-repo <repo>] [--entitlements-policy <zone-b1|zone-b1-p2p|zone-b2>] [--json]\n\
  owo-fetch --url <https-url>  (--sha256 <hex> | --sha256sums <file>) [--out <path>] [--stage-dir <dir>] [--verify-codesign] [--team-id <id>] [--verify-stapler] [--slsa-bundle <path>] [--slsa-repo <repo>] [--entitlements-policy <zone-b1|zone-b1-p2p|zone-b2>] [--json]\n\
  owo-fetch check-release <component> [--json]\n\
  owo-fetch verify-url <https-url>\n\
  owo-fetch --version | --help\n"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(first) = args.first().map(String::as_str) else {
        print!("{}", usage());
        return Ok(());
    };

    match first {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            return Ok(());
        }
        "-V" | "--version" => {
            println!("owo-fetch {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "verify-url" => {
            let raw = args
                .get(1)
                .ok_or_else(|| "usage: owo-fetch verify-url <https-url>".to_string())?;
            let validated = ValidatedUrl::parse(raw).map_err(|e| e.to_string())?;
            println!("OK: {} (host={})", validated.as_str(), validated.host());
            return Ok(());
        }
        "check-release" => {
            let repo = args
                .get(1)
                .ok_or_else(|| "usage: owo-fetch check-release <component> [--json]".to_string())?;
            let as_json = args[2..].iter().any(|a| a == "--json");
            let report = check_latest_release(repo).map_err(|e| e.to_string())?;
            if as_json {
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "{}: latest={} ({})",
                    report.repo,
                    report.latest_tag.as_deref().unwrap_or("none"),
                    report.release_url
                );
            }
            return Ok(());
        }
        _ => {}
    }

    let mut from_file: Option<PathBuf> = None;
    let mut url: Option<String> = None;
    let mut sha256: Option<String> = None;
    let mut sha256sums: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut stage_root: Option<PathBuf> = None;
    let mut verify_codesign = false;
    let mut expected_team_id: Option<String> = None;
    let mut verify_stapler = false;
    let mut slsa_bundle: Option<PathBuf> = None;
    let mut slsa_repo: Option<String> = None;
    let mut entitlement_policy: Option<EntitlementPolicy> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--from-file" => {
                i += 1;
                from_file = Some(PathBuf::from(
                    args.get(i).ok_or("--from-file requires a path")?,
                ));
            }
            "--url" => {
                i += 1;
                url = Some(args.get(i).ok_or("--url requires an https:// URL")?.clone());
            }
            "--sha256" => {
                i += 1;
                sha256 = Some(
                    args.get(i)
                        .ok_or("--sha256 requires a 64-hex digest")?
                        .clone(),
                );
            }
            "--sha256sums" => {
                i += 1;
                sha256sums = Some(PathBuf::from(
                    args.get(i).ok_or("--sha256sums requires a file path")?,
                ));
            }
            "--out" => {
                i += 1;
                output_path = Some(PathBuf::from(args.get(i).ok_or("--out requires a path")?));
            }
            "--stage-dir" => {
                i += 1;
                stage_root = Some(PathBuf::from(
                    args.get(i).ok_or("--stage-dir requires a directory path")?,
                ));
            }
            "--verify-codesign" => verify_codesign = true,
            "--team-id" => {
                i += 1;
                expected_team_id = Some(
                    args.get(i)
                        .ok_or("--team-id requires a 10-char Apple Developer ID Team ID")?
                        .clone(),
                );
                verify_codesign = true;
            }
            "--verify-stapler" => verify_stapler = true,
            "--slsa-bundle" => {
                i += 1;
                slsa_bundle = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--slsa-bundle requires a .sigstore.json path")?,
                ));
            }
            "--slsa-repo" => {
                i += 1;
                slsa_repo = Some(
                    args.get(i)
                        .ok_or("--slsa-repo requires a repo name (e.g. OwO-Workshop/owo-control)")?
                        .clone(),
                );
            }
            "--entitlements-policy" => {
                i += 1;
                let raw = args.get(i).ok_or(
                    "--entitlements-policy requires 'zone-b1', 'zone-b1-p2p', or 'zone-b2'",
                )?;
                entitlement_policy =
                    Some(EntitlementPolicy::parse(raw).map_err(|e| e.to_string())?);
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown argument '{other}'\n\n{}", usage())),
        }
        i += 1;
    }

    let source = match (from_file, url) {
        (Some(p), None) => FetchSource::FromFile(p),
        (None, Some(u)) => FetchSource::HttpsUrl(u),
        (Some(_), Some(_)) => {
            return Err("specify exactly one of --from-file or --url (not both)".into());
        }
        (None, None) => {
            return Err(format!("missing --from-file or --url\n\n{}", usage()));
        }
    };

    let digest = match (sha256, sha256sums) {
        (Some(hex), None) => DigestSpec::Hex(hex),
        (None, Some(p)) => DigestSpec::Sha256SumsFile(p),
        (Some(_), Some(_)) => {
            return Err("specify exactly one of --sha256 or --sha256sums".into());
        }
        (None, None) => {
            return Err(
                "missing pinned digest: supply --sha256 <hex> or --sha256sums <file>".into(),
            );
        }
    };

    if slsa_repo.is_some() && slsa_bundle.is_none() {
        return Err("--slsa-repo requires --slsa-bundle <path>".into());
    }

    let report = run_fetch(&FetchRequest {
        source,
        digest,
        output_path,
        stage_root,
        verify_codesign,
        expected_team_id,
        verify_stapler,
        slsa_bundle,
        slsa_repo,
        entitlement_policy,
    })
    .map_err(|e| e.to_string())?;

    if as_json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!(
            "verified [{}] -> {} (sha256={}, bytes={}, archive_checked={})",
            report.mode,
            report.output_path.display(),
            report.verification.sha256,
            report.verification.bytes,
            report.verification.archive_checked
        );
    }
    Ok(())
}
