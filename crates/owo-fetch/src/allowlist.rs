use crate::error::FetchError;

/// Maximum permitted URL length.
pub const MAX_URL_BYTES: usize = 2048;

/// Allowed HuggingFace model repository prefixes (pinned upstream model hosts only).
const ALLOWED_HF_PREFIXES: &[&str] = &[
    "/OwO-Workshop/",
    "/ggerganov/whisper.cpp/resolve/",
    "/argmaxinc/whisperkit-coreml/resolve/",
];

/// A strictly validated, allowlisted HTTPS download URL for Zone B2 `owo-fetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    raw: String,
    host: String,
    path: String,
}

impl ValidatedUrl {
    /// Parses and validates `raw` against Zone B2 HTTPS + allowlist rules.
    ///
    /// Rules enforced:
    /// - Scheme MUST be `https://` (no `http://`, `file://`, `ftp://`, etc.).
    /// - No whitespace, control characters, NUL bytes, fragments (`#`), or userinfo (`@`).
    /// - No explicit non-default port (`:port`) or IP literals / localhost.
    /// - No `..` or `\` path traversal segments (including percent-encoded `%2e`/`%2f`/`%5c`).
    /// - Host + path MUST match the OwO Line allowlist:
    ///   - `github.com/OwO-Workshop/*`
    ///   - `objects.githubusercontent.com/*`
    ///   - `release-assets.githubusercontent.com/*`
    ///   - `huggingface.co` under pinned model prefixes
    ///   - `cdn-lfs.hf.co/*` and `cdn-lfs-us-1.hf.co/*` (HuggingFace LFS redirect CDNs)
    pub fn parse(raw: &str) -> Result<Self, FetchError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() != raw.len() {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "URL is empty or has leading/trailing whitespace".into(),
            });
        }
        if raw.len() > MAX_URL_BYTES {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: format!("URL exceeds {MAX_URL_BYTES}-byte limit"),
            });
        }
        if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "URL contains whitespace, backslash, or non-ASCII/control characters"
                    .into(),
            });
        }
        if raw.contains('#') {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "URL fragments ('#') are not permitted".into(),
            });
        }

        let Some(after_scheme) = raw.strip_prefix("https://") else {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "only https:// URLs are permitted".into(),
            });
        };

        let Some(slash_idx) = after_scheme.find('/') else {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "URL must include a non-empty path".into(),
            });
        };
        let authority = &after_scheme[..slash_idx];
        let path_and_query = &after_scheme[slash_idx..];

        if authority.is_empty() {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "URL host is empty".into(),
            });
        }
        if authority.contains('@') {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "userinfo ('user@host') is forbidden".into(),
            });
        }
        if authority.contains(':') || authority.contains('[') || authority.contains(']') {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "explicit ports and IPv6 literals are forbidden".into(),
            });
        }

        let host = authority.to_ascii_lowercase();
        if host.ends_with('.') || host.contains("..") {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "malformed hostname".into(),
            });
        }

        let path = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(p, _)| p);

        if path_contains_traversal(path) {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: "URL path contains traversal segment".into(),
            });
        }

        let allowed = match host.as_str() {
            "github.com" => {
                path.starts_with("/OwO-Workshop/") && path.len() > "/OwO-Workshop/".len()
            }
            "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => {
                path.len() > 1
            }
            "huggingface.co" => ALLOWED_HF_PREFIXES
                .iter()
                .any(|prefix| path.starts_with(prefix) && path.len() > prefix.len()),
            "cdn-lfs.hf.co" | "cdn-lfs-us-1.hf.co" => path.len() > 1,
            _ => false,
        };

        if !allowed {
            return Err(FetchError::DisallowedUrl {
                url: raw.to_string(),
                reason: format!("host/path '{host}{path}' is not in the Zone B2 allowlist"),
            });
        }

        Ok(Self {
            raw: raw.to_string(),
            host,
            path: path.to_string(),
        })
    }

    /// Returns the validated raw URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the normalized lowercase hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the path component (without query string).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Extracts a safe leaf filename from the URL path (rejecting empty, `.`, `..`, or unsafe chars).
    pub fn leaf_filename(&self) -> Result<String, FetchError> {
        let leaf = self
            .path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .ok_or_else(|| FetchError::DisallowedUrl {
                url: self.raw.clone(),
                reason: "URL path has no safe filename".into(),
            })?;
        if !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(FetchError::DisallowedUrl {
                url: self.raw.clone(),
                reason: format!("URL leaf filename '{leaf}' contains disallowed characters"),
            });
        }
        Ok(leaf.to_string())
    }
}

fn path_contains_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return true;
    }
    path.split('/').any(|seg| seg == ".." || seg == ".")
}
