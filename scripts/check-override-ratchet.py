#!/usr/bin/env python3
"""Enforce non-increasing structural de-bloat ratchet ceilings for owo-control.

Checks:
1. max_file_loc: maximum LOC of any production file under crates/*/src/**/*.rs or crates/*/assets/**/*.js
2. max_rust_src_file_loc: maximum LOC of any crates/*/src/**/*.rs file
3. max_prod_unsafe: total production `unsafe` tokens across crates/*/src/**/*.rs (excluding #[cfg(test)] tails)
4. unsafe_file_allowlist: closed set of crates/*/src/**/*.rs files permitted to contain production `unsafe`
5. max_silent_drops: production silent-drop sites (reload/audit/permissions/write/IPC `let _ =` and empty JS `catch`)
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CEILING_PATH = ROOT / "scripts" / "override-ceiling.json"

UNSAFE_TOKEN_RE = re.compile(r"\bunsafe\b")
RUST_SILENT_DROP_RE = re.compile(
    r"\blet\s+_\s*=\s*(?:"
    r"self\.lkg\.reload\b"
    r"|self\.config_store\.reload\b"
    r"|self\.ability_cache\.write_product\b"
    r"|append_audit_jsonl\b"
    r"|(?:fs::|f\.)set_permissions\b"
    r"|f\.write_all\b"
    r"|self\.handle_mux_tool\b"
    r"|read_frame_bytes\b"
    r"|(?:owo_config::)?register_manifest_schemas\b"
    r")"
)
JS_EMPTY_CATCH_RE = re.compile(
    r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\}"
)


def strip_rust_line_comment(line: str) -> str:
    # Remove // line comments outside string literals (simple state machine).
    in_str = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i]
        i += 1
    return line


def iter_prod_rust_files(root: pathlib.Path) -> list[pathlib.Path]:
    crates_dir = root / "crates"
    result: list[pathlib.Path] = []
    if not crates_dir.is_dir():
        return result
    for crate in sorted(crates_dir.iterdir()):
        src_dir = crate / "src"
        if not src_dir.is_dir():
            continue
        for p in sorted(src_dir.rglob("*.rs")):
            if p.is_file():
                result.append(p)
    return result


def iter_asset_js_files(root: pathlib.Path) -> list[pathlib.Path]:
    crates_dir = root / "crates"
    result: list[pathlib.Path] = []
    if not crates_dir.is_dir():
        return result
    for crate in sorted(crates_dir.iterdir()):
        assets_dir = crate / "assets"
        if not assets_dir.is_dir():
            continue
        for p in sorted(assets_dir.rglob("*.js")):
            if p.is_file():
                result.append(p)
    return result


def measure_repo(root: pathlib.Path) -> dict:
    max_file_loc = 0
    max_file_path = ""
    max_rust_src_file_loc = 0
    max_rust_src_file_path = ""
    prod_unsafe = 0
    unsafe_files: list[str] = []
    silent_drops: list[str] = []

    for rs_path in iter_prod_rust_files(root):
        rel = rs_path.relative_to(root).as_posix()
        lines = rs_path.read_text(encoding="utf-8").splitlines()
        loc = len(lines)
        if loc > max_file_loc:
            max_file_loc = loc
            max_file_path = rel
        if loc > max_rust_src_file_loc:
            max_rust_src_file_loc = loc
            max_rust_src_file_path = rel

        in_cfg_test = False
        file_unsafe = 0
        for idx, raw_line in enumerate(lines, 1):
            stripped = raw_line.strip()
            if stripped.startswith("#[cfg(test)]"):
                in_cfg_test = True
            if in_cfg_test:
                continue
            code = strip_rust_line_comment(raw_line)
            file_unsafe += len(UNSAFE_TOKEN_RE.findall(code))
            if RUST_SILENT_DROP_RE.search(code):
                silent_drops.append(f"{rel}:{idx}: {stripped}")

        if file_unsafe > 0:
            prod_unsafe += file_unsafe
            unsafe_files.append(rel)

    for js_path in iter_asset_js_files(root):
        rel = js_path.relative_to(root).as_posix()
        text = js_path.read_text(encoding="utf-8")
        loc = len(text.splitlines())
        if loc > max_file_loc:
            max_file_loc = loc
            max_file_path = rel
        for match in JS_EMPTY_CATCH_RE.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            silent_drops.append(f"{rel}:{line_no}: empty JS catch block")

    return {
        "max_file_loc": max_file_loc,
        "max_file_path": max_file_path,
        "max_rust_src_file_loc": max_rust_src_file_loc,
        "max_rust_src_file_path": max_rust_src_file_path,
        "prod_unsafe": prod_unsafe,
        "unsafe_files": sorted(unsafe_files),
        "silent_drops": len(silent_drops),
        "silent_drop_sites": silent_drops,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ceiling",
        type=pathlib.Path,
        default=CEILING_PATH,
        help="Path to override-ceiling.json",
    )
    parser.add_argument(
        "--print-metrics",
        action="store_true",
        help="Print measured metrics as JSON and exit 0",
    )
    args = parser.parse_args()

    metrics = measure_repo(ROOT)
    if args.print_metrics:
        print(json.dumps(metrics, indent=2))
        return 0

    if not args.ceiling.is_file():
        print(f"ERROR: missing ceiling file: {args.ceiling}", file=sys.stderr)
        return 1

    ceiling = json.loads(args.ceiling.read_text(encoding="utf-8"))
    failures: list[str] = []
    hints: list[str] = []

    checks = [
        ("max_file_loc", metrics["max_file_loc"], ceiling["max_file_loc"], metrics["max_file_path"]),
        (
            "max_rust_src_file_loc",
            metrics["max_rust_src_file_loc"],
            ceiling["max_rust_src_file_loc"],
            metrics["max_rust_src_file_path"],
        ),
        ("max_prod_unsafe", metrics["prod_unsafe"], ceiling["max_prod_unsafe"], "crates/*/src/**/*.rs"),
        ("max_silent_drops", metrics["silent_drops"], ceiling["max_silent_drops"], "silent-drop scan"),
    ]

    for name, actual, limit, detail in checks:
        if actual > limit:
            failures.append(f"{name}: measured {actual} exceeds ceiling {limit} ({detail})")
        elif actual < limit:
            hints.append(f"{name}: measured {actual} < ceiling {limit} — ratchet down in scripts/override-ceiling.json")

    allowlist = set(ceiling.get("unsafe_file_allowlist", []))
    actual_unsafe_files = set(metrics["unsafe_files"])
    unexpected_unsafe = sorted(actual_unsafe_files - allowlist)
    if unexpected_unsafe:
        failures.append(
            "unsafe_file_allowlist: new production unsafe file(s) require an accepted ADR: "
            + ", ".join(unexpected_unsafe)
        )
    removable_unsafe = sorted(allowlist - actual_unsafe_files)
    if removable_unsafe:
        hints.append(
            "unsafe_file_allowlist: remove clean file(s) from allowlist: " + ", ".join(removable_unsafe)
        )

    if failures:
        print("ERROR: Structural override ratchet FAILED:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        if metrics["silent_drops"] > ceiling["max_silent_drops"]:
            print("  Silent drop sites:", file=sys.stderr)
            for site in metrics["silent_drop_sites"]:
                print(f"    * {site}", file=sys.stderr)
        return 1

    print(
        "OK: Structural override ratchet passed "
        f"(max_file_loc={metrics['max_file_loc']}/{ceiling['max_file_loc']}, "
        f"max_rust_src_file_loc={metrics['max_rust_src_file_loc']}/{ceiling['max_rust_src_file_loc']}, "
        f"prod_unsafe={metrics['prod_unsafe']}/{ceiling['max_prod_unsafe']}, "
        f"silent_drops={metrics['silent_drops']}/{ceiling['max_silent_drops']})"
    )
    for hint in hints:
        print(f"HINT: {hint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
