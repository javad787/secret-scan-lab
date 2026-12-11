"""A small, honest secret scanner: provider regexes plus a Shannon-entropy gate.

The scanner is deliberately simple and explainable:

1. A set of regex rules (GitHub, AWS, Google, Slack, OpenAI, Hugging Face,
   Stripe, JWT, PEM private keys, Telegram bot tokens, URLs with basic auth and
   a generic ``api_key = ...`` assignment rule).
2. The generic rule is gated by Shannon entropy (default threshold 3.5) so
   that ``password = "aaa..."`` is not reported.
3. Allowlisting: an inline ``# secretscan:ignore`` comment and a
   ``.secretscanignore`` file with gitignore-style globs.
4. Secrets are always masked (``first4...last2``) before leaving the scanner.

CLI:
    python -m secretscan_lab.scanner [paths ...] [--json] [--max-bytes N]
        [--entropy-threshold F] [--ignore-file PATH] [--no-ignore]

Exit codes: 0 clean, 1 findings, 3 error.

This is a teaching tool, not a replacement for gitleaks/trufflehog: regex
detection is brittle and entropy alone produces false positives.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_ENTROPY_THRESHOLD = 3.5
DEFAULT_MAX_BYTES = 2_000_000

EXCLUDE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".ipynb_checkpoints",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "site-packages",
    "build",
    "dist",
}


@dataclass(frozen=True)
class Finding:
    """One detected secret candidate. ``masked`` never contains the full value."""

    rule: str
    path: str
    line: int
    masked: str
    entropy: float

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    """A detection rule. ``group`` selects the secret inside the match."""

    name: str
    pattern: re.Pattern[str]
    group: int = 0
    generic: bool = False
    entropy_gated: bool = False


def _rule(
    name: str,
    pattern: str,
    group: int = 0,
    generic: bool = False,
    entropy_gated: bool = False,
) -> Rule:
    return Rule(
        name=name,
        pattern=re.compile(pattern),
        group=group,
        generic=generic,
        entropy_gated=entropy_gated,
    )


# Specific rules first, the generic assignment rule last.
RULES: tuple[Rule, ...] = (
    _rule("github-token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    _rule("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    _rule("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b"),
    _rule("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _rule("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    _rule("openai-key", r"\bsk-[A-Za-z0-9]{20,}\b"),
    _rule("openai-key", r"\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}\b"),
    _rule("huggingface-token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    _rule("stripe-key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    _rule(
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    ),
    _rule("private-key", r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----"),
    _rule("telegram-bot-token", r"\b[0-9]{8,10}:[A-Za-z0-9_-]{30,}\b"),
    _rule("basic-auth-url", r"https?://[^\s/:@\"']+:[^\s/@\"']+@[^\s\"']+"),
    _rule(
        "generic-secret",
        r"(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{16,})",
        group=1,
        generic=True,
        entropy_gated=True,
    ),
)

IGNORE_MARKER = "secretscan:ignore"
_IGNORE_RE = re.compile(r"secretscan:ignore(?::\s*([A-Za-z0-9_,\s-]+))?")


class ScanError(Exception):
    """Raised for unusable input paths or unreadable ignore files."""


def warn(message: object) -> None:
    print("warning: " + str(message), file=sys.stderr)


def shannon_entropy(value: str) -> float:
    """Shannon entropy (base 2) of the character distribution of ``value``.

    This measures how surprising the characters of one string are, not how
    hard the string is to guess. ``password123`` scores low, a random hex blob
    scores near 4.0 (the maximum for hex).
    """
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return max(0.0, -sum((count / total) * math.log2(count / total) for count in counts.values()))


def mask(value: str) -> str:
    """Mask a secret as ``first4...last2``; never returns the full value."""
    text = value.replace("\r", " ").replace("\n", " ")
    if len(text) <= 6:
        return "*" * len(text)
    return text[:4] + "..." + text[-2:]


class Allowlist:
    """Gitignore-style path allowlist used by ``.secretscanignore`` files.

    Supported (approximation of gitignore semantics):
    * blank lines and ``#`` comments are skipped,
    * ``*.md`` matches by basename at any depth,
    * ``corpus/benign/*.json`` matches path suffixes,
    * ``/corpus/secret_positive/pos_01.py`` is anchored at the root,
    * ``vendor/`` matches a directory and everything below it,
    * ``!keep.md`` re-includes a path matched by an earlier pattern.
    """

    def __init__(self, patterns: Iterable[str] = ()) -> None:
        self.patterns: list[str] = []
        for raw in patterns:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            self.patterns.append(line)

    @classmethod
    def from_file(cls, path: str | Path) -> "Allowlist":
        path = Path(path)
        if not path.is_file():
            return cls()
        return cls(path.read_text(encoding="utf-8", errors="replace").splitlines())

    def ignored(self, path: str | Path) -> bool:
        rel = _normalize_path(path)
        decision = False
        for pattern in self.patterns:
            negate = pattern.startswith("!")
            glob = pattern[1:] if negate else pattern
            if _glob_match(glob, rel):
                decision = not negate
        return decision


def _normalize_path(path: str | Path) -> str:
    text = str(path).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _glob_match(pattern: str, path: str) -> bool:
    dir_only = pattern.endswith("/")
    pattern = pattern.rstrip("/")
    anchored = pattern.startswith("/")
    pattern = pattern.lstrip("/")
    if not pattern:
        return False

    parts = [part for part in path.split("/") if part]
    # The path itself plus every ancestor directory.
    candidates = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    if dir_only:
        candidates = candidates[:-1]

    for candidate in candidates:
        if anchored:
            if fnmatch.fnmatchcase(candidate, pattern):
                return True
        elif "/" in pattern:
            pieces = candidate.split("/")
            for start in range(len(pieces)):
                if fnmatch.fnmatchcase("/".join(pieces[start:]), pattern):
                    return True
        elif fnmatch.fnmatchcase(candidate.split("/")[-1], pattern):
            return True
    return False


def _ignored_rules(line: str) -> frozenset[str] | None:
    """Return None (no marker), empty set (ignore line) or rule names to skip."""
    match = _IGNORE_RE.search(line)
    if match is None:
        return None
    if match.group(1) is None:
        return frozenset()
    names = frozenset(token for token in re.split(r"[,\s]+", match.group(1)) if token)
    return names


def _matched_value(match: re.Match[str], rule: Rule) -> str:
    try:
        value = match.group(rule.group)
    except IndexError:
        value = None
    return value or match.group(0)


def _scan_line(
    line: str,
    path: str,
    lineno: int,
    entropy_threshold: float,
) -> list[Finding]:
    ignored = _ignored_rules(line)
    if ignored is not None and not ignored:
        return []

    matches: list[tuple[Rule, str, float]] = []
    for rule in RULES:
        if ignored and rule.name in ignored:
            continue
        for match in rule.pattern.finditer(line):
            secret = _matched_value(match, rule)
            if not secret:
                continue
            entropy = shannon_entropy(secret)
            if rule.entropy_gated and entropy < entropy_threshold:
                continue
            matches.append((rule, secret, entropy))

    # A specific hit on the line makes the generic assignment rule redundant.
    if any(not rule.generic for rule, _, _ in matches):
        matches = [item for item in matches if not item[0].generic]

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for rule, secret, entropy in matches:
        masked = mask(secret)
        key = (rule.name, masked)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Finding(
                rule=rule.name,
                path=path,
                line=lineno,
                masked=masked,
                entropy=round(entropy, 2),
            )
        )
    return findings


def scan_text(
    text: str,
    path: str = "<text>",
    *,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    allowlist: Allowlist | None = None,
) -> list[Finding]:
    """Scan a string line by line. ``path`` is only used for reporting."""
    allowlist = allowlist or Allowlist()
    if allowlist.ignored(path):
        return []
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        findings.extend(_scan_line(line, path, lineno, entropy_threshold))
    return findings


def scan_file(
    path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    allowlist: Allowlist | None = None,
) -> list[Finding]:
    """Scan one file. Skips binaries, oversized files and allowed paths."""
    path = Path(path)
    display = path.as_posix()
    allowlist = allowlist or Allowlist()
    if allowlist.ignored(display):
        return []
    try:
        if path.stat().st_size > max_bytes:
            return []
        raw = path.read_bytes()
    except OSError as exc:
        warn("could not read %s (%s)" % (display, exc))
        return []
    if b"\x00" in raw[:1024]:
        return []
    text = raw.decode("utf-8", errors="replace")
    return scan_text(
        text,
        display,
        entropy_threshold=entropy_threshold,
        allowlist=allowlist,
    )


def iter_files(paths: Sequence[str | Path]) -> Iterable[Path]:
    seen: set[str] = set()
    for raw in paths:
        base = Path(raw)
        if base.is_file():
            candidates = [base]
        elif base.is_dir():
            candidates = []
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
                for name in sorted(filenames):
                    candidates.append(Path(dirpath) / name)
        else:
            raise ScanError("path not found: %s" % base)
        for path in candidates:
            key = str(path.resolve()).lower()
            if key in seen:
                continue
            seen.add(key)
            yield path


def scan_paths(
    paths: Sequence[str | Path],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    allowlist: Allowlist | None = None,
) -> list[Finding]:
    allowlist = allowlist or Allowlist()
    findings: list[Finding] = []
    for path in iter_files(paths):
        findings.extend(
            scan_file(
                path,
                max_bytes=max_bytes,
                entropy_threshold=entropy_threshold,
                allowlist=allowlist,
            )
        )
    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretscan",
        description="Scan files for leaked credentials (output is always masked).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="files or directories (default: current directory)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help="skip files larger than this (default: %(default)s)",
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=DEFAULT_ENTROPY_THRESHOLD,
        help="minimum entropy for the generic rule (default: %(default)s)",
    )
    parser.add_argument(
        "--ignore-file",
        default=".secretscanignore",
        help="gitignore-style allowlist file (default: %(default)s)",
    )
    parser.add_argument(
        "--no-ignore",
        action="store_true",
        help="do not load the allowlist file",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    allowlist = (
        Allowlist() if args.no_ignore else Allowlist.from_file(args.ignore_file)
    )
    try:
        files = list(iter_files(args.paths))
        findings: list[Finding] = []
        for path in files:
            findings.extend(
                scan_file(
                    path,
                    max_bytes=args.max_bytes,
                    entropy_threshold=args.entropy_threshold,
                    allowlist=allowlist,
                )
            )
    except ScanError as exc:
        print("error: " + str(exc), file=sys.stderr)
        return 3

    if args.json:
        payload = {
            "findings": [finding.to_dict() for finding in findings],
            "count": len(findings),
            "files_scanned": len(files),
        }
        print(json.dumps(payload, indent=2))
    else:
        for finding in findings:
            print(
                "%s:%d: %s: %s"
                % (finding.path, finding.line, finding.rule, finding.masked)
            )
        if findings:
            print(
                "%d finding(s) in %d file(s)"
                % (len(findings), len({item.path for item in findings}))
            )
        else:
            print("clean: scanned %d file(s), no findings" % len(files))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
