"""Tests for the secret scanner and the synthetic corpus."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from secretscan_lab import (
    RULES,
    Allowlist,
    Finding,
    ScanError,
    mask,
    scan_file,
    scan_paths,
    scan_text,
    shannon_entropy,
)
from secretscan_lab.scanner import main

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CORPUS = PROJECT_ROOT / "corpus"

_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _fake(length: int, step: int = 17) -> str:
    """A deterministic, high-entropy FAKE value, assembled at runtime."""
    return "".join(_ALNUM[(index * step) % len(_ALNUM)] for index in range(length))


_P = _fake(36)
_HIGH = _fake(16)
_LOW = "a" * 20
_MEDIUM = "abc" * 6

# One fabricated positive sample per rule, assembled at runtime so that no
# complete token literal is stored in this file. Every value is fake.
POSITIVE_SAMPLES = {
    "github-token": "ghp_" + _P,
    "github-pat": "github_pat_" + _P,
    "aws-access-key": "AKIA" + _fake(16).upper(),
    "google-api-key": "AIza" + _fake(35),
    "slack-token": "xoxb-" + _fake(12) + "-" + _fake(12),
    "openai-key": "sk-" + _P,
    "huggingface-token": "hf_" + _P,
    "stripe-key": "sk_live_" + _fake(24),
    "jwt": "eyJ" + _fake(12) + "." + _fake(12) + "." + _fake(12),
    "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "telegram-bot-token": "123456789:" + _P,
    "basic-auth-url": "https://deploy:" + _HIGH + "@example.invalid/api",
    "generic-secret": 'password = "' + _P + '"',
}


def line_for(rule: str, secret: str) -> str:
    return secret if rule == "generic-secret" else 'value = "%s"' % secret


def value_of(rule: str, secret: str) -> str:
    return secret.split('"')[1] if rule == "generic-secret" else secret


@pytest.mark.parametrize("rule,secret", sorted(POSITIVE_SAMPLES.items()))
def test_each_rule_matches_its_positive_sample(rule, secret):
    findings = scan_text(line_for(rule, secret))
    assert [finding.rule for finding in findings] == [rule]


def test_at_least_ten_provider_rules():
    names = {rule.name for rule in RULES}
    assert len(names) >= 10
    assert "generic-secret" in names


@pytest.mark.parametrize("rule,secret", sorted(POSITIVE_SAMPLES.items()))
def test_masking_never_leaks_the_secret(rule, secret):
    value = value_of(rule, secret)
    findings = scan_text(line_for(rule, secret))
    assert findings, rule
    for finding in findings:
        assert value not in finding.masked
        assert finding.masked == mask(value)
    if len(value) > 6:
        assert findings[0].masked.startswith(value[:4])
        assert findings[0].masked.endswith(value[-2:])
        assert "..." in findings[0].masked


def test_mask_short_values_are_fully_hidden():
    assert mask("abc") == "***"
    assert mask("abcde") == "*****"
    assert mask("abcdefg") == "abcd...fg"


def test_ignore_comment_skips_the_line():
    line = 'password = "%s"  # secretscan:ignore' % _P
    assert scan_text(line) == []
    assert scan_text('password = "%s"' % _P)


def test_ignore_comment_with_rule_names():
    line = 'password = "%s"  # secretscan:ignore: jwt' % _P
    assert [finding.rule for finding in scan_text(line)] == ["generic-secret"]
    line = 'password = "%s"  # secretscan:ignore: generic-secret' % _P
    assert scan_text(line) == []


def test_ignore_comment_is_line_scoped():
    text = 'password = "%s"  # secretscan:ignore\npassword = "%s"\n' % (_P, _P)
    assert len(scan_text(text)) == 1


def test_entropy_gate_rejects_low_entropy_strings():
    assert scan_text('password = "%s"' % _LOW) == []
    assert scan_text('password = "%s"' % _MEDIUM) == []
    assert scan_text('password = "%s"' % _HIGH)


def test_entropy_threshold_is_configurable():
    line = 'password = "%s"' % _MEDIUM
    assert scan_text(line, entropy_threshold=1.0)
    assert scan_text('password = "%s"' % _HIGH, entropy_threshold=4.5) == []


def test_shannon_entropy_basics():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("password123") < 3.5
    assert shannon_entropy(_HIGH) > 3.5


def test_allowlist_globs():
    allow = Allowlist(
        [
            "*.md",
            "!keep.md",
            "vendor/",
            "/corpus/secret_positive/pos_01.py",
            "corpus/benign/*.json",
        ]
    )
    assert allow.ignored("README.md")
    assert allow.ignored("docs/notes.md")
    assert not allow.ignored("docs/keep.md")
    assert allow.ignored("vendor/lib/x.py")
    assert allow.ignored("corpus/secret_positive/pos_01.py")
    assert not allow.ignored("other/pos_01.py")
    assert allow.ignored("corpus/benign/a.json")
    assert not allow.ignored("src/main.py")


def test_allowlist_from_file(tmp_path):
    ignore_file = tmp_path / ".secretscanignore"
    ignore_file.write_text("# comment\ncorpus/\n!corpus/keep.py\n", encoding="utf-8")
    allow = Allowlist.from_file(ignore_file)
    assert allow.ignored("corpus/x.py")
    assert not allow.ignored("corpus/keep.py")
    assert Allowlist.from_file(tmp_path / "missing").patterns == []


def test_allowlist_skips_scanning(tmp_path):
    target = tmp_path / "app.py"
    target.write_text('TOKEN = "%s"\n' % POSITIVE_SAMPLES["github-token"], encoding="utf-8")
    assert scan_file(target)
    assert scan_file(target, allowlist=Allowlist(["*.py"])) == []


def test_max_bytes_and_binary_files(tmp_path):
    text = tmp_path / "big.py"
    text.write_text('TOKEN = "%s"\n' % POSITIVE_SAMPLES["github-token"], encoding="utf-8")
    assert scan_file(text, max_bytes=5) == []
    binary = tmp_path / "blob.bin"
    binary.write_bytes(b"\x00\x01" + POSITIVE_SAMPLES["github-token"].encode())
    assert scan_file(binary) == []


def test_scan_paths_walks_and_skips_excluded_dirs(tmp_path):
    (tmp_path / "a.py").write_text('TOKEN = "%s"\n' % POSITIVE_SAMPLES["github-token"])
    cache = tmp_path / "__pycache__"
    cache.mkdir()
    (cache / "b.py").write_text('TOKEN = "%s"\n' % POSITIVE_SAMPLES["github-token"])
    findings = scan_paths([tmp_path])
    assert {Path(finding.path).name for finding in findings} == {"a.py"}


def test_scan_paths_missing_path_raises(tmp_path):
    with pytest.raises(ScanError):
        scan_paths([tmp_path / "does-not-exist"])


def test_finding_is_an_immutable_dataclass():
    finding = Finding(rule="jwt", path="a.py", line=2, masked="eyJf...mn", entropy=4.2)
    assert finding.to_dict() == {
        "rule": "jwt",
        "path": "a.py",
        "line": 2,
        "masked": "eyJf...mn",
        "entropy": 4.2,
    }
    with pytest.raises(FrozenInstanceError):
        finding.rule = "other"


def test_cli_json_output_is_masked(tmp_path, capsys):
    sample = POSITIVE_SAMPLES["github-token"]
    target = tmp_path / "leak.py"
    target.write_text('TOKEN = "%s"\n' % sample, encoding="utf-8")
    code = main([str(target), "--json", "--no-ignore"])
    out = capsys.readouterr().out
    assert code == 1
    payload = json.loads(out)
    assert payload["count"] == 1
    assert payload["findings"][0]["rule"] == "github-token"
    assert sample not in out
    assert payload["findings"][0]["masked"] == mask(sample)


def test_cli_clean_and_missing_path(tmp_path, capsys):
    clean = tmp_path / "clean.py"
    clean.write_text("print('hello')\n", encoding="utf-8")
    assert main([str(clean), "--no-ignore"]) == 0
    assert "clean:" in capsys.readouterr().out
    assert main([str(tmp_path / "nope")]) == 3
    assert "error:" in capsys.readouterr().err


def test_corpus_matches_manifest():
    manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {"secret": 40, "benign": 60, "total": 100}

    findings = scan_paths([CORPUS], allowlist=Allowlist())
    by_file = defaultdict(set)
    for finding in findings:
        path = Path(finding.path).resolve().relative_to(PROJECT_ROOT).as_posix()
        by_file[path].add(finding.rule)

    for entry in manifest["files"]:
        if entry["label"] != "secret":
            continue
        detected = by_file.get(entry["path"], set())
        for rule in entry["expected_rules"]:
            assert rule in detected, "%s: expected %s" % (entry["path"], rule)
