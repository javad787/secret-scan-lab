# secretscan:ignore-file
"""Generate the synthetic corpus used by secret-scan-lab.

Every credential in ``corpus/`` is fabricated (the literal string ``FAKE`` is
embedded in each one) and every file is labeled in ``corpus/manifest.json``.
The generator is deterministic: run it again and you get the same corpus.

Usage:
    python tools/make_corpus.py
"""

from __future__ import annotations

import base64
import json
import random
import string
import struct
import uuid
import zlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CORPUS = PROJECT_ROOT / "corpus"
SEED = 20261210
rng = random.Random(SEED)

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
LOWER = string.ascii_lowercase

RULE_ORDER = [
    "github-token",
    "github-pat",
    "aws-access-key",
    "google-api-key",
    "slack-token",
    "openai-key",
    "huggingface-token",
    "stripe-key",
    "jwt",
    "private-key",
    "telegram-bot-token",
    "basic-auth-url",
    "generic-secret",
]
EXTENSIONS = ["py", "js", "env.example", "md", "json"]

VAR_NAMES = {
    "github-token": "GITHUB_TOKEN",
    "github-pat": "GITHUB_FINE_GRAINED_PAT",
    "aws-access-key": "AWS_ACCESS_KEY_ID",
    "google-api-key": "GOOGLE_API_KEY",
    "slack-token": "SLACK_BOT_TOKEN",
    "openai-key": "OPENAI_API_KEY",
    "huggingface-token": "HF_TOKEN",
    "stripe-key": "STRIPE_SECRET_KEY",
    "jwt": "SERVICE_JWT",
    "private-key": "SIGNING_KEY_PEM",
    "telegram-bot-token": "TELEGRAM_BOT_TOKEN",
    "basic-auth-url": "DEPLOY_WEBHOOK_URL",
    "generic-secret": "DB_PASSWORD",
}


def rand(alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def fake_secret(rule: str) -> str:
    """Build a clearly fake value that has the shape of a real credential."""
    if rule == "github-token":
        return "ghp_FAKE" + rand(ALNUM, 32)
    if rule == "github-pat":
        return "github_pat_FAKE" + rand(ALNUM + "_", 32)
    if rule == "aws-access-key":
        return "AKIAFAKE" + rand(UPPER_DIGITS, 12)
    if rule == "google-api-key":
        return "AIzaFAKE" + rand(ALNUM + "-_", 31)
    if rule == "slack-token":
        return "xoxb-FAKE-" + rand(string.digits, 12) + "-" + rand(ALNUM, 20)
    if rule == "openai-key":
        return "sk-FAKE" + rand(ALNUM, 40)
    if rule == "huggingface-token":
        return "hf_FAKE" + rand(ALNUM, 30)
    if rule == "stripe-key":
        return "sk_live_FAKE" + rand(ALNUM, 20)
    if rule == "jwt":
        return (
            "eyJFAKE"
            + rand(ALNUM + "-_", 12)
            + "."
            + rand(ALNUM + "-_", 14)
            + "."
            + rand(ALNUM + "-_", 14)
        )
    if rule == "private-key":
        body = "FAKEKEYMATERIALNOTAREALKEY" * 2
        # Header split so no complete PEM marker is stored in this file.
        return (
            "-----BEGIN RSA "
            + "PRIVATE KEY-----\\n"
            + body
            + "\\n-----END RSA "
            + "PRIVATE KEY-----"
        )
    if rule == "telegram-bot-token":
        return rand(string.digits, 9) + ":FAKE" + rand(ALNUM + "-_", 31)
    if rule == "basic-auth-url":
        return "https://deploy:FAKE" + rand(ALNUM, 16) + "@example.invalid/api"
    if rule == "generic-secret":
        return 'password = "FAKE' + rand(ALNUM, 20) + '"'
    raise ValueError("unknown rule: " + rule)


def render(ext: str, items: list[tuple[str, str]]) -> str:
    """Render secrets in a format that fits the file extension."""
    if ext == "py":
        lines = ['"""FAKE credentials for secret-scan-lab. Not real, do not use."""', ""]
        for rule, secret in items:
            if rule == "generic-secret":
                lines.append(secret)
            else:
                lines.append('%s = "%s"' % (VAR_NAMES[rule], secret))
        return "\n".join(lines) + "\n"
    if ext == "js":
        lines = ["// FAKE credentials for secret-scan-lab. Not real, do not use.", ""]
        for rule, secret in items:
            if rule == "generic-secret":
                lines.append(secret + ";")
            else:
                lines.append('const %s = "%s";' % (VAR_NAMES[rule], secret))
        return "\n".join(lines) + "\n"
    if ext == "env.example":
        lines = ["# FAKE credentials for secret-scan-lab. Not real, do not use."]
        for rule, secret in items:
            if rule == "generic-secret":
                # Plain PASSWORD= so the generic rule sees a word boundary.
                lines.append("PASSWORD=" + secret.split('"')[1])
            else:
                lines.append("%s=%s" % (VAR_NAMES[rule], secret))
        return "\n".join(lines) + "\n"
    if ext == "md":
        lines = [
            "# FAKE credentials (synthetic corpus)",
            "",
            "The values below are fabricated for testing and are not valid.",
            "",
            "```",
        ]
        for rule, secret in items:
            lines.append("%s = %s" % (VAR_NAMES[rule], secret))
        lines.append("```")
        return "\n".join(lines) + "\n"
    if ext == "json":
        payload: dict[str, str] = {
            "_comment": "FAKE credentials for secret-scan-lab. Not real, do not use."
        }
        for index, (rule, secret) in enumerate(items):
            key = VAR_NAMES[rule].lower() + ("" if index == 0 else "_%d" % index)
            payload[key] = secret
        return json.dumps(payload, indent=2) + "\n"
    raise ValueError("unknown extension: " + ext)


def write_positive_files(entries: list[dict]) -> None:
    target = CORPUS / "secret_positive"
    target.mkdir(parents=True, exist_ok=True)
    for index in range(40):
        rules = [RULE_ORDER[index % len(RULE_ORDER)]]
        if index % 5 == 2:
            extra = RULE_ORDER[(index * 5 + 3) % len(RULE_ORDER)]
            if extra not in rules:
                rules.append(extra)
        ext = EXTENSIONS[index % len(EXTENSIONS)]
        slug = "env" if ext == "env.example" else ext
        name = "%s_%02d.%s" % (slug, index + 1, ext)
        items = [(rule, fake_secret(rule)) for rule in rules]
        (target / name).write_text(render(ext, items), encoding="utf-8", newline="\n")
        entries.append(
            {
                "path": "corpus/secret_positive/" + name,
                "label": "secret",
                "expected_rules": rules,
                "note": "synthetic credential(s): " + ", ".join(rules),
            }
        )


def uuid4() -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def hexstr(length: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


def b64(length: int) -> str:
    raw = bytes(rng.randrange(256) for _ in range(length))
    return base64.b64encode(raw).decode("ascii")


def png_data_uri(width: int = 16, height: int = 16) -> str:
    """A real (random-noise) PNG image, base64 encoded."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    raw = b"".join(
        b"\x00" + bytes(rng.randrange(256) for _ in range(width * 3))
        for _ in range(height)
    )
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def uuid_file(i: int):
    u1, u2 = uuid4(), uuid4()
    variants = [
        ("json", json.dumps({"request_id": u1, "trace_id": u2}, indent=2), "UUID identifiers"),
        ("py", 'SESSION_ID = "%s"\nCORRELATION_ID = "%s"\n' % (u1, u2), "UUID constants"),
        ("py", 'token = "%s"  # opaque session id, not a credential\n' % u1, "UUID in a variable named token"),
        ("md", "# Trace IDs\n\n- request: `%s`\n- span: `%s`\n" % (u1, u2), "UUIDs in documentation"),
        ("js", 'const correlationId = "%s";\n' % u1, "UUID in JavaScript"),
        ("env.example", "REQUEST_ID=%s\nSPAN_ID=%s\n" % (u1, u2), "UUIDs in an env example"),
        ("json", json.dumps({"id": u1, "parent_id": u2, "kind": "span"}, indent=2), "UUID tree"),
        ("py", 'api_key = "%s"  # actually a request id\n' % u2, "UUID in a variable named api_key"),
        ("md", "| id | value |\n|---|---|\n| a | `%s` |\n| b | `%s` |\n" % (u1, u2), "UUID table"),
        ("js", 'const idempotencyKey = "%s";\n' % u2, "UUID as idempotency key"),
    ]
    return variants[i % len(variants)]


def hash_file(i: int):
    sha, md5, sha1 = hexstr(64), hexstr(32), hexstr(40)
    variants = [
        ("json", json.dumps({"sha256": sha, "md5": md5}, indent=2), "checksums"),
        ("py", 'CHECKSUM = "%s"\n' % sha, "sha256 constant"),
        ("md", "```\nmd5    %s\nsha1   %s\nsha256 %s\n```\n" % (md5, sha1, sha), "checksums in a doc"),
        ("env.example", "BUILD_HASH=%s\n" % sha1, "build hash"),
        ("json", json.dumps({"integrity": "sha512-" + b64(48), "resolved": "https://registry.invalid/pkg"}, indent=2), "npm-style integrity hash"),
        ("py", 'GIT_COMMIT = "%s"\n' % sha1, "git commit sha"),
        ("js", 'const md5 = "%s";\n' % md5, "md5 in JavaScript"),
        ("md", "| file | digest |\n|---|---|\n| a.bin | `%s` |\n" % sha, "digest table"),
        ("json", json.dumps({"digest": "sha256:" + sha}, indent=2), "docker image digest"),
        ("py", 'cache_key = "%s"\n' % sha, "cache key"),
    ]
    return variants[i % len(variants)]


def b64_file(i: int):
    blob = b64(300)
    variants = [
        ("md", "![icon](%s)\n" % png_data_uri(), "base64 PNG data URI"),
        ("json", json.dumps({"image": png_data_uri(12, 12)}, indent=2), "base64 image in JSON"),
        ("py", 'ICON_B64 = "%s"\n' % blob, "base64 blob constant"),
        ("txt", b64(500) + "\n", "base64 blob in a text file"),
        ("js", 'const avatar = "%s";\n' % png_data_uri(10, 10), "base64 image in JavaScript"),
        ("md", "```\n%s\n```\n" % b64(240), "base64 blob in a doc"),
        ("json", json.dumps({"content": b64(400), "encoding": "base64"}, indent=2), "base64 content field"),
        ("env.example", "FONT_B64=%s\n" % b64(180), "base64 font in an env example"),
    ]
    return variants[i % len(variants)]


def identifier_file(i: int):
    variants = [
        ("py", "MAX_RETRY_AFTER_SECONDS_DEFAULT = 30\nINTERNAL_QUEUE_DRAIN_TIMEOUT_MS = 5000\n\ndef validate_user_provided_configuration_payload(payload):\n    return payload\n", "long identifiers"),
        ("js", "const maximumConcurrentBackgroundUploadsPerTenant = 4;\nfunction normalizeIncomingWebhookSignatureHeader(value) { return value; }\n", "long camelCase identifiers"),
        ("md", "# Glossary\n\n- `authorization`: who may do what\n- `authentication`: who you are\n- `nonrepudiation`: you cannot deny it later\n", "security glossary"),
        ("json", json.dumps({"feature_flags": {"enable_experimental_background_worker_pool": True}}, indent=2), "long JSON keys"),
        ("py", "class BackgroundWorkerPoolConfigurationError(RuntimeError):\n    pass\n", "long class name"),
        ("js", 'const className = "card__header--with-icon-and-badge";\n', "long CSS class"),
        ("md", "The `Content-Security-Policy-Report-Only` header is not enforced.\n", "long header name"),
        ("env.example", "ENABLE_EXPERIMENTAL_BACKGROUND_WORKER_POOL=false\nMAX_CONCURRENT_BACKGROUND_UPLOADS_PER_TENANT=4\n", "long env names, short values"),
    ]
    return variants[i % len(variants)]


def fixture_file(i: int):
    variants = [
        ("py", 'api_key = "example-api-key-123456"\n', "placeholder api_key (entropy bait)"),  # secretscan:ignore
        ("py", 'password = "dummy-password"\n', "short dummy password"),
        ("json", json.dumps({"token": "test-token-value-123"}, indent=2), "test token fixture"),
        ("js", 'const apiKey = "your-api-key-here";\n', "placeholder in JavaScript"),
        ("md", "Set `YOUR_API_KEY` before running the example. Never commit a real one.\n", "placeholder documentation"),
        ("env.example", "API_KEY=changeme\n", "placeholder env value"),
        ("py", 'token = "fake-token-for-tests"\n', "fake token fixture"),
        ("json", json.dumps({"secret": "not-a-real-secret"}, indent=2), "dummy secret"),
        ("js", 'const password = "hunter2";\n', "classic dummy password"),
        ("md", "```python\nclient = Client(api_key=os.environ[\"API_KEY\"])\n```\n", "reads the key from the environment"),
    ]
    return variants[i % len(variants)]


def misc_file(i: int):
    variants = [
        ("txt", "version 1.2.3\nreleased 2026-12-10T09:30:00Z\n", "semver and timestamp"),
        ("py", 'APP_VERSION = "2.0.0-beta.3"\n', "semver constant"),
        ("json", json.dumps({"created_at": "2026-12-10T09:30:00Z", "color": "#1f6feb"}, indent=2), "timestamp and color"),
        ("md", "| host | address |\n|---|---|\n| loopback | `::1` |\n", "IPv6 address"),
        ("txt", "https://example.invalid/docs?page=2&sort=recent\n", "plain URL"),
        ("txt", "# build outputs\n__pycache__/\n*.pyc\ndist/\n", "gitignore content"),
        ("md", "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy...\n", "license text"),
        ("json", json.dumps({"image": "ghcr.io/example/invalid:1.2.3", "platform": "linux/amd64"}, indent=2), "container reference"),
        ("py", 'PHONE_REGEX = r"^\\+?[0-9]{7,15}$"\n', "regex pattern"),
        ("txt", "123-456-7890\n555-0100\n", "fake phone numbers"),
        ("csv", "id,name,score\n1,alpha,0.91\n2,beta,0.77\n", "small CSV"),
        ("yaml", "name: demo\nretries: 3\ntags:\n  - a\n  - b\n", "small YAML"),
        ("txt", "سلام دنیا\nمرحبا بالعالم\n", "non-ASCII text"),
        ("json", json.dumps({"feature": "export", "enabled": False, "rollout": 0.25}, indent=2), "feature flag JSON"),
    ]
    return variants[i % len(variants)]


def write_benign_files(entries: list[dict]) -> None:
    target = CORPUS / "benign"
    target.mkdir(parents=True, exist_ok=True)
    groups = [
        ("uuid", 10, uuid_file),
        ("hash", 10, hash_file),
        ("base64", 8, b64_file),
        ("identifier", 8, identifier_file),
        ("fixture", 10, fixture_file),
        ("misc", 14, misc_file),
    ]
    for category, count, builder in groups:
        for index in range(count):
            ext, content, note = builder(index)
            name = "%s_%02d.%s" % (category, index + 1, ext)
            (target / name).write_text(content, encoding="utf-8", newline="\n")
            entries.append(
                {
                    "path": "corpus/benign/" + name,
                    "label": "benign",
                    "expected_rules": [],
                    "note": "%s: %s" % (category, note),
                }
            )


def main() -> None:
    for folder in (CORPUS / "secret_positive", CORPUS / "benign"):
        if folder.is_dir():
            for old in folder.iterdir():
                old.unlink()
    entries: list[dict] = []
    write_positive_files(entries)
    write_benign_files(entries)
    secrets = sum(1 for entry in entries if entry["label"] == "secret")
    manifest = {
        "description": (
            "Synthetic corpus for secret-scan-lab. Every credential is fabricated "
            "(the literal FAKE is embedded in each one). Labels come from the generator."
        ),
        "seed": SEED,
        "generated_by": "tools/make_corpus.py",
        "counts": {"secret": secrets, "benign": len(entries) - secrets, "total": len(entries)},
        "files": entries,
    }
    (CORPUS / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print("wrote %d files (%d secret, %d benign)" % (len(entries), secrets, len(entries) - secrets))


if __name__ == "__main__":
    main()
