"""secret-scan-lab: a small, explainable secret scanner for teaching."""

from .scanner import (
    DEFAULT_ENTROPY_THRESHOLD,
    RULES,
    Allowlist,
    Finding,
    Rule,
    ScanError,
    mask,
    scan_file,
    scan_paths,
    scan_text,
    shannon_entropy,
)

__all__ = [
    "DEFAULT_ENTROPY_THRESHOLD",
    "RULES",
    "Allowlist",
    "Finding",
    "Rule",
    "ScanError",
    "mask",
    "scan_file",
    "scan_paths",
    "scan_text",
    "shannon_entropy",
]
