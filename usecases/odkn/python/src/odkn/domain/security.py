"""Pure IPI/PII scanners, Luhn validator, SPDX allowlist, and CLI sandbox rules."""

from __future__ import annotations

import re

REDISTRIBUTABLE_SPDX = {
    "CC0-1.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "ODbL-1.0",
    "PDDL-1.0",
    "MIT",
    "Apache-2.0",
}
DISALLOWED_CURIE_SCHEMES = {"http", "https", "urn", "mailto", "file", "data", "javascript", "ftp"}
SENSITIVE_COLS = {"email", "correo", "telefono", "phone", "ci", "dni", "ssn", "passport", "pasaporte"}

FORBIDDEN_CLI_SHELL_RE = re.compile(r"^(sh|bash|zsh|cmd|powershell)(\.exe)?$")
OCI_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
FORBIDDEN_CLI_KEYS = ("env_allowlist", "secret_ref", "env", "binary_sha256")

HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
CARD_DIGITS_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _luhn_valid(digits: str) -> bool:
    total = 0
    alt = False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def scan_ipi(text: str) -> str:
    """Scan UTF-8 text for invisible Unicode tags, BiDi overrides, zero-width chars, or HTML comments."""
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            return f"IPI detected: invisible Unicode tag U+{cp:04X}"
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            return f"IPI detected: bidirectional control character U+{cp:04X}"
        if cp in (0x200B, 0x200C, 0x200D, 0xFEFF):
            return f"IPI detected: zero-width character U+{cp:04X}"
    if HTML_COMMENT_RE.search(text):
        return "IPI detected: hidden HTML comment"
    return ""


def scan_pii(text: str) -> str:
    """Scan archived tabular distributions for email addresses, Luhn-valid cards, or sensitive headers."""
    if EMAIL_PII_RE.search(text):
        return "PII detected: email address in archived distribution"
    for m in CARD_DIGITS_RE.findall(text):
        digits = "".join(ch for ch in m if ch.isdigit())
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return "PII detected: Luhn-valid card number in archived distribution"
    nl = text.find("\n")
    if nl > 0:
        for col in text[:nl].lower().split(","):
            col = col.strip().strip("\"'")
            if col in SENSITIVE_COLS:
                return f"PII detected: sensitive column header {col!r}"
    return ""
