"""Secret scrubber for Anthropic proxy request bodies.

Detects and pseudonymizes secrets and identifiers in JSON request bodies
before forwarding to the upstream API. Uses priority-ordered regex detectors
with skip-set JSON walking.

Zero new runtime dependencies -- stdlib only (hmac, hashlib, re, json).
"""

import hashlib
import hmac
import json
import logging
import re
from collections import Counter
from typing import Any, NamedTuple

from .config import ScrubMode

logger = logging.getLogger("anthropic_proxy")

# ---------------------------------------------------------------------------
# Module-level state (matches codebase convention)
# ---------------------------------------------------------------------------

_mode: ScrubMode = ScrubMode.OFF
_hmac_key: bytes = b""
_max_body_size: int = 10_485_760

# ---------------------------------------------------------------------------
# Detector registry
# ---------------------------------------------------------------------------

_SECRET = "SECRET"
_IDENTIFIER = "IDENTIFIER"


class Detector(NamedTuple):
    name: str
    pattern: re.Pattern[str]
    placeholder: str
    tier: str


_DETECTORS: list[Detector] = [
    Detector(
        "anthropic_key",
        re.compile(r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}"),
        "ANTHROPIC_KEY",
        _SECRET,
    ),
    Detector(
        "openai_key",
        re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"),
        "OPENAI_KEY",
        _SECRET,
    ),
    Detector(
        "aws_access_key",
        re.compile(
            r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"
        ),
        "AWS_KEY",
        _SECRET,
    ),
    Detector(
        "github_token",
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,}"),
        "GITHUB_TOKEN",
        _SECRET,
    ),
    Detector(
        "google_api_key",
        re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "GOOGLE_KEY",
        _SECRET,
    ),
    Detector(
        "stripe_key",
        re.compile(r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}"),
        "STRIPE_KEY",
        _SECRET,
    ),
    Detector(
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |DSA |EC |PGP |OPENSSH )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |DSA |EC |PGP |OPENSSH )?PRIVATE KEY-----"
        ),
        "PRIVATE_KEY",
        _SECRET,
    ),
    Detector(
        "jwt",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "JWT",
        _SECRET,
    ),
    Detector(
        "db_connection_string",
        re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\"]{10,}"),
        "DB_URI",
        _SECRET,
    ),
    Detector(
        "bearer_token",
        re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{20,}"),
        "BEARER_TOKEN",
        _SECRET,
    ),
    Detector(
        "basic_auth",
        re.compile(r"Basic\s+[A-Za-z0-9+/=]{10,}"),
        "BASIC_AUTH",
        _SECRET,
    ),
    Detector(
        "sonarqube_token",
        re.compile(r"sq[upab]_[a-f0-9]{40}"),
        "SONAR_TOKEN",
        _SECRET,
    ),
    Detector(
        "jenkins_api_token",
        re.compile(r"\b11[a-f0-9]{32}\b"),
        "JENKINS_TOKEN",
        _SECRET,
    ),
    Detector(
        "ansible_vault",
        re.compile(r"\$ANSIBLE_VAULT;[0-9]+\.[0-9]+;AES256(?:;[a-zA-Z0-9_-]+)?"),
        "ANSIBLE_VAULT",
        _SECRET,
    ),
    Detector(
        "hashicorp_vault_token",
        re.compile(r"hv[sbr]\.[A-Za-z0-9_-]{24,}"),
        "VAULT_TOKEN",
        _SECRET,
    ),
    Detector(
        "email",
        re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
        "EMAIL",
        _IDENTIFIER,
    ),
]

# ---------------------------------------------------------------------------
# Skip-set for JSON walking
# ---------------------------------------------------------------------------

_SKIP_KEYS: frozenset[str] = frozenset(
    {
        "model",
        "role",
        "type",
        "stop_sequences",
        "temperature",
        "top_p",
        "max_tokens",
        "top_k",
        "stream",
        "metadata",
        "input_schema",
    }
)

# Keys that are only skipped inside tool definitions
_TOOL_SKIP_KEYS: frozenset[str] = frozenset({"name", "description"})


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def init(settings: Any) -> None:
    """Initialize the scrubber from application settings. Call once at startup."""
    global _mode, _hmac_key, _max_body_size
    _mode = settings.scrub_mode
    _max_body_size = settings.scrub_max_body_size
    key_hex = settings.scrub_hmac_key.get_secret_value()
    _hmac_key = bytes.fromhex(key_hex) if key_hex else b""
    if _mode != ScrubMode.OFF:
        logger.info(
            "Secret scrubber initialized: mode=%s, detectors=%d, max_body=%d",
            _mode.value,
            len(_DETECTORS),
            _max_body_size,
        )


def scrub(body: bytes) -> tuple[bytes, Counter[str]]:
    """Scrub secrets from a JSON request body.

    Returns (scrubbed_body, detector_name -> hit_count).
    If mode is OFF or body exceeds max size or body is not valid JSON,
    returns the original body unchanged with an empty counter.
    """
    counts: Counter[str] = Counter()

    if _mode == ScrubMode.OFF:
        return body, counts

    if len(body) > _max_body_size:
        logger.debug("Body size %d exceeds max %d, skipping scrub", len(body), _max_body_size)
        return body, counts

    try:
        data = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        logger.debug("Body is not valid JSON, passing through unchanged")
        return body, counts

    # Per-request memoization state
    memo: dict[tuple[str, str], str] = {}  # (placeholder_type, original) -> replacement
    type_counters: dict[str, int] = {}  # placeholder_type -> next counter

    _walk_and_scrub(data, counts, memo, type_counters, in_tool=False)

    scrubbed = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return scrubbed, counts


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _walk_and_scrub(
    obj: Any,
    counts: Counter[str],
    memo: dict[tuple[str, str], str],
    type_counters: dict[str, int],
    in_tool: bool,
) -> Any:
    """Recursively walk a parsed JSON structure and scrub string values."""
    if isinstance(obj, dict):
        # Detect if we're entering a tool definition
        obj_type = obj.get("type")
        is_image_source = (
            isinstance(obj_type, str)
            and obj_type == "base64"
            and "data" in obj
        )

        for key in obj:
            if key in _SKIP_KEYS:
                continue
            if in_tool and key in _TOOL_SKIP_KEYS:
                continue
            # Skip image source.data to avoid corrupting base64 images
            if is_image_source and key == "data":
                continue

            val = obj[key]
            child_in_tool = in_tool or (key == "tools")
            if isinstance(val, str):
                obj[key] = _scrub_string(val, counts, memo, type_counters)
            elif isinstance(val, (dict, list)):
                _walk_and_scrub(val, counts, memo, type_counters, in_tool=child_in_tool)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, str):
                obj[i] = _scrub_string(item, counts, memo, type_counters)
            elif isinstance(item, (dict, list)):
                _walk_and_scrub(item, counts, memo, type_counters, in_tool=in_tool)
    return obj


def _scrub_string(
    text: str,
    counts: Counter[str],
    memo: dict[tuple[str, str], str],
    type_counters: dict[str, int],
) -> str:
    """Apply all detectors to a single string value, in priority order."""
    for detector in _DETECTORS:

        def make_replacer(det: Detector):
            def replacer(match: re.Match[str]) -> str:
                original = match.group(0)
                key = (det.placeholder, original)
                if key in memo:
                    counts[det.name] += 1
                    return memo[key]

                if det.tier == _SECRET:
                    counter = type_counters.get(det.placeholder, 0) + 1
                    type_counters[det.placeholder] = counter
                    replacement = f"<{det.placeholder}_{counter}>"
                else:
                    # IDENTIFIER tier: HMAC pseudonym
                    normalized = original.strip().lower()
                    domain_input = f"{det.placeholder.lower()}:{normalized}"
                    digest = hmac.new(
                        _hmac_key,
                        domain_input.encode("utf-8"),
                        hashlib.sha256,
                    ).digest()
                    hex_tag = digest[:4].hex().upper()
                    replacement = f"<{det.placeholder}_HMAC:{hex_tag}>"

                memo[key] = replacement
                counts[det.name] += 1
                return replacement

            return replacer

        text = detector.pattern.sub(make_replacer(detector), text)

    return text
