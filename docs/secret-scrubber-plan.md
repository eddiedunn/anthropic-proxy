# Secret Scrubber Plan

## 1. Executive Summary

The secret scrubber adds pre-LLM secret detection and pseudonymization to `anthropic-proxy`, a ~430-line FastAPI reverse proxy sitting between Claude Code clients and `api.anthropic.com`. A single new module (`scrubber.py`) intercepts POST request bodies in `_proxy_inner()` between `body = await request.body()` and `client.build_request()`, replaces high-entropy secrets with typed counter placeholders (`<AWS_KEY_1>`), and replaces structured identifiers with HMAC-SHA256 pseudonyms (`<EMAIL_HMAC:A3F2C1D0>`). It uses zero new runtime dependencies (stdlib `hmac`, `hashlib`, `re`, `json` only), defaults to `off`, and is configured via 3 environment variables.

---

## 2. Configuration

### Settings Fields (added to `config.py`)

| Field | Type | Default | Env Var |
|---|---|---|---|
| `scrub_mode` | `ScrubMode` enum (`off`, `pseudonymize`) | `off` | `ANTHROPIC_PROXY_SCRUB_MODE` |
| `scrub_hmac_key` | `SecretStr` (hex-encoded, 64 chars) | `""` | `ANTHROPIC_PROXY_SCRUB_HMAC_KEY` |
| `scrub_max_body_size` | `int` (bytes) | `10_485_760` (10MB) | `ANTHROPIC_PROXY_SCRUB_MAX_BODY_SIZE` |

Key generation: `python3 -c "import secrets; print(secrets.token_hex(32))"`

### Mode Semantics

| Mode | Secrets | Identifiers | HMAC Key Required |
|---|---|---|---|
| `off` | Pass through | Pass through | No |
| `pseudonymize` | `<AWS_KEY_1>` (typed counter) | `<EMAIL_HMAC:A3F2C1D0>` (HMAC) | Yes |

### Startup Validation

1. If `scrub_mode` is `pseudonymize` and `scrub_hmac_key` is empty: raise `ValueError`, refuse to start.
2. If `scrub_hmac_key` is provided, validate it is exactly 64 hex characters.
3. If `scrub_mode` is `off` and `scrub_hmac_key` is set: log a `WARNING` (unused key).

### Code Sketch

```python
class ScrubMode(str, Enum):
    OFF = "off"
    PSEUDONYMIZE = "pseudonymize"

class Settings(BaseSettings):
    # ... existing fields ...
    scrub_mode: ScrubMode = ScrubMode.OFF
    scrub_hmac_key: SecretStr = SecretStr("")
    scrub_max_body_size: int = 10_485_760
```

---

## 3. Detector Registry

16 detectors, ordered most-specific-first for priority-based sequential replacement. `anthropic_key` before `openai_key` (both start `sk-`). `jwt` before `bearer_token` (JWT bearer should match as JWT).

| # | Name | Pattern | Placeholder | Tier |
|---|---|---|---|---|
| 1 | `anthropic_key` | `sk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}` | `ANTHROPIC_KEY` | SECRET |
| 2 | `openai_key` | `sk-(?:proj-\|svcacct-\|admin-)?[A-Za-z0-9_\-]{20,}` | `OPENAI_KEY` | SECRET |
| 3 | `aws_access_key` | `(?:A3T[A-Z0-9]\|AKIA\|AGPA\|AIDA\|AROA\|AIPA\|ANPA\|ANVA\|ASIA)[A-Z0-9]{16}` | `AWS_KEY` | SECRET |
| 4 | `github_token` | `(?:ghp\|gho\|ghu\|ghs\|ghr\|github_pat)_[A-Za-z0-9_]{36,}` | `GITHUB_TOKEN` | SECRET |
| 5 | `google_api_key` | `AIza[0-9A-Za-z\-_]{35}` | `GOOGLE_KEY` | SECRET |
| 6 | `stripe_key` | `(?:sk\|pk)_(?:live\|test)_[0-9a-zA-Z]{24,}` | `STRIPE_KEY` | SECRET |
| 7 | `private_key` | `-----BEGIN (?:RSA \|DSA \|EC \|PGP \|OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA \|DSA \|EC \|PGP \|OPENSSH )?PRIVATE KEY-----` | `PRIVATE_KEY` | SECRET |
| 8 | `jwt` | `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}` | `JWT` | SECRET |
| 9 | `db_connection_string` | `(?:postgres(?:ql)?\|mysql\|mongodb(?:\+srv)?\|redis\|amqp)://[^\s'"]{10,}` | `DB_URI` | SECRET |
| 10 | `bearer_token` | `Bearer\s+[A-Za-z0-9._~+/=-]{20,}` | `BEARER_TOKEN` | SECRET |
| 11 | `basic_auth` | `Basic\s+[A-Za-z0-9+/=]{10,}` | `BASIC_AUTH` | SECRET |
| 12 | `sonarqube_token` | `sq[upab]_[a-f0-9]{40}` | `SONAR_TOKEN` | SECRET |
| 13 | `jenkins_api_token` | `\b11[a-f0-9]{32}\b` | `JENKINS_TOKEN` | SECRET |
| 14 | `ansible_vault` | `\$ANSIBLE_VAULT;[0-9]+\.[0-9]+;AES256(?:;[a-zA-Z0-9_-]+)?` | `ANSIBLE_VAULT` | SECRET |
| 15 | `hashicorp_vault_token` | `hv[sbr]\.[A-Za-z0-9_-]{24,}` | `VAULT_TOKEN` | SECRET |
| 16 | `email` | `[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}` | `EMAIL` | IDENTIFIER |

### What Was Cut and Why

- **`phone`** -- matches version numbers, port ranges, numeric IDs. Highest false-positive risk.
- **`generic_secret_assignment`** -- matches code examples users ask Claude about. Actively harms the AI.
- **`slack_token`** -- niche, low prevalence in this context.
- **`ipv4`** -- matches version numbers in code. High false-positive risk in code-assistance context.

### What Was Added and Why

- **`sonarqube_token`** -- `sq[upab]_` prefix is unique to Sonar. Very low FP.
- **`jenkins_api_token`** -- `11` prefix + 32 hex chars. Low-medium FP.
- **`ansible_vault`** -- `$ANSIBLE_VAULT;` header is completely unambiguous. Very low FP.
- **`hashicorp_vault_token`** -- `hv[sbr].` prefix is unique to HashiCorp Vault. Very low FP.

---

## 4. Scrubber Engine

### Architecture

Single file: `src/anthropic_proxy/scrubber.py`. Detectors defined at the top as a list of named tuples or similar lightweight structures. Module-level `init(settings)` function called at startup, module-level `scrub(body) -> tuple[bytes, Counter[str]]` function called per request. This matches the codebase convention (`settings`, `metrics`, `_client` are all module-level state).

### JSON-Aware Skip-Set Walking

Parse the body with `json.loads()`. Walk ALL string values recursively, but skip known-safe keys:

**Skip set:** `model`, `role`, `type`, `stop_sequences`, `temperature`, `top_p`, `max_tokens`, `top_k`, `stream`, `metadata`, `name` (inside tool definitions), `description` (inside tool definitions), `input_schema`, `source.data` (in image blocks).

This is forward-compatible: when Anthropic adds new fields, string values in those fields get scrubbed by default. Only explicitly safe keys are skipped.

If `json.loads()` fails, log a `DEBUG` warning and pass the body through unchanged. The Anthropic Messages API is always JSON; non-JSON POST bodies are malformed or wrong-endpoint.

### Priority-Ordered Sequential Replacement

For each string value extracted from the JSON walk:

1. Iterate detectors in registry order (most specific first).
2. For each detector, call `re.sub(pattern, callback, text)`.
3. The callback generates the appropriate placeholder and records it in a per-request memo dict.
4. Because placeholders (`<AWS_KEY_1>`) use angle brackets and uppercase, they will not match subsequent detector patterns. This prevents double-replacement without needing span tracking, overlap resolution, or right-to-left offset management.

### Dual-Track Placeholder Strategy

**SECRET tier (high-entropy) -- typed counter placeholders:**
- Format: `<{TYPE}_{N}>` where N is a per-request, per-type monotonic counter.
- Same literal appearing twice in one request gets the same number (memoized via `dict[tuple[str, str], int]`).
- Counter resets per request. No cross-request correlation. Intentional.

**IDENTIFIER tier (structured) -- HMAC-SHA256 pseudonyms:**
- Format: `<{TYPE}_HMAC:{8_HEX}>` where hex chars are uppercase.
- Construction: `HMAC-SHA256(key, f"{type}:{normalized}".encode())`, truncated to 4 bytes, rendered as 8 uppercase hex chars.
- Input normalization: `strip().lower()` for emails. Domain-separated (`email:user@example.com`).
- Cross-request determinism: same identifier + same key = same pseudonym.

### Body Size Guard

If `len(body) > scrub_max_body_size`, skip scrubbing entirely. Pass through unchanged. This protects against pathological inputs (e.g., large base64-encoded files).

### Return Type

```python
def scrub(body: bytes) -> tuple[bytes, Counter[str]]:
    """Returns (scrubbed_body, detector_name -> hit_count)."""
```

`sum(counter.values())` gives total scrubbed items. Empty counter means nothing was scrubbed.

---

## 5. Proxy Integration

### Insertion Point

In `_proxy_inner()` in `main.py`, between line 303 (`request_bytes = len(body)`) and line 305 (`if settings.log_requests`):

```python
# Line 302-303 (existing):
body = await request.body()
request_bytes = len(body)

# NEW: scrub secrets before forwarding
if settings.scrub_mode != ScrubMode.OFF and request.method == "POST":
    body, scrub_counts = scrubber.scrub(body)
    if scrub_counts:
        metrics.scrub_total += sum(scrub_counts.values())
        metrics.scrub_requests += 1
        if settings.log_requests:
            logger.info(
                "scrubbed %d items (%s) from %s",
                sum(scrub_counts.values()),
                ", ".join(f"{k}={v}" for k, v in scrub_counts.items()),
                upstream_url,
            )

# Line 305 (existing):
if settings.log_requests and path != "health":
    ...
```

### Why This Location

1. **After `request.body()`:** body is fully buffered. No streaming concerns.
2. **Before `build_request()`:** scrubbed body is what reaches Anthropic.
3. **POST only:** GET/DELETE/OPTIONS carry no user content.
4. **Content-Length:** `httpx.build_request()` recalculates from `content=body`.

### Metrics

Add two fields to `ProxyMetrics`:

| Field | Type | Description |
|---|---|---|
| `scrub_total` | `int` | Total items scrubbed across all requests |
| `scrub_requests` | `int` | Number of requests that had any scrubbing |

Both added to `snapshot()`. Per-detector breakdown deferred to v2.

### Startup Initialization

In the module-level initialization section of `main.py`, after `settings = Settings()`:

```python
from . import scrubber
from .config import ScrubMode

scrubber.init(settings)
```

---

## 6. Testing Strategy

Single test file to start: `tests/test_scrubber.py`. Expand if it grows unwieldy.

### Test Categories

**A. Detector Correctness (parametrized):** At least 3 true-positive and 2 true-negative cases per detector. Edge cases: secrets at string boundaries, adjacent to JSON delimiters, known example values (`AKIAIOSFODNN7EXAMPLE`).

**B. No-Leakage Test:** Construct a body containing one instance of every detector type. Assert NONE of the original values survive in the scrubbed output. This is the critical safety net.

**C. JSON Structure Preservation:** Scrubbed output must be valid JSON. Skip-set keys (`model`, `max_tokens`, `temperature`) must be unchanged. Array lengths preserved. Image `source.data` untouched.

**D. HMAC Determinism:**
- Same email + same key = same pseudonym.
- Different emails = different pseudonyms.
- Different keys = different pseudonyms.
- Domain separation: same value with different type prefix = different pseudonym.

**E. Counter Memoization:** Same literal secret appearing twice in one request gets the same counter number.

**F. Mode Behavior:**
- `off`: body returned unchanged, empty counter.
- `pseudonymize` without key: startup failure.
- Body exceeding `scrub_max_body_size`: passed through unchanged.

**G. Non-JSON Handling:** Non-JSON body passed through unchanged with a debug log.

**H. Performance Sanity:** Scrubbing a typical 10KB body completes in under 5ms.

---

## 7. File Change Manifest

### New Files

| File | Purpose | Est. Lines |
|---|---|---|
| `src/anthropic_proxy/scrubber.py` | Detector registry, `init()`, `scrub()`, JSON walking, HMAC pseudonymization | 200-250 |
| `tests/test_scrubber.py` | All scrubber tests (detector correctness, leakage, JSON preservation, HMAC, modes) | 200-300 |

### Modified Files

| File | Changes | Est. Lines Changed |
|---|---|---|
| `src/anthropic_proxy/config.py` | Add `ScrubMode` enum, 3 settings fields | ~15 |
| `src/anthropic_proxy/main.py` | Import scrubber, call `init()`, insert scrub call, add 2 metrics fields to `ProxyMetrics` and `snapshot()` | ~15 |

### Files NOT Modified

| File | Reason |
|---|---|
| `pyproject.toml` | Zero new runtime dependencies. All stdlib. |
| `dashboard_html.py` | Dashboard integration deferred to v2. |
| Ansible templates | Manually add env vars for v1. |

### Total Scope Budget

~430-580 lines of new code, proportional to the existing ~430-line proxy.

---

## 8. Implementation Phases

### Phase 1: Config

Add `ScrubMode` enum and 3 settings fields to `config.py`. Add startup validation. Immediately testable in isolation.

**Depends on:** nothing.

### Phase 2: Scrubber

Create `scrubber.py`. Define the 16-detector registry at the top. Implement `init(settings)` and `scrub(body)`. JSON-aware skip-set walking, priority-ordered `re.sub()` replacement, dual-track placeholders, HMAC pseudonymization, body size guard.

**Depends on:** Phase 1 (needs `Settings` with scrub fields).

### Phase 3: Integration

Import scrubber in `main.py`. Call `scrubber.init(settings)` at startup. Insert the scrub call in `_proxy_inner()` between lines 303-305. Add `scrub_total` and `scrub_requests` to `ProxyMetrics` and `snapshot()`.

**Depends on:** Phases 1-2.

### Phase 4: Tests

Write `tests/test_scrubber.py` covering all categories from Section 6. Can begin in parallel with Phase 2 (test-first) but must validate against final implementation.

**Depends on:** Phases 1-2 (for imports).

---

## 9. Deferred to V2

- `redact` mode (scrubbing without an HMAC key)
- Allowlist patterns (`scrub_allowlist_patterns`)
- Detector enable/disable configuration (`scrub_detectors`, `scrub_disabled_detectors`)
- `scrub_hmac_key_id` for audit correlation
- Per-detector metrics breakdown in dashboard
- Dashboard integration (`dashboard_html.py` changes)
- `bytes_removed` metric
- Phone number, IPv4, generic secret assignment, Slack token detectors
- Entropy-based generic secret detection
- Ansible deployment template changes

---

## 10. Risk Register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Regex ReDoS on crafted input** | Low | High (proxy hangs) | All patterns use prefix-based matching with bounded quantifiers. No nested quantifiers or backreferences. Test with adversarial inputs. |
| **False positives on code examples** | Medium | Low (model sees placeholder instead of example) | Acceptable tradeoff. `generic_secret_assignment` was cut specifically to avoid this. Remaining detectors all have structural prefixes. |
| **False positives on model/API fields** | Low | High (breaks API call) | Skip-set JSON walking ensures `model`, `temperature`, `stop_sequences`, etc. are never scrubbed. |
| **Base64 image data triggers detectors** | Medium | High (corrupts image) | Skip `source.data` fields in image content blocks during JSON walk. |
| **Content-Length mismatch after scrubbing** | Low | Low | `httpx.build_request()` recalculates `Content-Length` from `content` parameter. |
| **HMAC key leaked in logs/traces** | Low | Critical | `pydantic.SecretStr` prevents repr leakage. Never include key in log statements. |
| **Performance on large bodies** | Low | Medium | `scrub_max_body_size` guard (default 10MB). Pre-compiled regex. Target <5ms for typical requests. |
| **Non-JSON request bodies** | Low | None | Pass through unchanged with debug log. No corruption risk. |
| **Placeholder injection by adversarial input** | Low | Low | No de-pseudonymization step exists. Injected placeholders have no effect. |
| **HMAC truncation collisions (4 bytes = 32 bits)** | Low | Low | ~4 billion buckets. Collisions are cosmetic (two different emails get same pseudonym), not a security issue. |
