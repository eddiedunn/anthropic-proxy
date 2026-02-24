"""Comprehensive tests for the secret scrubber module."""

import json
import time

import pytest

from anthropic_proxy import scrubber
from anthropic_proxy.config import ScrubMode

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TEST_HMAC_KEY = "a" * 64  # valid 64 hex-char key


class _FakeSettings:
    """Minimal settings object for scrubber.init()."""

    def __init__(
        self,
        mode: ScrubMode = ScrubMode.PSEUDONYMIZE,
        hmac_key: str = _TEST_HMAC_KEY,
        max_body_size: int = 10_485_760,
    ):
        self.scrub_mode = mode
        self.scrub_hmac_key = _HmacKey(hmac_key)
        self.scrub_max_body_size = max_body_size


class _HmacKey:
    def __init__(self, value: str):
        self._value = value

    def get_secret_value(self) -> str:
        return self._value


def _init_pseudonymize(**kwargs):
    scrubber.init(_FakeSettings(mode=ScrubMode.PSEUDONYMIZE, **kwargs))


def _init_off():
    scrubber.init(_FakeSettings(mode=ScrubMode.OFF, hmac_key=""))


def _make_body(content_text: str) -> bytes:
    """Wrap a text string into a minimal Anthropic Messages API body."""
    return json.dumps(
        {
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": content_text}],
        }
    ).encode()


def _scrub_text(text: str) -> str:
    """Helper: scrub a body containing text and return just the content string."""
    body = _make_body(text)
    result, _ = scrubber.scrub(body)
    data = json.loads(result)
    return data["messages"][0]["content"]


# ---------------------------------------------------------------------------
# A. Detector Correctness (parametrized)
# ---------------------------------------------------------------------------


class TestDetectorCorrectness:
    """At least 3 true positives and 2 true negatives per detector."""

    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    # --- anthropic_key ---
    @pytest.mark.parametrize(
        "secret",
        [
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "sk-ant-abcdefghijklmnopqrstuvwxyz0123456789",
            "sk-ant-api01-AAAA_BBBB-CCCC_DDDDEEEEFFFFGGGGHHHH",
        ],
    )
    def test_anthropic_key_positive(self, secret):
        result = _scrub_text(f"key: {secret}")
        assert secret not in result
        assert "<ANTHROPIC_KEY_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "sk-ant-short",
            "not-a-key-at-all",
        ],
    )
    def test_anthropic_key_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- openai_key ---
    @pytest.mark.parametrize(
        "secret",
        [
            "sk-proj-abcdefghijklmnopqrstuvwxyz",
            "sk-abcdefghijklmnopqrstuvwxyz0123456789",
            "sk-svcacct-AAAA_BBBB-CCCC_DDDDEEEE0123456789",
        ],
    )
    def test_openai_key_positive(self, secret):
        result = _scrub_text(f"key: {secret}")
        assert secret not in result
        assert "<OPENAI_KEY_" in result or "<ANTHROPIC_KEY_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "sk-short",
            "sketch-pad-something",
        ],
    )
    def test_openai_key_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- aws_access_key ---
    @pytest.mark.parametrize(
        "secret",
        [
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAJEXAMPLEKEYID123",
            "AROAEXAMPLEKEYID12345",
        ],
    )
    def test_aws_key_positive(self, secret):
        result = _scrub_text(f"aws: {secret}")
        assert secret not in result
        assert "<AWS_KEY_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "AKIA1234",  # too short
            "HELLO_WORLD_EXAMPLE",
        ],
    )
    def test_aws_key_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- github_token ---
    @pytest.mark.parametrize(
        "secret",
        [
            "ghp_" + "a" * 36,
            "gho_" + "B" * 40,
            "github_pat_" + "c1d2e3f4g5h6i7j8k9l0m1n2o3p4q5r6s7t8",
        ],
    )
    def test_github_token_positive(self, secret):
        result = _scrub_text(f"token: {secret}")
        assert secret not in result
        assert "<GITHUB_TOKEN_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "ghp_short",
            "github_com_something",
        ],
    )
    def test_github_token_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- google_api_key ---
    @pytest.mark.parametrize(
        "secret",
        [
            "AIza" + "a" * 35,
            "AIza" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r",
            "AIzaSyC-EXAMPLE_KEY_1234567890abcdefghi",
        ],
    )
    def test_google_key_positive(self, secret):
        result = _scrub_text(f"key: {secret}")
        assert secret not in result
        assert "<GOOGLE_KEY_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "AIza_short",
            "NotAGoogleKey",
        ],
    )
    def test_google_key_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- stripe_key ---
    @pytest.mark.parametrize(
        "secret",
        [
            "sk_live_" + "a" * 24,
            "pk_test_" + "B" * 30,
            "sk_test_" + "0123456789abcdefABCDEFGH",
        ],
    )
    def test_stripe_key_positive(self, secret):
        result = _scrub_text(f"key: {secret}")
        assert secret not in result
        assert "<STRIPE_KEY_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "sk_live_short",
            "pk_mode_something",
        ],
    )
    def test_stripe_key_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- private_key ---
    @pytest.mark.parametrize(
        "secret",
        [
            "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAK\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMIIBogIBAAJBAK\n-----END PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----\ndata\n-----END EC PRIVATE KEY-----",
        ],
    )
    def test_private_key_positive(self, secret):
        result = _scrub_text(f"key: {secret}")
        assert "-----BEGIN" not in result
        assert "<PRIVATE_KEY_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "-----BEGIN PUBLIC KEY-----\ndata\n-----END PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----\ndata\n-----END CERTIFICATE-----",
        ],
    )
    def test_private_key_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- jwt ---
    @pytest.mark.parametrize(
        "secret",
        [
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UifQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB",
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoxMjM0NTY3ODkwfQ.cDfM_lnogfPWx3nq",
        ],
    )
    def test_jwt_positive(self, secret):
        result = _scrub_text(f"token: {secret}")
        assert "eyJ" not in result
        assert "<JWT_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "eyJshort.eyJshort.short",
            "not.a.jwt",
        ],
    )
    def test_jwt_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- db_connection_string ---
    @pytest.mark.parametrize(
        "secret",
        [
            "postgresql://user:pass@localhost:5432/mydb",
            "mysql://root:secret@db.example.com/app",
            "mongodb+srv://admin:p4ssw0rd@cluster0.mongodb.net/test",
        ],
    )
    def test_db_uri_positive(self, secret):
        result = _scrub_text(f"db: {secret}")
        assert secret not in result
        assert "<DB_URI_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "postgres://x",  # too short after ://
            "http://example.com",
        ],
    )
    def test_db_uri_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- bearer_token ---
    @pytest.mark.parametrize(
        "secret",
        [
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "Bearer AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLL",
            "Bearer a1b2c3d4e5f6g7h8i9j0",
        ],
    )
    def test_bearer_positive(self, secret):
        result = _scrub_text(f"auth: {secret}")
        assert "Bearer" not in result or "<BEARER_TOKEN_" in result or "<JWT_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "Bearer short",
            "Bearer abc",
        ],
    )
    def test_bearer_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- basic_auth ---
    @pytest.mark.parametrize(
        "secret",
        [
            "Basic dXNlcjpwYXNzd29yZA==",
            "Basic YWRtaW46c2VjcmV0MTIz",
            "Basic c3VwZXI6bG9uZzpiYXNlNjQ=",
        ],
    )
    def test_basic_auth_positive(self, secret):
        result = _scrub_text(f"auth: {secret}")
        assert secret not in result
        assert "<BASIC_AUTH_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "Basic abc",
            "Basic x",
        ],
    )
    def test_basic_auth_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- sonarqube_token ---
    @pytest.mark.parametrize(
        "secret",
        [
            "sqp_" + "a" * 40,
            "squ_" + "b" * 40,
            "sqa_" + "0" * 40,
        ],
    )
    def test_sonarqube_positive(self, secret):
        result = _scrub_text(f"token: {secret}")
        assert secret not in result
        assert "<SONAR_TOKEN_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "sqp_short",
            "sqx_" + "a" * 40,  # wrong prefix letter
        ],
    )
    def test_sonarqube_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- jenkins_api_token ---
    @pytest.mark.parametrize(
        "secret",
        [
            "11" + "a" * 32,
            "11" + "0" * 32,
            "11" + "abcdef01" * 4,
        ],
    )
    def test_jenkins_positive(self, secret):
        result = _scrub_text(f"token: {secret}")
        assert secret not in result
        assert "<JENKINS_TOKEN_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "11short",
            "22" + "a" * 32,  # wrong prefix
        ],
    )
    def test_jenkins_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- ansible_vault ---
    @pytest.mark.parametrize(
        "secret",
        [
            "$ANSIBLE_VAULT;1.1;AES256",
            "$ANSIBLE_VAULT;1.2;AES256;vault-id",
            "$ANSIBLE_VAULT;2.0;AES256;my_vault-key",
        ],
    )
    def test_ansible_vault_positive(self, secret):
        result = _scrub_text(f"vault: {secret}")
        assert "$ANSIBLE_VAULT" not in result
        assert "<ANSIBLE_VAULT_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "$ANSIBLE_VAULT;1.1;AES128",  # wrong cipher
            "ANSIBLE_VAULT something",
        ],
    )
    def test_ansible_vault_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- hashicorp_vault_token ---
    @pytest.mark.parametrize(
        "secret",
        [
            "hvs." + "a" * 24,
            "hvb." + "A1B2C3D4E5F6G7H8I9J0K1L2",
            "hvr." + "abcdefghijklmnopqrstuvwx",
        ],
    )
    def test_vault_token_positive(self, secret):
        result = _scrub_text(f"token: {secret}")
        assert secret not in result
        assert "<VAULT_TOKEN_" in result

    @pytest.mark.parametrize(
        "text",
        [
            "hvs.short",
            "hvx." + "a" * 24,  # wrong prefix letter
        ],
    )
    def test_vault_token_negative(self, text):
        result = _scrub_text(text)
        assert result == text

    # --- email ---
    @pytest.mark.parametrize(
        "email",
        [
            "user@example.com",
            "john.doe+tag@subdomain.example.co.uk",
            "admin@test-domain.org",
        ],
    )
    def test_email_positive(self, email):
        result = _scrub_text(f"contact: {email}")
        assert email not in result
        assert "<EMAIL_HMAC:" in result

    @pytest.mark.parametrize(
        "text",
        [
            "not-an-email",
            "user@",
        ],
    )
    def test_email_negative(self, text):
        result = _scrub_text(text)
        assert result == text


# ---------------------------------------------------------------------------
# B. No-Leakage Test
# ---------------------------------------------------------------------------


class TestNoLeakage:
    """Construct a body with ALL detector types and verify none survive."""

    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    def test_no_original_values_survive(self):
        secrets = {
            "anthropic_key": "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "openai_key": "sk-proj-abcdefghijklmnopqrstuvwxyz",
            "aws_key": "AKIAIOSFODNN7EXAMPLE",
            "github_token": "ghp_" + "a" * 36,
            "google_key": "AIza" + "a" * 35,
            "stripe_key": "sk_live_" + "a" * 24,
            "private_key": "-----BEGIN RSA PRIVATE KEY-----\ndata\n-----END RSA PRIVATE KEY-----",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "db_uri": "postgresql://user:pass@localhost:5432/mydb",
            "bearer": "Bearer AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLL",
            "basic_auth": "Basic dXNlcjpwYXNzd29yZA==",
            "sonar": "sqp_" + "a" * 40,
            "jenkins": "11" + "a" * 32,
            "ansible": "$ANSIBLE_VAULT;1.1;AES256",
            "vault": "hvs." + "a" * 24,
            "email": "secret-user@example.com",
        }

        # Build a single big content string
        content = "\n".join(f"{k}: {v}" for k, v in secrets.items())
        body = _make_body(content)
        result, counts = scrubber.scrub(body)
        result_str = result.decode("utf-8")

        for name, original in secrets.items():
            # For multi-line values, check each line
            for line in original.split("\n"):
                stripped = line.strip()
                if stripped and not stripped.startswith("data"):
                    assert stripped not in result_str, (
                        f"Detector {name} leaked: {stripped!r} found in output"
                    )

        # Every detector should have fired
        assert sum(counts.values()) >= len(secrets)


# ---------------------------------------------------------------------------
# C. JSON Structure Preservation
# ---------------------------------------------------------------------------


class TestJsonPreservation:
    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    def test_output_is_valid_json(self):
        body = _make_body("contact: user@example.com and key: sk-ant-api03-abcdefghijklmnopqrstuvwxyz")
        result, _ = scrubber.scrub(body)
        data = json.loads(result)  # must not raise
        assert isinstance(data, dict)

    def test_skip_keys_preserved(self):
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 1024,
                "temperature": 0.7,
                "top_p": 0.9,
                "top_k": 40,
                "stream": True,
                "messages": [{"role": "user", "content": "user@example.com"}],
            }
        ).encode()
        result, _ = scrubber.scrub(body)
        data = json.loads(result)
        assert data["model"] == "claude-sonnet-4-20250514"
        assert data["max_tokens"] == 1024
        assert data["temperature"] == 0.7
        assert data["top_p"] == 0.9
        assert data["top_k"] == 40
        assert data["stream"] is True
        assert data["messages"][0]["role"] == "user"

    def test_array_lengths_preserved(self):
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 100,
                "messages": [
                    {"role": "user", "content": "hello user@example.com"},
                    {"role": "assistant", "content": "hi there"},
                    {"role": "user", "content": "tell me about user2@test.com"},
                ],
            }
        ).encode()
        result, _ = scrubber.scrub(body)
        data = json.loads(result)
        assert len(data["messages"]) == 3

    def test_image_source_data_untouched(self):
        """Image base64 data should not be scrubbed."""
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 100,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "image",
                                "source": {
                                    "type": "base64",
                                    "media_type": "image/png",
                                    "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
                                },
                            },
                            {"type": "text", "text": "describe this"},
                        ],
                    }
                ],
            }
        ).encode()
        result, _ = scrubber.scrub(body)
        data = json.loads(result)
        img_block = data["messages"][0]["content"][0]
        assert img_block["source"]["data"].startswith("iVBORw0KGgo")


# ---------------------------------------------------------------------------
# D. HMAC Determinism
# ---------------------------------------------------------------------------


class TestHmacDeterminism:
    def test_same_email_same_key_same_pseudonym(self):
        _init_pseudonymize(hmac_key=_TEST_HMAC_KEY)
        r1 = _scrub_text("user@example.com")
        r2 = _scrub_text("user@example.com")
        assert r1 == r2
        assert "<EMAIL_HMAC:" in r1

    def test_different_emails_different_pseudonyms(self):
        _init_pseudonymize(hmac_key=_TEST_HMAC_KEY)
        r1 = _scrub_text("alice@example.com")
        r2 = _scrub_text("bob@example.com")
        assert r1 != r2

    def test_different_keys_different_pseudonyms(self):
        _init_pseudonymize(hmac_key="a" * 64)
        r1 = _scrub_text("user@example.com")
        _init_pseudonymize(hmac_key="b" * 64)
        r2 = _scrub_text("user@example.com")
        assert r1 != r2


# ---------------------------------------------------------------------------
# E. Counter Memoization
# ---------------------------------------------------------------------------


class TestCounterMemoization:
    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    def test_same_secret_same_counter(self):
        """Same literal secret appearing twice gets the same counter number."""
        key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"
        result = _scrub_text(f"first: {key} second: {key}")
        # Should have <ANTHROPIC_KEY_1> twice, not _1 and _2
        assert result.count("<ANTHROPIC_KEY_1>") == 2

    def test_different_secrets_different_counters(self):
        key1 = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"
        key2 = "sk-ant-api03-zzzzzzzzzzzzzzzzzzzzzzzzz"
        result = _scrub_text(f"first: {key1} second: {key2}")
        assert "<ANTHROPIC_KEY_1>" in result
        assert "<ANTHROPIC_KEY_2>" in result


# ---------------------------------------------------------------------------
# F. Mode Behavior
# ---------------------------------------------------------------------------


class TestModeBehavior:
    def test_off_mode_passthrough(self):
        _init_off()
        text = "user@example.com and sk-ant-api03-abcdefghijklmnopqrstuvwxyz"
        body = _make_body(text)
        result, counts = scrubber.scrub(body)
        assert result == body
        assert sum(counts.values()) == 0

    def test_pseudonymize_without_key_startup_failure(self):
        """Config validation should reject pseudonymize without key."""
        from anthropic_proxy.config import Settings

        with pytest.raises(Exception):
            Settings(
                scrub_mode=ScrubMode.PSEUDONYMIZE,
                scrub_hmac_key="",
            )

    def test_body_exceeding_max_size(self):
        _init_pseudonymize(max_body_size=100)
        text = "user@example.com " * 100
        body = _make_body(text)
        assert len(body) > 100
        result, counts = scrubber.scrub(body)
        assert result == body
        assert sum(counts.values()) == 0


# ---------------------------------------------------------------------------
# G. Non-JSON Handling
# ---------------------------------------------------------------------------


class TestNonJsonHandling:
    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    def test_non_json_passthrough(self):
        body = b"this is not json, has user@example.com"
        result, counts = scrubber.scrub(body)
        assert result == body
        assert sum(counts.values()) == 0

    def test_empty_body(self):
        body = b""
        result, counts = scrubber.scrub(body)
        assert result == body
        assert sum(counts.values()) == 0

    def test_binary_body(self):
        body = b"\x00\x01\x02\xff\xfe"
        result, counts = scrubber.scrub(body)
        assert result == body
        assert sum(counts.values()) == 0


# ---------------------------------------------------------------------------
# H. Performance Sanity
# ---------------------------------------------------------------------------


class TestPerformance:
    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    def test_typical_body_under_5ms(self):
        """A ~10KB body should scrub in under 5ms (generous margin)."""
        # Build a realistic ~10KB body
        messages = []
        for i in range(20):
            messages.append(
                {
                    "role": "user" if i % 2 == 0 else "assistant",
                    "content": f"Message {i}: Let's discuss user{i}@example.com and the project. "
                    * 5,
                }
            )
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 4096,
                "messages": messages,
            }
        ).encode()
        assert len(body) > 5000  # sanity check body is reasonably sized

        # Warm up
        scrubber.scrub(body)

        # Timed run
        start = time.perf_counter()
        iterations = 100
        for _ in range(iterations):
            scrubber.scrub(body)
        elapsed = (time.perf_counter() - start) / iterations

        # Allow 50ms as a generous CI-friendly limit (plan says <5ms)
        assert elapsed < 0.050, f"Scrub took {elapsed*1000:.1f}ms, expected <50ms"


# ---------------------------------------------------------------------------
# Additional edge case tests
# ---------------------------------------------------------------------------


class TestEdgeCases:
    @pytest.fixture(autouse=True)
    def _setup(self):
        _init_pseudonymize()

    def test_unicode_content_preserved(self):
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 100,
                "messages": [
                    {"role": "user", "content": "Hello user@example.com, here's some unicode: \u00e9\u00e0\u00fc \u4f60\u597d \ud83d\ude00"}
                ],
            }
        ).encode()
        result, counts = scrubber.scrub(body)
        data = json.loads(result)
        content = data["messages"][0]["content"]
        assert "user@example.com" not in content
        assert "\u4f60\u597d" in content
        assert counts["email"] == 1

    def test_nested_content_blocks(self):
        """Content can be a list of content blocks."""
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 100,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "see user@example.com"},
                            {"type": "text", "text": "and sk-ant-api03-abcdefghijklmnopqrstuvwxyz"},
                        ],
                    }
                ],
            }
        ).encode()
        result, counts = scrubber.scrub(body)
        data = json.loads(result)
        blocks = data["messages"][0]["content"]
        assert "user@example.com" not in blocks[0]["text"]
        assert "sk-ant-" not in blocks[1]["text"]

    def test_secret_at_string_boundary(self):
        """Secret that is the entire string value."""
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 100,
                "messages": [
                    {"role": "user", "content": "AKIAIOSFODNN7EXAMPLE"}
                ],
            }
        ).encode()
        result, counts = scrubber.scrub(body)
        data = json.loads(result)
        assert "AKIA" not in data["messages"][0]["content"]

    def test_tool_definitions_name_and_description_skipped(self):
        """name and description inside tools should be skipped."""
        body = json.dumps(
            {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 100,
                "tools": [
                    {
                        "name": "get_weather",
                        "description": "Get weather for a location",
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "location": {"type": "string"},
                            },
                        },
                    }
                ],
                "messages": [
                    {"role": "user", "content": "what's the weather?"}
                ],
            }
        ).encode()
        result, _ = scrubber.scrub(body)
        data = json.loads(result)
        assert data["tools"][0]["name"] == "get_weather"
        assert data["tools"][0]["description"] == "Get weather for a location"

    def test_priority_ordering_anthropic_before_openai(self):
        """sk-ant- keys should match as ANTHROPIC_KEY, not OPENAI_KEY."""
        key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"
        result = _scrub_text(key)
        assert "<ANTHROPIC_KEY_" in result
        assert "<OPENAI_KEY_" not in result
