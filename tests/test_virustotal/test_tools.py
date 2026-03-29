"""Tests for VirusTotal tool functions using respx mocks."""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import respx

from secmcp_shared.audit import AuditLogger
from secmcp_shared.errors import InputValidationError
from secmcp_virustotal.rate_limit import TokenBucketRateLimiter
from secmcp_virustotal.tools import (
    validate_domain,
    validate_hash,
    validate_ip,
    validate_url,
)

# ============================================================
# Input validation tests
# ============================================================


class TestValidateHash:
    def test_valid_md5(self):
        assert validate_hash("d41d8cd98f00b204e9800998ecf8427e") == "d41d8cd98f00b204e9800998ecf8427e"

    def test_valid_sha1(self):
        h = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        assert validate_hash(h) == h

    def test_valid_sha256(self):
        h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert validate_hash(h) == h

    def test_rejects_invalid_length(self):
        with pytest.raises(InputValidationError, match="Invalid hash length"):
            validate_hash("a" * 31)

    def test_rejects_non_hex(self):
        with pytest.raises(InputValidationError, match="non-hexadecimal"):
            validate_hash("g" * 64)

    def test_rejects_empty(self):
        with pytest.raises(InputValidationError, match="Invalid hash length"):
            validate_hash("")

    def test_accepts_uppercase_hex(self):
        assert validate_hash("D41D8CD98F00B204E9800998ECF8427E") == "D41D8CD98F00B204E9800998ECF8427E"


class TestValidateIP:
    def test_valid_ipv4(self):
        assert validate_ip("8.8.8.8") == "8.8.8.8"

    def test_valid_ipv6(self):
        assert validate_ip("::1") == "::1"

    def test_rejects_invalid(self):
        with pytest.raises(InputValidationError, match="Invalid IP"):
            validate_ip("999.999.999.999")

    def test_rejects_hostname(self):
        with pytest.raises(InputValidationError):
            validate_ip("example.com")


class TestValidateDomain:
    def test_valid_domain(self):
        assert validate_domain("example.com") == "example.com"

    def test_valid_subdomain(self):
        assert validate_domain("sub.example.com") == "sub.example.com"

    def test_rejects_invalid(self):
        with pytest.raises(InputValidationError, match="Invalid domain"):
            validate_domain("not a domain!")

    def test_rejects_ip(self):
        with pytest.raises(InputValidationError):
            validate_domain("8.8.8.8")

    def test_rejects_single_label(self):
        with pytest.raises(InputValidationError):
            validate_domain("localhost")


class TestValidateUrl:
    def test_valid_https(self):
        assert validate_url("https://example.com") == "https://example.com"

    def test_valid_http(self):
        assert validate_url("http://example.com/path") == "http://example.com/path"

    def test_rejects_no_scheme(self):
        with pytest.raises(InputValidationError, match="must start with"):
            validate_url("example.com")

    def test_rejects_ftp(self):
        with pytest.raises(InputValidationError, match="must start with"):
            validate_url("ftp://example.com")
