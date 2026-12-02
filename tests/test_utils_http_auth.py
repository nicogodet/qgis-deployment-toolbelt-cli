#! python3  # noqa: E265

"""Usage from the repo root folder:

.. code-block:: bash

    python -m pytest tests/test_utils_http_auth.py
"""

# 3rd party
import pytest
from pydantic import ValidationError
from requests import Request

# project
from qgis_deployment_toolbelt.utils.http_auth import AuthEntry, HeaderAuth
from qgis_deployment_toolbelt.utils.redaction import redact_text


def test_header_auth_sets_header():
    """Test that the header is set on the prepared request."""
    request = Request("GET", "https://example.com/x", auth=HeaderAuth("X-Token", "abc"))
    assert request.prepare().headers["X-Token"] == "abc"


def test_header_auth_equality():
    """Test equality on (name, value)."""
    assert HeaderAuth("A", "b") == HeaderAuth("A", "b")
    assert HeaderAuth("A", "b") != HeaderAuth("A", "c")
    assert HeaderAuth("A", "b") != HeaderAuth("B", "b")
    assert HeaderAuth("A", "b") != "b"


def test_header_auth_value_is_redacted():
    """Test that the value is registered as a secret on construction."""
    HeaderAuth("Authorization", "Bearer super-secret-token")
    assert redact_text("sent Bearer super-secret-token end") == "sent *** end"


ENTRY = {
    "id": "depot-isl",
    "url": "https://sig.exemple.fr/qgis/plugins",
    "type": "basic",
}


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://sig.exemple.fr/qgis/plugins/a.1.0.zip", True),
        ("https://SIG.exemple.fr:443/qgis/plugins/sub/a.zip?x=1", True),
        ("https://sig.exemple.fr/qgis/plugins", True),
        ("https://sig.exemple.fr/qgis/plugins-public/a.zip", False),
        ("https://sig.exemple.fr/qgis/a.zip", False),
        ("http://sig.exemple.fr/qgis/plugins/a.zip", False),
        ("https://sig.exemple.fr:8443/qgis/plugins/a.zip", False),
        ("https://sig.exemple.fr.evil.com/qgis/plugins/a.zip", False),
        ("https://sig.exemple.fr@evil.com/qgis/plugins/a.zip", False),
        ("https://sig.exemple.fr/qgis/plugins/../secret/a.zip", False),
        ("https://sig.exemple.fr/qgis/plugins/%2E%2e/a.zip", False),
        ("https://sig.exemple.fr:abc/qgis/plugins/a.zip", False),
        ("not a url", False),
    ],
)
def test_entry_matches(url, expected):
    """Test the URL matching, including the hostile cases."""
    assert AuthEntry(**ENTRY).matches(url) is expected


def test_entry_matches_ipv6_loopback():
    """Test that an IPv6 literal host is matched."""
    entry = AuthEntry(**{**ENTRY, "url": "http://[::1]:8080/"})
    assert entry.matches("http://[::1]:8080/a.zip") is True
    assert entry.matches("http://[::1]:8081/a.zip") is False


def test_entry_match_length():
    """Test the length of the normalized path."""
    assert AuthEntry(**ENTRY).match_length == len("/qgis/plugins/")
    assert AuthEntry(**{**ENTRY, "url": "https://sig.exemple.fr"}).match_length == 1


def test_env_prefix():
    """Test the environment variable prefix."""
    assert AuthEntry(**ENTRY).env_prefix == "QDT_AUTH_DEPOT_ISL"


@pytest.mark.parametrize(
    "bad",
    [
        {**ENTRY, "url": "ftp://sig.exemple.fr/"},
        {**ENTRY, "url": "https://u:p@sig.exemple.fr/"},
        {**ENTRY, "url": "https://sig.exemple.fr/?a=1"},
        {**ENTRY, "url": "http://sig.exemple.fr/"},
        {**ENTRY, "id": "1bad id"},
        {**ENTRY, "type": "oauth2"},
        {**ENTRY, "header": "X-Token"},  # header without type header
        {**ENTRY, "type": "header"},  # missing header
        {**ENTRY, "type": "header", "header": "Authorization"},
        {**ENTRY, "type": "header", "header": "authorization"},
        {**ENTRY, "type": "header", "header": "Host"},
        {**ENTRY, "type": "header", "header": "Cookie"},
        {**ENTRY, "type": "header", "header": "X Token"},
        {**ENTRY, "unknown": 1},
    ],
)
def test_entry_rejected(bad):
    """Test that invalid entries are rejected."""
    with pytest.raises(ValidationError):
        AuthEntry(**bad)


@pytest.mark.parametrize(
    "ok",
    [
        {**ENTRY, "url": "http://localhost:8080/"},
        {**ENTRY, "url": "http://sig.exemple.fr/", "allow_insecure": True},
        {**ENTRY, "type": "header", "header": "DEPLOY-TOKEN"},
    ],
)
def test_entry_accepted(ok):
    """Test that valid entries are accepted."""
    AuthEntry(**ok)


P = "https://sig.exemple.fr"


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.com\\@sig.exemple.fr/qgis/plugins/a",
        f"{P}/qgis/plugins/x%2F..%2F..%2Fsecret",
        f"{P}/qgis/plugins/x%5C..%5C..%5Csecret",
        f"{P}/qgis/plugins/..;/secret",
        f"{P}/qgis/plugins/..%3B/secret",
        f"{P}/qgis/plugins/..%20/secret",
        f"{P}/qgis/plugins/..%09/x",
        f"{P}/qgis/plugins/..%00/x",
        f"{P}/qgis/plugins/.%0A./x",
        f"{P}/qgis/plugins/%252e%252e/secret",
        f"{P}/qgis/plugins/a\tb.zip",
        "https://sig.exe\tmple.fr/qgis/plugins/a.zip",
        "https://sig.exemple.fr:443@evil.com/qgis/plugins/a.zip",
        "https://sig.exemple.fr%40evil.com/qgis/plugins/a.zip",
        None,
        123,
        b"https://sig.exemple.fr/qgis/plugins/a.zip",
    ],
)
def test_entry_does_not_match_parser_tricks(url):
    """Test that parser differentials and prefix escapes never match."""
    assert AuthEntry(**ENTRY).matches(url) is False


@pytest.mark.parametrize(
    "url",
    [
        "https://bob:pw@sig.exemple.fr/qgis/plugins/a.zip",
        f"{P}/qgis/plugins/my%20plugin.1.0.zip",
        f"{P}/qgis/plugins/a..b/c.zip",
        f"{P}/qgis/plugins/v1.0;rev=2/a.zip",
    ],
)
def test_entry_matches_benign_urls(url):
    """Test that legitimate unusual URLs still match."""
    assert AuthEntry(**ENTRY).matches(url) is True
