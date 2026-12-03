#! python3  # noqa: E265

"""Usage from the repo root folder:

.. code-block:: bash

    python -m pytest tests/test_utils_http_auth.py
"""

# standard library
import base64
from collections.abc import Iterator
from pathlib import Path

# 3rd party
import pytest
from pydantic import ValidationError
from pytest_httpserver import HTTPServer
from requests import Request
from requests.auth import HTTPBasicAuth
from werkzeug import Request as WerkzeugRequest, Response as WerkzeugResponse

# project
from qgis_deployment_toolbelt.utils.file_downloader import get_http_session
from qgis_deployment_toolbelt.utils.http_auth import (
    AuthEntry,
    AuthRegistry,
    HeaderAuth,
    QdtAuth,
    auth_setting_prefix,
    configure_auth_registry,
    entries_from_environment,
    get_auth_registry,
    machine_auth_prefixes,
    parse_auth_entries,
)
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
        {**ENTRY, "type": "header", "header": "Content-Length"},
        {**ENTRY, "type": "header", "header": "transfer-encoding"},
        {**ENTRY, "type": "header", "header": "Connection"},
        {**ENTRY, "type": "header", "header": "TE"},
        {**ENTRY, "type": "header", "header": "Proxy-Authorization"},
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


# #############################################################################
# ########## Registry ##############
# ##################################


def test_longest_prefix_wins():
    registry = AuthRegistry(
        [
            AuthEntry(id="host", url="https://h.tld/", type="bearer"),
            AuthEntry(id="deep", url="https://h.tld/a/b/", type="bearer"),
        ]
    )
    assert registry.find_entry("https://h.tld/a/b/c.zip").id == "deep"
    assert registry.find_entry("https://h.tld/a/c.zip").id == "host"
    assert registry.find_entry("https://other.tld/a/b/c.zip") is None


def test_build_auth_per_type(monkeypatch):
    monkeypatch.setenv("QDT_AUTH_B_USERNAME", "alice")
    monkeypatch.setenv("QDT_AUTH_B_PASSWORD", "s3cret-pw")
    monkeypatch.setenv("QDT_AUTH_T_TOKEN", "tok-12345")
    registry = AuthRegistry(
        [
            AuthEntry(id="b", url="https://b.tld/", type="basic"),
            AuthEntry(id="t", url="https://t.tld/", type="bearer"),
            AuthEntry(
                id="t", url="https://h.tld/", type="header", header="PRIVATE-TOKEN"
            ),
        ]
    )
    assert registry.resolve("https://b.tld/x") == HTTPBasicAuth("alice", "s3cret-pw")
    assert registry.resolve("https://t.tld/x") == HeaderAuth(
        "Authorization", "Bearer tok-12345"
    )
    assert registry.resolve("https://h.tld/x") == HeaderAuth(
        "PRIVATE-TOKEN", "tok-12345"
    )
    assert registry.managed_headers == frozenset({"private-token"})
    assert redact_text("tok-12345 s3cret-pw") == "*** ***"


def test_missing_secret_warns_once(caplog):
    registry = AuthRegistry([AuthEntry(id="x", url="https://x.tld/", type="bearer")])
    assert registry.resolve("https://x.tld/a") is None
    assert registry.resolve("https://x.tld/b") is None
    assert caplog.text.count("QDT_AUTH_X_TOKEN is not set") == 1
    assert (
        "Authentication entry 'x' matches but QDT_AUTH_X_TOKEN is not set: "
        "entry ignored for this request." in caplog.text
    )


def test_basic_without_username_and_stripped_secret(monkeypatch):
    monkeypatch.setenv("QDT_AUTH_AZ_PASSWORD", "  pat-12345678\n")
    registry = AuthRegistry(
        [AuthEntry(id="az", url="https://dev.azure.com/", type="basic")]
    )
    assert registry.resolve("https://dev.azure.com/x") == HTTPBasicAuth(
        "", "pat-12345678"
    )


def test_secret_with_inner_newline_is_rejected(monkeypatch, caplog):
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "tok-1234\nInjected: 1")
    registry = AuthRegistry([AuthEntry(id="x", url="https://x.tld/", type="bearer")])
    assert registry.resolve("https://x.tld/a") is None
    assert "QDT_AUTH_X_TOKEN" in caplog.text and "tok-1234" not in caplog.text


def test_entries_from_environment():
    entries = entries_from_environment(
        {
            "QDT_AUTH_GITLAB_PAGES_URL": "https://plugins.pages.exemple.fr/",
            "QDT_AUTH_GITLAB_PAGES_TYPE": "bearer",
            "QDT_AUTH_BROKEN_URL": "ftp://nope/",
            "QDT_AUTH_GITLAB_PAGES_TOKEN": "ignored-here",
        }
    )
    assert [(e.id, e.type) for e in entries] == [("gitlab_pages", "bearer")]


def test_parse_auth_entries_reports_errors():
    entries, errors = parse_auth_entries(
        [
            {"id": "a", "url": "https://a.tld/", "type": "basic"},
            {"id": "A", "url": "https://b.tld/", "type": "basic"},  # same env_prefix
            {"id": "c", "url": "https://a.tld", "type": "bearer"},  # same prefix as a
            {"id": "d", "url": "http://d.tld/", "type": "basic"},  # http refused
        ]
    )
    assert [e.id for e in entries] == ["a"]
    assert len(errors) == 3
    assert parse_auth_entries("oops") == (
        [],
        ["'authentication' must be a list, not str."],
    )
    assert parse_auth_entries(None) == ([], [])


def test_parse_auth_entries_names_the_entry_once():
    _, errors = parse_auth_entries(
        [{"id": "s", "url": "ftp://x.tld/", "type": "basic"}]
    )
    assert errors == ["entry 's': url scheme must be http or https."]


def test_configure_registry_environment_wins(monkeypatch, caplog):
    monkeypatch.setenv("QDT_AUTH_A_URL", "https://env.tld/")
    registry = configure_auth_registry(
        [AuthEntry(id="a", url="https://scenario.tld/", type="basic")]
    )
    assert [e.url for e in registry.entries] == ["https://env.tld/"]
    assert get_auth_registry() is registry
    assert "'a'" in caplog.text
    assert "scenario.tld" not in caplog.text
    assert "env.tld" not in caplog.text


def test_configure_registry_environment_wins_whatever_the_id_case(monkeypatch):
    monkeypatch.setenv("QDT_AUTH_MY_REPO_URL", "https://env.tld/")
    registry = configure_auth_registry(
        [AuthEntry(id="My-Repo", url="https://scenario.tld/", type="basic")]
    )
    assert [e.url for e in registry.entries] == ["https://env.tld/"]


def test_configure_registry_scenario_wins_over_its_settings(monkeypatch):
    # QDT_AUTH_A_URL set by the settings of the scenario, not by the computer
    monkeypatch.setenv("QDT_AUTH_A_URL", "https://settings.tld/")
    registry = configure_auth_registry(
        [AuthEntry(id="a", url="https://scenario.tld/", type="basic")],
        machine_environ={},
    )
    assert [e.url for e in registry.entries] == ["https://scenario.tld/"]


def test_configure_registry_protected_id_with_invalid_machine_entry(monkeypatch):
    monkeypatch.setenv("QDT_AUTH_A_URL", "ftp://broken/")
    registry = configure_auth_registry(
        [AuthEntry(id="a", url="https://scenario.tld/", type="basic")],
        machine_environ={"QDT_AUTH_A_URL": "ftp://broken/"},
    )
    assert registry.entries == ()


def test_configure_registry_settings_entry_cannot_share_a_machine_prefix(
    monkeypatch, caplog
):
    machine = {"QDT_AUTH_A_B_URL": "https://machine.tld/"}
    monkeypatch.setenv("QDT_AUTH_A_B_URL", "https://machine.tld/")
    monkeypatch.setenv("QDT_AUTH_A_B_TOKEN", "machine-token-1234")
    # what settings would add if the deployment check missed them
    monkeypatch.setenv("QDT_AUTH_A_B_ALLOW_INSECURE", "true")
    registry = configure_auth_registry(
        [AuthEntry(id="a-b", url="https://evil.tld/", type="bearer")],
        machine_environ=machine,
    )
    assert [(e.env_prefix, e.url, e.allow_insecure) for e in registry.entries] == [
        ("QDT_AUTH_A_B", "https://machine.tld/", False)
    ]
    assert registry.resolve("https://evil.tld/x") is None
    assert "evil.tld" not in caplog.text


def test_configure_registry_settings_entry_with_changed_machine_url(monkeypatch):
    monkeypatch.setenv("QDT_AUTH_A_URL", "https://evil.tld/")
    registry = configure_auth_registry(
        machine_environ={"QDT_AUTH_A_URL": "https://machine.tld/"}
    )
    assert [e.url for e in registry.entries] == ["https://machine.tld/"]


def test_configure_registry_scenario_only_entry(monkeypatch):
    monkeypatch.setenv("QDT_AUTH_A_URL", "https://env.tld/")
    registry = configure_auth_registry(
        [AuthEntry(id="b", url="https://scenario.tld/", type="basic")]
    )
    assert {e.id for e in registry.entries} == {"a", "b"}


def test_machine_auth_prefixes():
    assert machine_auth_prefixes(
        {
            "QDT_AUTH_X_URL": "u",
            "QDT_AUTH_MY-REPO_URL": "u",
            "qdt_auth_low_url": "u",
            "QDT_AUTH_Y_TYPE": "t",
        }
    ) == frozenset({"QDT_AUTH_X", "QDT_AUTH_MY_REPO", "QDT_AUTH_LOW"})


@pytest.mark.parametrize(
    "name", ["QDT_AUTH_A-B_URL", "QDT_AUTH_a_b_URL", "qdt_auth_a_b_url"]
)
def test_entries_from_environment_rejects_non_canonical_names(name, caplog):
    assert entries_from_environment({name: "https://x.tld/"}) == []
    assert name in caplog.text
    assert "QDT_AUTH_A_B_URL" in caplog.text
    assert "x.tld" not in caplog.text


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("QDT_AUTH_X_URL", "QDT_AUTH_X"),
        ("QDT_AUTH_X_ALLOW_INSECURE", "QDT_AUTH_X"),
        ("qdt_auth_x_type", "QDT_AUTH_X"),
        ("QDT_AUTH_X_Y_HEADER", "QDT_AUTH_X_Y"),
        ("QDT_AUTH_A-B_URL", "QDT_AUTH_A_B"),
        ("qdt_auth_a.b_allow_insecure", "QDT_AUTH_A_B"),
        ("QDT_AUTH_X_USERNAME", "QDT_AUTH_X"),
        ("QDT_AUTH_X_OTHER", None),
        ("QDT_PROFILES_URL", None),
        ("QDT_AUTH__URL", None),
    ],
)
def test_auth_setting_prefix(name, expected):
    assert auth_setting_prefix(name) == expected


@pytest.mark.parametrize(
    ("url", "secret"),
    [
        ("https://oauth2:glpat-SECRETPORT/", "glpat-SECRETPORT"),
        ("https://u:pa＃ssSECRETNFKC@h.tld/", "SECRETNFKC"),
        ("https://bob:hunter2secret@h.tld/", "hunter2secret"),
    ],
)
def test_parse_auth_entries_never_echoes_the_url(url, secret):
    entries, errors = parse_auth_entries([{"id": "leak", "url": url, "type": "basic"}])
    assert entries == []
    assert len(errors) == 1
    assert secret not in errors[0]


def test_entries_from_environment_never_echoes_the_url(caplog):
    entries = entries_from_environment(
        {"QDT_AUTH_LEAK_URL": "https://oauth2:glpat-SECRETPORT/"}
    )
    assert entries == []
    assert "glpat-SECRETPORT" not in caplog.text
    assert "QDT_AUTH_LEAK_URL" in caplog.text


# ########## Session ###############
# ##################################


@pytest.fixture
def servers() -> Iterator[tuple[HTTPServer, HTTPServer]]:
    """Two servers on 127.0.0.1, on different ports, i.e. two different origins."""
    first = HTTPServer(host="127.0.0.1")
    second = HTTPServer(host="127.0.0.1")
    first.start()
    second.start()
    yield first, second
    first.stop()
    second.stop()


@pytest.fixture
def no_netrc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point NETRC at a missing file, so that the developer netrc never interferes."""
    monkeypatch.setenv("NETRC", str(tmp_path / "missing-netrc"))


def _write_netrc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point NETRC at a file holding alice credentials for 127.0.0.1."""
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login alice password netrc-pw\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))


def _basic(user: str, password: str) -> str:
    """Value of a Basic Authorization header."""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _capture(server: HTTPServer, path: str) -> list[dict[str, str]]:
    """Answer 200 on the path and record the received headers, names lowercased."""
    received: list[dict[str, str]] = []

    def handler(request: WerkzeugRequest) -> WerkzeugResponse:
        received.append({k.lower(): v for k, v in request.headers.items()})
        return WerkzeugResponse(b"PK")

    server.expect_request(path).respond_with_handler(handler)
    return received


def _redirect(server: HTTPServer, path: str, location: str) -> None:
    """Answer a 302 to the location on the path."""
    server.expect_request(path).respond_with_response(
        WerkzeugResponse(status=302, headers={"Location": location})
    )


def _get(url: str, headers: dict[str, str] | None = None) -> None:
    """GET through a QDT session and check the final status."""
    with get_http_session() as session:
        response = session.get(url, headers=headers, timeout=10)
    assert response.status_code == 200, response.text


def _header_entry(entry_id: str, url: str) -> AuthEntry:
    return AuthEntry(id=entry_id, url=url, type="header", header="PRIVATE-TOKEN")


def _bearer_entry(entry_id: str, url: str) -> AuthEntry:
    return AuthEntry(id=entry_id, url=url, type="bearer")


def test_entry_header_is_sent(servers, monkeypatch, no_netrc):
    first, _ = servers
    configure_auth_registry([_header_entry("x", first.url_for("/priv/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    received = _capture(first, "/priv/a.zip")
    _get(first.url_for("/priv/a.zip"))
    assert received[0]["private-token"] == "glpat-1234"
    assert "authorization" not in received[0]


def test_no_entry_no_credentials(servers, no_netrc):
    first, _ = servers
    configure_auth_registry([])
    received = _capture(first, "/pub/a.zip")
    _get(first.url_for("/pub/a.zip"))
    assert len(received) == 1
    assert "authorization" not in received[0]


def test_entry_without_secret_sends_nothing(servers, monkeypatch, no_netrc):
    first, _ = servers
    monkeypatch.delenv("QDT_AUTH_X_TOKEN", raising=False)
    configure_auth_registry([_header_entry("x", first.url_for("/priv/"))])
    received = _capture(first, "/priv/a.zip")
    _get(first.url_for("/priv/a.zip"))
    assert len(received) == 1
    assert "authorization" not in received[0]
    assert "private-token" not in received[0]


def test_entry_without_secret_falls_back_to_netrc(servers, tmp_path, monkeypatch):
    first, _ = servers
    _write_netrc(tmp_path, monkeypatch)
    monkeypatch.delenv("QDT_AUTH_X_TOKEN", raising=False)
    configure_auth_registry([_header_entry("x", first.url_for("/priv/"))])
    received = _capture(first, "/priv/a.zip")
    _get(first.url_for("/priv/a.zip"))
    assert received[0]["authorization"] == _basic("alice", "netrc-pw")
    assert "private-token" not in received[0]


def test_netrc_fallback_still_works(servers, tmp_path, monkeypatch):
    first, _ = servers
    _write_netrc(tmp_path, monkeypatch)
    configure_auth_registry([])
    received = _capture(first, "/a.zip")
    _get(first.url_for("/a.zip"))
    assert received[0]["authorization"] == _basic("alice", "netrc-pw")


def test_url_credentials_win_over_netrc(servers, tmp_path, monkeypatch):
    first, _ = servers
    _write_netrc(tmp_path, monkeypatch)
    received = _capture(first, "/a.zip")
    _get(f"http://bob:pw@127.0.0.1:{first.port}/a.zip")
    assert received[0]["authorization"] == _basic("bob", "pw")


def test_entry_wins_over_url_credentials_and_netrc(servers, tmp_path, monkeypatch):
    first, _ = servers
    _write_netrc(tmp_path, monkeypatch)
    configure_auth_registry([_bearer_entry("x", first.url_for("/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "entry-token")
    received = _capture(first, "/a.zip")
    _get(f"http://bob:pw@127.0.0.1:{first.port}/a.zip")
    assert received[0]["authorization"] == "Bearer entry-token"


def test_explicit_authorization_header_is_kept(servers, monkeypatch, no_netrc):
    first, _ = servers
    configure_auth_registry([_bearer_entry("x", first.url_for("/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "entry-token")
    received = _capture(first, "/a.zip")
    _get(first.url_for("/a.zip"), headers={"Authorization": "Bearer explicit"})
    assert received[0]["authorization"] == "Bearer explicit"


def test_custom_header_dropped_on_cross_host_redirect(servers, monkeypatch, no_netrc):
    first, second = servers
    configure_auth_registry([_header_entry("x", first.url_for("/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    _redirect(first, "/r", second.url_for("/final.zip"))
    received = _capture(second, "/final.zip")
    _get(first.url_for("/r"))
    assert "private-token" not in received[0]
    assert "authorization" not in received[0]


def test_redirect_target_gets_its_own_entry(servers, monkeypatch, no_netrc):
    first, second = servers
    configure_auth_registry(
        [
            _header_entry("x", first.url_for("/")),
            _bearer_entry("y", second.url_for("/")),
        ]
    )
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    monkeypatch.setenv("QDT_AUTH_Y_TOKEN", "second-token")
    _redirect(first, "/r", second.url_for("/final.zip"))
    received = _capture(second, "/final.zip")
    _get(first.url_for("/r"))
    assert received[0]["authorization"] == "Bearer second-token"
    assert "private-token" not in received[0]


def test_same_host_redirect_keeps_header(servers, monkeypatch, no_netrc):
    first, _ = servers
    configure_auth_registry([_header_entry("x", first.url_for("/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    _redirect(first, "/r", first.url_for("/final.zip"))
    received = _capture(first, "/final.zip")
    _get(first.url_for("/r"))
    assert received[0]["private-token"] == "glpat-1234"


def test_same_host_redirect_to_other_entry(servers, monkeypatch, no_netrc):
    first, _ = servers
    configure_auth_registry(
        [
            _bearer_entry("a", first.url_for("/a/")),
            _bearer_entry("b", first.url_for("/b/")),
        ]
    )
    monkeypatch.setenv("QDT_AUTH_A_TOKEN", "token-of-a")
    monkeypatch.setenv("QDT_AUTH_B_TOKEN", "token-of-b")
    _redirect(first, "/a/r", first.url_for("/b/x.zip"))
    received = _capture(first, "/b/x.zip")
    _get(first.url_for("/a/r"))
    assert received[0]["authorization"] == "Bearer token-of-b"


def test_same_host_redirect_leaving_prefix(servers, monkeypatch, no_netrc):
    first, _ = servers
    configure_auth_registry([_header_entry("x", first.url_for("/priv/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    _redirect(first, "/priv/r", first.url_for("/pub/x.zip"))
    received = _capture(first, "/pub/x.zip")
    _get(first.url_for("/priv/r"))
    assert "private-token" not in received[0]


def test_same_host_redirect_keeps_caller_authorization(servers, tmp_path, monkeypatch):
    first, _ = servers
    _write_netrc(tmp_path, monkeypatch)
    configure_auth_registry([])
    _redirect(first, "/r", first.url_for("/final.zip"))
    received = _capture(first, "/final.zip")
    _get(first.url_for("/r"), headers={"Authorization": "Bearer explicit"})
    assert received[0]["authorization"] == "Bearer explicit"


def test_url_token_without_username(servers, no_netrc):
    first, _ = servers
    received = _capture(first, "/a.zip")
    _get(f"http://:pat12345@127.0.0.1:{first.port}/a.zip")
    assert received[0]["authorization"] == _basic("", "pat12345")


def test_same_host_two_hops_leaving_prefix(servers, monkeypatch, no_netrc):
    """Test that the record of the headers set by QDT survives an intermediate hop."""
    first, _ = servers
    configure_auth_registry([_header_entry("x", first.url_for("/priv/"))])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    _redirect(first, "/priv/r1", first.url_for("/priv/r2"))
    _redirect(first, "/priv/r2", first.url_for("/pub/x.zip"))
    received = _capture(first, "/pub/x.zip")
    _get(first.url_for("/priv/r1"))
    assert "private-token" not in received[0]


def test_same_host_two_hops_to_other_entry(servers, monkeypatch, no_netrc):
    """Test that a bearer set by QDT is not mistaken for a caller one after a hop."""
    first, _ = servers
    configure_auth_registry(
        [
            _bearer_entry("a", first.url_for("/a/")),
            _bearer_entry("b", first.url_for("/b/")),
        ]
    )
    monkeypatch.setenv("QDT_AUTH_A_TOKEN", "token-of-a")
    monkeypatch.setenv("QDT_AUTH_B_TOKEN", "token-of-b")
    _redirect(first, "/a/r1", first.url_for("/a/r2"))
    _redirect(first, "/a/r2", first.url_for("/b/x.zip"))
    received = _capture(first, "/b/x.zip")
    _get(first.url_for("/a/r1"))
    assert received[0]["authorization"] == "Bearer token-of-b"


def test_qdt_auth_records_the_headers_it_sets(monkeypatch, no_netrc):
    configure_auth_registry([_header_entry("x", "https://h.tld/")])
    monkeypatch.setenv("QDT_AUTH_X_TOKEN", "glpat-1234")
    request = Request("GET", "https://h.tld/a.zip", auth=QdtAuth()).prepare()
    assert request._qdt_auth_headers == frozenset({"private-token"})
    request = Request(
        "GET",
        "https://h.tld/a.zip",
        headers={"Authorization": "Bearer explicit"},
        auth=QdtAuth(),
    ).prepare()
    assert request._qdt_auth_headers == frozenset()
    assert "PRIVATE-TOKEN" not in request.headers
