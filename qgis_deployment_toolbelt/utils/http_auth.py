#! python3  # noqa: E265

"""Custom authentication handlers for HTTP requests."""

# #############################################################################
# ########## Libraries #############
# ##################################

# standard library
import logging
import os
import re
import threading
from collections.abc import Iterable, Mapping
from typing import Literal, Self
from urllib.parse import unquote, urlsplit

# 3rd party
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)
from requests import PreparedRequest, Response, Session
from requests.auth import AuthBase, HTTPBasicAuth
from requests.utils import get_auth_from_url, get_netrc_auth
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

# package
from qgis_deployment_toolbelt.utils.redaction import register_secret
from qgis_deployment_toolbelt.utils.str2bool import str2bool


# #############################################################################
# ########## Globals ###############
# ##################################

AuthType = Literal["basic", "bearer", "header"]
LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
FORBIDDEN_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "connection",
        "content-length",
        "cookie",
        "host",
        "proxy-authorization",
        "te",
        "transfer-encoding",
    }
)
HEADER_NAME_PATTERN = re.compile(r"[A-Za-z0-9-]+")
ENV_URL_PATTERN = re.compile(r"^QDT_AUTH_(?P<id>.+)_URL$")
ENV_AUTH_VARIABLE_PATTERN = re.compile(
    r"^QDT_AUTH_(?P<id>.+)_(?:URL|TYPE|HEADER|ALLOW_INSECURE|USERNAME|PASSWORD|TOKEN)$"
)

logger = logging.getLogger(__name__)

_registry: "AuthRegistry | None" = None
_registry_lock = threading.Lock()


# #############################################################################
# ########## Functions #############
# ##################################


def _normalize_host(host: str | None) -> str:
    """Lowercase a host and strip the IPv6 brackets."""
    return (host or "").lower().strip("[]")


def _env_prefix(entry_id: str) -> str:
    """Prefix of the environment variables of an entry identifier."""
    return "QDT_AUTH_" + re.sub(r"[^A-Za-z0-9]", "_", entry_id).upper()


def machine_auth_prefixes(environ: Mapping[str, str]) -> frozenset[str]:
    """Environment prefixes of the entries declared by QDT_AUTH_<ID>_URL variables,
    whatever their spelling.

    Args:
        environ (Mapping[str, str]): variables to read

    Returns:
        frozenset[str]: prefixes, e.g. {"QDT_AUTH_PLUGINS"}
    """
    return frozenset(
        _env_prefix(match.group("id"))
        for name in environ
        if (match := ENV_URL_PATTERN.match(name.upper()))
    )


def auth_setting_prefix(name: str) -> str | None:
    """Normalised entry prefix of a QDT_AUTH_<ID>_<SUFFIX> variable name, whatever
    its spelling.

    Args:
        name (str): variable name

    Returns:
        str | None: prefix, e.g. "QDT_AUTH_PLUGINS", None for another variable
    """
    match = ENV_AUTH_VARIABLE_PATTERN.match(name.upper())
    return _env_prefix(match.group("id")) if match else None


def _is_safe_path(path: str) -> bool:
    """Check that a path, at every stage of percent-decoding, cannot leave a prefix."""
    current = path
    for _ in range(4):
        if any(c == "\\" or ord(c) < 0x20 or ord(c) == 0x7F for c in current):
            return False
        for segment in current.split("/"):
            if segment.split(";", 1)[0].strip(" ") == "..":
                return False
        decoded = unquote(current)
        if decoded == current:
            return True
        current = decoded
    return False


# #############################################################################
# ########## Classes ###############
# ##################################


class HeaderAuth(AuthBase):
    """Set a fixed header on a request, which prevents netrc from overriding it."""

    def __init__(self, name: str, value: str) -> None:
        """Store the header and register its value as a secret to redact in logs.

        Args:
            name (str): header name, e.g. "Authorization"
            value (str): header value, e.g. "Bearer <token>"
        """
        self.name = name
        self.value = value
        register_secret(value)

    def __eq__(self, other: object) -> bool:
        """Compare on header name and value."""
        if not isinstance(other, HeaderAuth):
            return NotImplemented
        return (self.name, self.value) == (other.name, other.value)

    def __hash__(self) -> int:
        """Hash consistently with equality."""
        return hash((self.name, self.value))

    def __call__(self, r: PreparedRequest) -> PreparedRequest:
        """Set the header on the prepared request."""
        r.headers[self.name] = self.value
        return r


class AuthEntry(BaseModel):
    """Authentication entry, bound to an URL prefix (scheme, host, port and path)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]*$")
    url: str
    type: AuthType
    header: str | None = None
    allow_insecure: bool = False

    @model_validator(mode="after")
    def _validate_entry(self) -> Self:
        """Check the URL and the header, with one error per rule."""
        try:
            parts = urlsplit(self.url)
            hostname = parts.hostname
            parts.port  # noqa: B018 - raises ValueError on a malformed port
        except ValueError:
            # never forward the error text: it quotes parts of the url
            raise ValueError(
                f"Entry '{self.id}': invalid url (malformed host or port)."
            ) from None
        if parts.scheme.lower() not in DEFAULT_PORTS:
            raise ValueError(f"Entry '{self.id}': url scheme must be http or https.")
        if not hostname:
            raise ValueError(f"Entry '{self.id}': url has no host.")
        if parts.username is not None or parts.password is not None:
            raise ValueError(f"Entry '{self.id}': url must not embed credentials.")
        if parts.query or parts.fragment or "?" in self.url or "#" in self.url:
            raise ValueError(
                f"Entry '{self.id}': url must not have a query or a fragment."
            )
        if (
            parts.scheme.lower() == "http"
            and hostname.lower() not in LOOPBACK_HOSTS
            and not self.allow_insecure
        ):
            raise ValueError(
                f"Entry '{self.id}': http is only allowed for loopback hosts "
                "or with allow_insecure."
            )

        if self.type == "header":
            if not self.header:
                raise ValueError(
                    f"Entry '{self.id}': header is required for type header."
                )
            if not HEADER_NAME_PATTERN.fullmatch(self.header):
                raise ValueError(
                    f"Entry '{self.id}': header may only contain letters, digits and '-'."
                )
            if self.header.lower() in FORBIDDEN_HEADERS:
                raise ValueError(
                    f"Entry '{self.id}': header '{self.header}' is not allowed "
                    "(use type bearer or basic for Authorization)."
                )
        elif self.header is not None:
            raise ValueError(
                f"Entry '{self.id}': header is only allowed for type header."
            )
        return self

    @property
    def env_prefix(self) -> str:
        """Prefix of the environment variables holding the secret."""
        return _env_prefix(self.id)

    @property
    def _prefix_path(self) -> str:
        """Path of the entry, normalized to end with a slash (empty path is '/')."""
        path = urlsplit(self.url).path
        return path if path.endswith("/") else path + "/"

    @property
    def match_length(self) -> int:
        """Length of the normalized path, to pick the most specific entry."""
        return len(self._prefix_path)

    def matches(self, url: str) -> bool:
        """Tell if the URL is under the entry prefix; fails closed, never raises.

        Rules, any doubt returning False:

        - ``url`` must be a ``str`` without backslash, whitespace or control character;
        - ``urllib.parse.urlsplit`` and ``urllib3.util.parse_url`` (used by requests)
          must agree on the host, otherwise the URL is ambiguous;
        - scheme and host are compared case-insensitively, ports after applying the
          scheme default; userinfo is ignored, only the real host counts;
        - the path, raw and percent-decoded (up to 3 passes), must not contain a
          backslash, a control character or a ``..`` segment (``;`` parameters and
          spaces ignored);
        - paths are compared case-sensitively, with no normalization of ``%xx``.

        Args:
            url (str): URL about to be requested

        Returns:
            bool: True if the secret of this entry may be sent to the URL
        """
        if not isinstance(url, str) or any(
            c == "\\" or ord(c) < 0x21 or ord(c) == 0x7F for c in url
        ):
            return False
        try:
            target = urlsplit(url)
            strict = parse_url(url)
            entry = urlsplit(self.url)
            host = _normalize_host(target.hostname)
            if not host or host != _normalize_host(strict.host):
                return False
            scheme = target.scheme.lower()
            if scheme != entry.scheme.lower():
                return False
            if host != _normalize_host(entry.hostname):
                return False
            default = DEFAULT_PORTS.get(scheme)
            if (target.port or default) != (entry.port or default):
                return False
        except (ValueError, LocationParseError):
            return False

        if not _is_safe_path(target.path):
            return False
        prefix = self._prefix_path
        return target.path.startswith(prefix) or target.path + "/" == prefix


class _UnsafeValueError(Exception):
    """An environment variable holds a value that must not be sent."""


class AuthRegistry:
    """Authentication entries, and the credentials read from the environment."""

    def __init__(self, entries: Iterable[AuthEntry] = ()) -> None:
        """Store the entries; uniqueness is checked by `parse_auth_entries`.

        Args:
            entries (Iterable[AuthEntry], optional): entries to serve. Defaults to ().
        """
        self._entries: tuple[AuthEntry, ...] = tuple(entries)
        self._reported: set[tuple[AuthEntry, str]] = set()
        self._reported_lock = threading.Lock()

    @property
    def entries(self) -> tuple[AuthEntry, ...]:
        """Entries of the registry."""
        return self._entries

    @property
    def managed_headers(self) -> frozenset[str]:
        """Lowercase names of the headers set by `header` entries."""
        return frozenset(
            entry.header.lower() for entry in self._entries if entry.type == "header"
        )

    def find_entry(self, url: str) -> AuthEntry | None:
        """Find the entry with the longest prefix matching the URL.

        Args:
            url (str): URL about to be requested

        Returns:
            AuthEntry | None: best entry, None if no entry matches
        """
        matching = [entry for entry in self._entries if entry.matches(url)]
        if not matching:
            return None
        return max(matching, key=lambda entry: entry.match_length)

    def _report_once(self, entry: AuthEntry, variable: str) -> bool:
        """Tell if a problem on this variable for this entry is reported for the first time."""
        with self._reported_lock:
            key = (entry, variable)
            if key in self._reported:
                return False
            self._reported.add(key)
            return True

    def _read(self, entry: AuthEntry, environ: Mapping[str, str], suffix: str) -> str:
        """Read a stripped value, "" if unset; never logs the value.

        Raises:
            _UnsafeValueError: the value holds a line break or a control character
        """
        variable = f"{entry.env_prefix}_{suffix}"
        value = (environ.get(variable) or "").strip()
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            if self._report_once(entry, variable):
                logger.error(
                    f"{variable} contains a line break or a control character: "
                    "value ignored."
                )
            raise _UnsafeValueError(variable)
        return value

    def build_auth(
        self, entry: AuthEntry, environ: Mapping[str, str] | None = None
    ) -> AuthBase | None:
        """Build the auth object of an entry from its environment variables.

        Args:
            entry (AuthEntry): matching entry
            environ (Mapping[str, str] | None, optional): variables to read.
                Defaults to os.environ.

        Returns:
            AuthBase | None: auth object, None if the secret is missing or unusable
        """
        environ = os.environ if environ is None else environ
        suffix = "PASSWORD" if entry.type == "basic" else "TOKEN"
        try:
            secret = self._read(entry, environ, suffix)
            username = (
                self._read(entry, environ, "USERNAME") if entry.type == "basic" else ""
            )
        except _UnsafeValueError:
            return None
        if not secret:
            variable = f"{entry.env_prefix}_{suffix}"
            if self._report_once(entry, variable):
                logger.warning(
                    f"Authentication entry '{entry.id}' matches but {variable} "
                    "is not set: entry ignored for this request."
                )
            return None

        register_secret(secret)
        if entry.type == "basic":
            return HTTPBasicAuth(username, secret)
        if entry.type == "bearer":
            return HeaderAuth("Authorization", f"Bearer {secret}")
        return HeaderAuth(entry.header, secret)

    def resolve(self, url: str) -> AuthBase | None:
        """Find the entry for the URL and build its auth object.

        Args:
            url (str): URL about to be requested

        Returns:
            AuthBase | None: auth object, None if no entry matches or no secret
        """
        entry = self.find_entry(url)
        if entry is None:
            return None
        return self.build_auth(entry)


# #############################################################################
# ########## Entries parsing #######
# ##################################


def _prefix_key(entry: AuthEntry) -> tuple[str, str, int, str]:
    """Normalized (scheme, host, port, path) identifying the prefix of an entry."""
    parts = urlsplit(entry.url)
    scheme = parts.scheme.lower()
    return (
        scheme,
        _normalize_host(parts.hostname),
        parts.port or DEFAULT_PORTS[scheme],
        entry._prefix_path,
    )


def _summarize_validation_error(err: ValidationError) -> str:
    """Summarize a pydantic error without ever echoing the input values."""
    messages = []
    for details in err.errors(
        include_url=False, include_context=False, include_input=False
    ):
        message = details["msg"].removeprefix("Value error, ")
        location = ".".join(str(part) for part in details["loc"])
        messages.append(f"{location}: {message}" if location else message)
    return "; ".join(messages)


def parse_auth_entries(raw: object) -> tuple[list[AuthEntry], list[str]]:
    """Parse the `authentication` key of a scenario.

    Args:
        raw (object): value of the key

    Returns:
        tuple[list[AuthEntry], list[str]]: valid entries, and one readable error per
            rejected entry
    """
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], [f"'authentication' must be a list, not {type(raw).__name__}."]

    entries: list[AuthEntry] = []
    errors: list[str] = []
    prefixes: dict[str, AuthEntry] = {}
    urls: dict[tuple[str, str, int, str], AuthEntry] = {}
    for index, item in enumerate(raw, start=1):
        known_id = item.get("id") if isinstance(item, dict) else None
        label = (
            f"entry '{known_id}'" if isinstance(known_id, str) else f"entry #{index}"
        )
        if not isinstance(item, dict):
            errors.append(f"{label}: must be a mapping, not {type(item).__name__}.")
            continue
        try:
            entry = AuthEntry.model_validate(item)
        except ValidationError as err:
            # the label already names the entry
            summary = _summarize_validation_error(err)
            if isinstance(known_id, str):
                summary = summary.removeprefix(f"Entry '{known_id}': ")
            errors.append(f"{label}: {summary}")
            continue

        if (other := prefixes.get(entry.env_prefix)) is not None:
            errors.append(
                f"{label}: same environment prefix {entry.env_prefix} "
                f"as entry '{other.id}'."
            )
            continue
        if (other := urls.get(_prefix_key(entry))) is not None:
            errors.append(f"{label}: same URL prefix as entry '{other.id}'.")
            continue
        prefixes[entry.env_prefix] = entry
        urls[_prefix_key(entry)] = entry
        entries.append(entry)
    return entries, errors


def entries_from_environment(environ: Mapping[str, str]) -> list[AuthEntry]:
    """Build entries from the QDT_AUTH_<ID>_URL variables and their siblings.

    Args:
        environ (Mapping[str, str]): variables to read

    Returns:
        list[AuthEntry]: valid entries; invalid ones are logged and ignored
    """
    entries: list[AuthEntry] = []
    for name, value in environ.items():
        match = ENV_URL_PATTERN.match(name.upper())
        if match is None:
            continue
        prefix = _env_prefix(match.group("id"))
        if name != f"{prefix}_URL":
            # one spelling only: the siblings and the secret are read under it
            logger.error(
                f"Authentication entry from {name} ignored: write it {prefix}_URL "
                "(upper case, identifier made of letters, digits and underscores)."
            )
            continue
        data: dict[str, object] = {
            "id": match.group("id").lower(),
            "url": value.strip(),
            "type": environ.get(f"{prefix}_TYPE", "basic").strip().lower(),
        }
        if header := environ.get(f"{prefix}_HEADER", "").strip():
            data["header"] = header
        if (raw_insecure := environ.get(f"{prefix}_ALLOW_INSECURE")) is not None:
            allow_insecure = str2bool(raw_insecure.strip())
            if allow_insecure is None:
                logger.error(
                    f"{prefix}_ALLOW_INSECURE is not a boolean: entry ignored."
                )
                continue
            data["allow_insecure"] = allow_insecure
        try:
            entries.append(AuthEntry.model_validate(data))
        except ValidationError as err:
            logger.error(
                f"Authentication entry from {name} ignored: "
                f"{_summarize_validation_error(err)}"
            )
    return entries


# #############################################################################
# ########## Singleton #############
# ##################################


def get_auth_registry() -> AuthRegistry:
    """Get the registry, built from the environment on first use."""
    global _registry
    with _registry_lock:
        if _registry is None:
            _registry = AuthRegistry(entries_from_environment(os.environ))
        return _registry


def configure_auth_registry(
    scenario_entries: Iterable[AuthEntry] = (),
    machine_environ: Mapping[str, str] | None = None,
) -> AuthRegistry:
    """Rebuild the registry from the environment and the scenario entries.

    On the same environment prefix, an entry declared on the computer wins over the
    scenario entry, which wins over an entry declared by the scenario settings.

    Args:
        scenario_entries (Iterable[AuthEntry], optional): entries of the scenario.
        machine_environ (Mapping[str, str] | None, optional): environment of the
            computer, taken before the scenario settings were applied; the entries
            added since come from the settings. Defaults to None: the current
            environment, every entry of it belonging to the computer.

    Returns:
        AuthRegistry: the new registry
    """
    global _registry
    snapshot = dict(os.environ) if machine_environ is None else machine_environ
    machine = entries_from_environment(snapshot)
    protected = machine_auth_prefixes(snapshot)
    # URL variables unchanged since the snapshot are the computer ones, read above
    added_environ = {
        name: value
        for name, value in os.environ.items()
        if not (ENV_URL_PATTERN.match(name) and snapshot.get(name) == value)
    }

    settings: list[AuthEntry] = []
    for entry in entries_from_environment(added_environ):
        if entry.env_prefix in protected:
            logger.warning(
                f"Authentication entry '{entry.id}' from the scenario settings "
                "ignored: an entry with the same identifier is declared on the "
                "computer."
            )
            continue
        settings.append(entry)

    scenario: list[AuthEntry] = []
    for entry in scenario_entries:
        if entry.env_prefix in protected:
            logger.warning(
                f"Authentication entry '{entry.id}' of the scenario ignored: an entry "
                "with the same identifier is declared on the computer."
            )
            continue
        scenario.append(entry)
    scenario_prefixes = {entry.env_prefix for entry in scenario}

    merged: list[AuthEntry] = []
    for entry in settings:
        if entry.env_prefix in scenario_prefixes:
            logger.warning(
                f"Authentication entry '{entry.id}' from the scenario settings is "
                "replaced by the entry of the scenario with the same identifier."
            )
            continue
        merged.append(entry)
    with _registry_lock:
        _registry = AuthRegistry([*machine, *merged, *scenario])
        return _registry


def reset_auth_registry() -> None:
    """Forget the registry, for tests."""
    global _registry
    with _registry_lock:
        _registry = None


# #############################################################################
# ########## Session ###############
# ##################################


class QdtAuth(AuthBase):
    """Pick the credentials of a request, and record the headers it sets.

    Resolution order: an Authorization header already set by the caller, then the
    matching authentication entry, then the credentials embedded in the URL, then
    netrc. Setting ``session.auth`` disables the implicit netrc lookup of requests,
    so netrc is read here, whatever the value of ``session.trust_env``.

    The lowercase names of the headers set are stored on the request in
    ``_qdt_auth_headers``, for `QdtSession.rebuild_auth`.
    """

    def __call__(self, r: PreparedRequest) -> PreparedRequest:
        """Apply the first credentials found to the prepared request."""
        if "Authorization" in r.headers:
            r._qdt_auth_headers = frozenset()
            return r

        auth = get_auth_registry().resolve(r.url)
        if auth is None:
            username, password = get_auth_from_url(r.url)
            if username or password:
                auth = HTTPBasicAuth(username, password)
            elif (netrc_auth := get_netrc_auth(r.url)) is not None:
                auth = HTTPBasicAuth(*netrc_auth)
        if auth is None:
            r._qdt_auth_headers = frozenset()
            return r

        # compare before/after: works for any auth object, whatever header it sets
        before = {name.lower(): value for name, value in r.headers.items()}
        r = auth(r)
        r._qdt_auth_headers = frozenset(
            name.lower()
            for name, value in r.headers.items()
            if before.get(name.lower()) != value
        )
        return r


class QdtSession(Session):
    """Session which never carries a credential to a URL it was not meant for."""

    def rebuild_auth(
        self, prepared_request: PreparedRequest, response: Response
    ) -> None:
        """Strip and re-resolve the credentials of a redirected request.

        Replaces the requests implementation, with deliberate differences:

        - netrc is not re-applied on a same-host redirect over an Authorization
          header set by the caller (requests would override it);
        - the headers of the entries, custom ones included, are stripped when the
          redirect leaves the host or the prefix of the entry, then the credentials
          are resolved again for the new URL;
        - credentials embedded in the redirect Location are sent as Basic when no
          entry matches.

        Args:
            prepared_request (PreparedRequest): request to the redirect target
            response (Response): redirect response, with the previous request
        """
        headers = prepared_request.headers
        old_url = response.request.url
        new_url = prepared_request.url
        # PreparedRequest.copy() drops the record: read it on the previous request
        qdt_headers: frozenset[str] = getattr(
            response.request, "_qdt_auth_headers", frozenset()
        )

        if self.should_strip_auth(old_url, new_url):
            stripped = {
                "authorization",
                *get_auth_registry().managed_headers,
                *qdt_headers,
            }
            for name in [name for name in headers if name.lower() in stripped]:
                del headers[name]
            QdtAuth()(prepared_request)
            return

        registry = get_auth_registry()
        if qdt_headers and registry.find_entry(old_url) != registry.find_entry(new_url):
            for name in [name for name in headers if name.lower() in qdt_headers]:
                del headers[name]
            QdtAuth()(prepared_request)
        elif not qdt_headers and "Authorization" not in headers:
            QdtAuth()(prepared_request)
        else:
            # kept as is: carry the record over, or the next hop would take the
            # headers set by QDT for headers set by the caller
            prepared_request._qdt_auth_headers = qdt_headers
