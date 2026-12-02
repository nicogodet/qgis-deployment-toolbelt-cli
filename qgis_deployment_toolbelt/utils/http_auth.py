#! python3  # noqa: E265

"""Custom authentication handlers for HTTP requests."""

# #############################################################################
# ########## Libraries #############
# ##################################

# standard library
import re
from typing import Literal, Self
from urllib.parse import unquote, urlsplit

# 3rd party
from pydantic import BaseModel, ConfigDict, Field, model_validator
from requests import PreparedRequest
from requests.auth import AuthBase
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

# package
from qgis_deployment_toolbelt.utils.redaction import register_secret


# #############################################################################
# ########## Globals ###############
# ##################################

AuthType = Literal["basic", "bearer", "header"]
LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
FORBIDDEN_HEADERS: frozenset[str] = frozenset({"authorization", "host", "cookie"})
HEADER_NAME_PATTERN = re.compile(r"[A-Za-z0-9-]+")


# #############################################################################
# ########## Functions #############
# ##################################


def _normalize_host(host: str | None) -> str:
    """Lowercase a host and strip the IPv6 brackets."""
    return (host or "").lower().strip("[]")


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
        except ValueError as err:
            raise ValueError(f"Entry '{self.id}': invalid url: {err}") from err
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
        return "QDT_AUTH_" + re.sub(r"[^A-Za-z0-9]", "_", self.id).upper()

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
