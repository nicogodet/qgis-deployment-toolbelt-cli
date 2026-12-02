#! python3  # noqa: E265

"""Mask secrets (credentials in URLs, tokens) in text sent to logs or the terminal."""

# #############################################################################
# ########## Libraries #############
# ##################################

# standard library
import logging
import re
from threading import Lock


# #############################################################################
# ########## Globals ###############
# ##################################

REDACTED: str = "***"

# registered secrets are literal values: shorter ones would mask too much text
_MIN_SECRET_LENGTH: int = 8
_registered_secrets: set[str] = set()
_registered_secrets_lock = Lock()

# ://user:pass@ -> ://user:***@
_RE_URL_PASSWORD = re.compile(r"(?P<pre>://[^/\s:@?#]*:)[^/\s?#]*@")
# ://token@ -> ://***@
_RE_URL_TOKEN_AS_USER = re.compile(r"(?P<pre>://)[^/\s:@?#]+@")
# ?private_token=xxx -> ?private_token=***
_RE_QUERY_SENSITIVE_PARAM = re.compile(
    r"(?P<pre>[?&][^=&\s#'\"]*(?:token|key|secret|pass|auth|sig(?:nature)?\b)"
    r"[^=&\s#'\"]*=)[^&\s#'\"]+",
    flags=re.IGNORECASE,
)

# #############################################################################
# ########## Functions #############
# ##################################


def register_secret(value: str | None) -> None:
    """Remember a literal secret value to mask in every text passed to redact_text.

    Args:
        value: secret to mask. None and values shorter than 8 characters are ignored.
    """
    if value is None or len(value) < _MIN_SECRET_LENGTH:
        return
    with _registered_secrets_lock:
        _registered_secrets.add(value)


def clear_registered_secrets() -> None:
    """Forget all registered secrets (for tests)."""
    with _registered_secrets_lock:
        _registered_secrets.clear()


def redact_text(text: str) -> str:
    """Mask registered secrets, URL credentials and sensitive query parameters.

    Args:
        text: text to clean

    Returns:
        text with secrets replaced by '***', unchanged if there is nothing to mask
    """
    if not text:
        return text

    with _registered_secrets_lock:
        secrets = tuple(_registered_secrets)
    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, REDACTED)

    text = _RE_URL_PASSWORD.sub(rf"\g<pre>{REDACTED}@", text)
    text = _RE_URL_TOKEN_AS_USER.sub(rf"\g<pre>{REDACTED}@", text)
    return _RE_QUERY_SENSITIVE_PARAM.sub(rf"\g<pre>{REDACTED}", text)


# #############################################################################
# ########## Classes ###############
# ##################################


class RedactingFormatter(logging.Formatter):
    """Log formatter masking secrets in the whole output, exception traces included."""

    def format(self, record: logging.LogRecord) -> str:
        """Format the record then redact it."""
        return redact_text(super().format(record))
