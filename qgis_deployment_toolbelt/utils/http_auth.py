#! python3  # noqa: E265

"""Custom authentication handlers for HTTP requests."""

# #############################################################################
# ########## Libraries #############
# ##################################

# 3rd party
from requests import PreparedRequest
from requests.auth import AuthBase

# package
from qgis_deployment_toolbelt.utils.redaction import register_secret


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
