#! python3  # noqa: E265

"""Usage from the repo root folder:

.. code-block:: bash

    python -m pytest tests/test_utils_http_auth.py
"""

# standard library
from requests import Request

# project
from qgis_deployment_toolbelt.utils.http_auth import HeaderAuth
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
