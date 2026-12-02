#! python3  # noqa: E265

"""Test secrets redaction helpers.

Usage from the repo root folder:

.. code-block:: bash

    pytest tests/test_utils_redaction.py
"""

# #############################################################################
# ########## Libraries #############
# ##################################

# Standard library
import logging

# 3rd party
import pytest

# project
from qgis_deployment_toolbelt.utils.redaction import (
    RedactingFormatter,
    redact_text,
    register_secret,
)


# #############################################################################
# ########## Tests #############
# ##############################


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("GET https://bob:pw123@host.tld/a.zip", "GET https://bob:***@host.tld/a.zip"),
        (
            "https://h/a.zip?private_token=XYZ&qgis=3.40",
            "https://h/a.zip?private_token=***&qgis=3.40",
        ),
        ("https://h/a.zip?API_KEY=abcd", "https://h/a.zip?API_KEY=***"),
        ("{'http': 'http://u:p4ss@proxy:3128'}", "{'http': 'http://u:***@proxy:3128'}"),
        ("https://:pat12345@dev.azure.com/x", "https://:***@dev.azure.com/x"),
        ("https://ghp_tok@host.tld/a.zip", "https://***@host.tld/a.zip"),
        ("https://u:p@ss@host.tld/a.zip", "https://u:***@host.tld/a.zip"),
        ("https://h/a.zip?design=x&sig=abc", "https://h/a.zip?design=x&sig=***"),
        (
            "nothing to hide: https://h/a.zip?ref=main",
            "nothing to hide: https://h/a.zip?ref=main",
        ),
        ("", ""),
    ],
)
def test_redact_text(raw, expected):
    assert redact_text(raw) == expected


def test_registered_secret_is_redacted():
    register_secret("glpat-AbCd1234")
    assert (
        redact_text("header PRIVATE-TOKEN=glpat-AbCd1234") == "header PRIVATE-TOKEN=***"
    )


def test_short_or_empty_secret_is_ignored():
    register_secret("abcdefg")
    register_secret(None)
    register_secret("")
    assert redact_text("abcdefg cd") == "abcdefg cd"


def test_formatter_redacts_exception_text():
    record = logging.LogRecord(
        "x",
        logging.ERROR,
        __file__,
        1,
        "Trace: %s",
        ("404 Client Error: Not Found for url: https://bob:pw123@h/c.zip?token=T",),
        None,
    )
    assert RedactingFormatter("%(message)s").format(record) == (
        "Trace: 404 Client Error: Not Found for url: https://bob:***@h/c.zip?token=***"
    )
