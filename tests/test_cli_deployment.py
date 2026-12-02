#! python3  # noqa: E265

"""Test helpers of the deployment sub-command.

Usage from the repo root folder:

.. code-block:: bash

    pytest tests/test_cli_deployment.py
"""

# 3rd party
import pytest

# project
from qgis_deployment_toolbelt.commands.deployment import _loggable_setting_value


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("API_KEY", "abc", "***"),
        ("proxy_password", "abc", "***"),
        ("DEBUG", True, "True"),
    ],
)
def test_loggable_setting_value(name, value, expected):
    assert _loggable_setting_value(name, value) == expected
