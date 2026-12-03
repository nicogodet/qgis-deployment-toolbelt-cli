#! python3  # noqa E265

"""
Usage from the repo root folder:

.. code-block:: bash
    # for whole tests
    python -m unittest tests.test_utils_bouncer
    # for specific test
    python -m unittest tests.test_utils_bouncer.TestUtilsBouncer.test_bouncer_error
"""

# standard library
import unittest

# 3rd party
import pytest
from requests.exceptions import HTTPError

# project
from qgis_deployment_toolbelt.utils.bouncer import (
    exit_cli_error,
    exit_cli_normal,
    exit_cli_success,
)


# ############################################################################
# ########## Classes #############
# ################################


class TestUtilsBouncer(unittest.TestCase):
    """Test package utilities."""

    def test_bouncer_error(self):
        """Test bouncer error."""
        # test with simple string
        error_message = "fake error"

        with self.assertRaises(SystemExit) as err:
            exit_cli_error(error_message)
        exception = err.exception
        self.assertEqual(exception.code, error_message)

        self.assertIsNone(exit_cli_error(error_message, abort=False))

        # test with an Exception
        error = TypeError("fake type error")
        with self.assertRaises(SystemExit):
            exit_cli_error(error)
        self.assertIsNone(exit_cli_error(error, abort=False))

    def test_bouncer_error_exc_info(self):
        """Test that the traceback is logged only if exc_info is enabled."""
        try:
            raise TypeError("fake type error")
        except TypeError as error:
            with self.assertLogs(
                logger="qgis_deployment_toolbelt.utils.bouncer", level="ERROR"
            ) as logs:
                exit_cli_error(error, abort=False)
            self.assertFalse(logs.records[0].exc_info)

            with self.assertLogs(
                logger="qgis_deployment_toolbelt.utils.bouncer", level="ERROR"
            ) as logs:
                exit_cli_error(error, abort=False, exc_info=True)
            self.assertIs(logs.records[0].exc_info[1], error)

    def test_bouncer_normal(self):
        """Test bouncer normal."""
        # test with simple string
        error_message = "fake error"

        with self.assertRaises(SystemExit) as err:
            exit_cli_normal(error_message)
        exception = err.exception
        self.assertEqual(exception.code, 0)

        self.assertIsNone(exit_cli_normal(error_message, abort=False))

    def test_bouncer_success(self):
        """Test bouncer success."""
        # test with simple string
        error_message = "fake error"

        with self.assertRaises(SystemExit) as err:
            exit_cli_success(error_message)
        exception = err.exception
        self.assertEqual(exception.code, 0)

        self.assertIsNone(exit_cli_success(error_message, abort=False))


def test_exit_cli_error_redacts_message():
    with pytest.raises(SystemExit) as excinfo:
        exit_cli_error(HTTPError("404 for url: https://bob:pw123@h/c.zip"))
    assert "pw123" not in str(excinfo.value.code)
    assert "https://bob:***@h/c.zip" in str(excinfo.value.code)


def test_exit_cli_error_keeps_non_string_exit_value():
    with pytest.raises(SystemExit) as excinfo:
        exit_cli_error(FileNotFoundError(2, "No such file"))
    assert excinfo.value.code == 2


def test_exit_cli_error_redacts_non_string_exit_value():
    with pytest.raises(SystemExit) as excinfo:
        exit_cli_error(
            ConnectionError(ValueError("url: /x?private_token=glpat-12345678"))
        )
    assert "glpat-12345678" not in str(excinfo.value.code)
    assert "private_token=***" in str(excinfo.value.code)


# ############################################################################
# ####### Stand-alone run ########
# ################################
if __name__ == "__main__":
    unittest.main()
