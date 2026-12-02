#! python3  # noqa: E265

"""
Test CLI's main command.

Author: Julien Moura (Oslandia)
"""

# #############################################################################
# ########## Libraries #############
# ##################################

# Standard library
import logging
import tempfile
from os import environ
from pathlib import Path

# 3rd party
# project
from qgis_deployment_toolbelt.utils.journalizer import configure_logger
from qgis_deployment_toolbelt.utils.redaction import RedactingFormatter


def test_configure_logger_logfile():
    with tempfile.TemporaryDirectory(
        prefix="QDT_test_journalizer_logfile",
        ignore_cleanup_errors=True,
    ) as tmpdirname:
        environ["QDT_LOGS_DELAY_FILE_CREATION"] = "False"
        configure_logger(verbosity=4, logfile="test.log", logs_folder=Path(tmpdirname))
        assert Path(Path(tmpdirname) / "test.log").exists()

    # clean up environment vars
    environ.pop("QDT_LOGS_DELAY_FILE_CREATION")


def test_configure_logger_default_log_dir():
    with tempfile.TemporaryDirectory(
        prefix="QDT_test_journalizer_default_log_dir",
        ignore_cleanup_errors=True,
    ) as tmpdirname:
        qdt_working_folder = Path(tmpdirname).joinpath("qdt_working_folder")
        environ["QDT_LOCAL_WORK_DIR"] = f"{qdt_working_folder.resolve()}"

        environ["QDT_LOGS_DELAY_FILE_CREATION"] = "False"
        configure_logger(verbosity=4, logfile="test.log")
        assert Path(Path(qdt_working_folder) / "logs" / "test.log").exists()

    # clean up environment vars
    environ.pop("QDT_LOGS_DELAY_FILE_CREATION")
    environ.pop("QDT_LOCAL_WORK_DIR")


def test_log_file_redacts_secrets(tmp_path, monkeypatch):
    root = logging.getLogger()
    monkeypatch.setattr(
        root, "handlers", []
    )  # otherwise basicConfig does nothing under pytest
    monkeypatch.setattr(root, "level", root.level)
    configure_logger(verbosity=3, logfile="redact.log", logs_folder=tmp_path)
    try:
        assert all(isinstance(h.formatter, RedactingFormatter) for h in root.handlers)
        logging.getLogger("qdt.test").warning("proxy http://u:p4ss@proxy:3128")
    finally:
        for handler in root.handlers:
            handler.close()
    content = (tmp_path / "redact.log").read_text(encoding="UTF-8")
    assert "p4ss" not in content
    assert "http://u:***@proxy:3128" in content
