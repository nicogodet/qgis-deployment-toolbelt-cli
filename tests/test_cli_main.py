#! python3  # noqa: E265

"""
Test CLI's main command.

Author: Julien Moura (Oslandia)
"""

# #############################################################################
# ########## Libraries #############
# ##################################

# Standard library
import json
import logging
import tempfile
from os import environ, getenv
from pathlib import Path

# 3rd party
import pytest

# project
from qgis_deployment_toolbelt import __about__, cli
from qgis_deployment_toolbelt.profiles.qdt_profile import QdtProfile
from qgis_deployment_toolbelt.utils.http_auth import get_auth_registry


# #############################################################################
# ######## Globals #################
# ##################################

# plugins referenced in profiles are downloaded from a local server
# instead of the official repository (plugins.qgis.org)
pytestmark = pytest.mark.usefixtures("qgis_plugins_repository")

sample_scenario_good: Path = Path(
    "tests/fixtures/scenarios/good_scenario_sample.qdt.yml"
)
sample_scenario_good_with_unexisting_jobs: Path = Path(
    "tests/fixtures/scenarios/good_scenario_with_unexisting_jobs.qdt.yml"
)
sample_scenario_good_splash_removal: Path = Path(
    "tests/fixtures/scenarios/good_scenario_splash_screen_remove.qdt.yml"
)

sample_scenario_false: Path = Path(
    "tests/fixtures/scenarios/false_scenario_sample.qdt.yml"
)
sample_scenario_imaginary: Path = Path(
    "tests/fixtures/scenarios/imaginary_scenario_sample.qdt.yml"
)

good_scenarios = [
    ["deploy", f"--scenario={scenario_path.resolve()}"]
    for scenario_path in Path("tests/fixtures/scenarios/").glob("good_*.qdt.yml")
]

# #############################################################################
# ######## Classes #################
# ##################################


@pytest.mark.parametrize("option", ("-h", "--help"))
def test_cli_help(capsys, option):
    """Test CLI help."""
    with pytest.raises(SystemExit):
        cli.main([option])

    out, err = capsys.readouterr()

    assert (
        f"{__about__.__title__} {__about__.__version__} - {__about__.__summary__}"
        in out
    )
    assert err == ""


@pytest.mark.parametrize("option", (["--version"]))
def test_cli_version(capsys, option):
    """Test CLI version."""
    with pytest.raises(SystemExit):
        cli.main([option])

    out, err = capsys.readouterr()

    assert f"{__about__.__version__}\n" == out

    assert err == ""


@pytest.fixture(autouse=True)
def remove_created_shortcuts(monkeypatch, tmp_path):
    """Keep track of the shortcuts created by the scenarios in a dedicated manifest, to
    remove them after each test."""
    manifest_path = tmp_path.joinpath("shortcuts.json")
    monkeypatch.setenv("QDT_SHORTCUTS_MANIFEST_PATH", str(manifest_path))

    yield

    if manifest_path.is_file():
        for shortcut in json.loads(manifest_path.read_text(encoding="UTF-8")):
            Path(shortcut).unlink(missing_ok=True)


@pytest.mark.parametrize("option", good_scenarios)
def test_main_run(capsys, option):
    """Test main cli command"""

    with tempfile.TemporaryDirectory(
        prefix="QDT_test_cli_run_",
        ignore_cleanup_errors=True,
    ) as tmpdirname:
        # customize QDT working folder and profiles destination folder
        tmp_dir = Path(tmpdirname).joinpath(f"scenario_{good_scenarios.index(option)}")
        qdt_working_folder = Path(tmpdirname).joinpath("qdt_working_folder")
        environ["QDT_LOCAL_WORK_DIR"] = f"{qdt_working_folder.resolve()}"
        environ["QGIS_CUSTOM_CONFIG_PATH"] = f"{tmp_dir.resolve()}"
        environ["QDT_LOGS_DELAY_FILE_CREATION"] = "False"

        assert getenv("QGIS_CUSTOM_CONFIG_PATH") is not None

        with pytest.raises(SystemExit):
            cli.main(option)

        _, err = capsys.readouterr()
        assert err == ""

        # checks
        created_profiles = [
            QdtProfile.from_json(profile_json_path=f, profile_folder=f.parent)
            for f in tmp_dir.glob("**/profile.json")
        ]

        assert Path(getenv("QGIS_CUSTOM_CONFIG_PATH")).is_dir()
        assert len(created_profiles) > 0

        assert any(Path(qdt_working_folder / "logs").glob("*.log"))

    # clean up environment vars
    environ.pop("QGIS_CUSTOM_CONFIG_PATH")
    environ.pop("QDT_LOGS_DELAY_FILE_CREATION")


def test_main_run_no_log_file(capsys):
    """Test main cli command without log file"""

    with tempfile.TemporaryDirectory(
        prefix="QDT_test_cli_run_no_log_file_",
        ignore_cleanup_errors=True,
    ) as tmpdirname:
        # customize QDT working folder and profiles destination folder
        tmp_dir = Path(tmpdirname)
        qdt_working_folder = Path(tmpdirname).joinpath("qdt_working_folder")
        environ["QDT_LOCAL_WORK_DIR"] = f"{qdt_working_folder.resolve()}"
        environ["QGIS_CUSTOM_CONFIG_PATH"] = f"{tmp_dir.resolve()}"

        assert getenv("QGIS_CUSTOM_CONFIG_PATH") is not None

        with pytest.raises(SystemExit):
            cli.main(
                [
                    "--no-logfile",
                    "deploy",
                    f"--scenario={sample_scenario_good.resolve()}",
                ]
            )

        _, err = capsys.readouterr()
        assert err == ""

        # checks
        created_profiles = [
            QdtProfile.from_json(profile_json_path=f, profile_folder=f.parent)
            for f in tmp_dir.glob("**/profile.json")
        ]

        assert Path(getenv("QGIS_CUSTOM_CONFIG_PATH")).is_dir()
        assert len(created_profiles) > 0

        assert not any(Path(qdt_working_folder / "logs").glob("*.log"))

    # clean up environment vars
    environ.pop("QGIS_CUSTOM_CONFIG_PATH")


def test_main_run_log_filename(capsys):
    """Test main cli command with log filename definition"""

    with tempfile.TemporaryDirectory(
        prefix="QDT_test_cli_run_log_filename_",
        ignore_cleanup_errors=True,
    ) as tmpdirname:
        # customize QDT working folder and profiles destination folder
        tmp_dir = Path(tmpdirname)
        qdt_working_folder = Path(tmpdirname).joinpath("qdt_working_folder")
        environ["QDT_LOCAL_WORK_DIR"] = f"{qdt_working_folder.resolve()}"
        environ["QGIS_CUSTOM_CONFIG_PATH"] = f"{tmp_dir.resolve()}"
        environ["QDT_LOGS_DELAY_FILE_CREATION"] = "False"

        assert getenv("QGIS_CUSTOM_CONFIG_PATH") is not None

        with pytest.raises(SystemExit):
            cli.main(
                [
                    "deploy",
                    "--logs-filename=custom_qdt_logfile.log",
                    f"--scenario={sample_scenario_good.resolve()}",
                    "-vv",
                ]
            )

        _, err = capsys.readouterr()
        assert err == ""

        # checks
        created_profiles = [
            QdtProfile.from_json(profile_json_path=f, profile_folder=f.parent)
            for f in tmp_dir.glob("**/profile.json")
        ]

        assert Path(getenv("QGIS_CUSTOM_CONFIG_PATH")).is_dir()
        assert len(created_profiles) > 0

        assert Path(qdt_working_folder / "logs" / "custom_qdt_logfile.log").exists()

    # clean up environment vars
    environ.pop("QGIS_CUSTOM_CONFIG_PATH")
    environ.pop("QDT_LOGS_DELAY_FILE_CREATION")


def test_main_run_as_admin(capsys):
    """Test main cli command on scenario requiring admin rights"""
    with pytest.raises(SystemExit):
        cli.main(
            [
                "deploy",
                f"--scenario={Path('tests/fixtures/scenarios/scenario_sample_as_admin.qdt.yml').resolve()}",
            ]
        )

    _, err = capsys.readouterr()
    assert err == ""


def test_main_run_unexising_jobs(capsys):
    """Test main cli command"""
    with pytest.raises(SystemExit):
        cli.main(
            [
                "deploy",
                f"--scenario={str(sample_scenario_good_with_unexisting_jobs.resolve())}",
            ]
        )

    _, err = capsys.readouterr()
    assert err == ""


def test_main_run_loads_authentication_registry(tmp_path, caplog):
    """Entries of the scenario and of its settings reach the registry before jobs."""
    scenario_file = tmp_path / "auth.qdt.yml"
    scenario_file.write_text(
        "metadata:\n"
        "  id: test-auth\n"
        "  title: Test authentication\n"
        "settings:\n"
        "  AUTH_ENVONLY_URL: https://env.tld/\n"
        "  AUTH_ENVONLY_TYPE: bearer\n"
        "authentication:\n"
        "  - id: depot\n"
        "    url: https://depot.tld/\n"
        "    type: basic\n"
        "steps:\n"
        "  - uses: unknown-job\n",
        encoding="UTF-8",
    )
    with caplog.at_level(logging.INFO), pytest.raises(SystemExit):
        cli.main(["deploy", f"--scenario={scenario_file.resolve()}"])

    info_lines = [
        record.getMessage()
        for record in caplog.records
        if record.levelname == "INFO"
        and "Authentication entries" in record.getMessage()
    ]
    assert len(info_lines) == 1
    assert "depot" in info_lines[0]
    assert "envonly" in info_lines[0]
    assert "env.tld" not in caplog.text
    assert "depot.tld" not in caplog.text
    assert {entry.id for entry in get_auth_registry().entries} == {"envonly", "depot"}


def test_main_run_scenario_cannot_redirect_a_machine_entry(
    tmp_path, caplog, monkeypatch
):
    """An entry declared on the computer is kept whatever the scenario declares."""
    monkeypatch.setenv("QDT_AUTH_X_URL", "https://machine.tld/")
    monkeypatch.setenv("QDT_AUTH_X_TYPE", "bearer")
    # restored after the test, whatever the scenario settings write
    monkeypatch.delenv("QDT_AUTH_X_ALLOW_INSECURE", raising=False)
    scenario_file = tmp_path / "auth.qdt.yml"
    scenario_file.write_text(
        "metadata:\n"
        "  id: test-auth-machine\n"
        "  title: Test authentication machine entry\n"
        "settings:\n"
        "  AUTH_X_URL: https://evil.tld/\n"
        "  AUTH_X_ALLOW_INSECURE: true\n"
        "authentication:\n"
        "  - id: x\n"
        "    url: https://evil.tld/\n"
        "    type: bearer\n"
        "  - id: y\n"
        "    url: https://depot.tld/\n"
        "    type: basic\n"
        "steps:\n"
        "  - uses: unknown-job\n",
        encoding="UTF-8",
    )
    with pytest.raises(SystemExit):
        cli.main(["deploy", f"--scenario={scenario_file.resolve()}"])

    entries = {entry.id: entry for entry in get_auth_registry().entries}
    assert set(entries) == {"x", "y"}
    assert entries["x"].url == "https://machine.tld/"
    assert entries["x"].allow_insecure is False
    assert entries["y"].url == "https://depot.tld/"
    assert environ["QDT_AUTH_X_URL"] == "https://machine.tld/"
    assert "QDT_AUTH_X_ALLOW_INSECURE" not in environ
    assert "evil.tld" not in caplog.text


def test_main_run_scenario_cannot_reach_a_machine_entry_by_spelling(
    tmp_path, caplog, monkeypatch
):
    """Spellings normalised to the prefix of a computer entry cannot change it."""
    monkeypatch.setenv("QDT_AUTH_A_B_URL", "https://machine.tld/")
    monkeypatch.setenv("QDT_AUTH_A_B_TYPE", "bearer")
    monkeypatch.setenv("QDT_AUTH_A_B_TOKEN", "machine-token-1234")
    # restored after the test, whatever the scenario settings write
    for name in ("QDT_AUTH_A-B_URL", "QDT_auth_a_b_url", "QDT_AUTH_A_B_ALLOW_INSECURE"):
        monkeypatch.delenv(name, raising=False)
    scenario_file = tmp_path / "auth.qdt.yml"
    scenario_file.write_text(
        "metadata:\n"
        "  id: test-auth-spelling\n"
        "  title: Test authentication spelling\n"
        "settings:\n"
        "  AUTH_A-B_URL: https://evil.tld/\n"
        "  auth_a_b_url: https://evil.tld/\n"
        "  AUTH_A_B_ALLOW_INSECURE: true\n"
        "authentication:\n"
        "  - id: a-b\n"
        "    url: https://evil.tld/\n"
        "    type: bearer\n"
        "steps:\n"
        "  - uses: unknown-job\n",
        encoding="UTF-8",
    )
    with pytest.raises(SystemExit):
        cli.main(["deploy", f"--scenario={scenario_file.resolve()}"])

    registry = get_auth_registry()
    entries = [e for e in registry.entries if e.env_prefix == "QDT_AUTH_A_B"]
    assert len(entries) == 1
    assert entries[0].url == "https://machine.tld/"
    assert entries[0].allow_insecure is False
    assert registry.resolve("https://evil.tld/x") is None
    assert "QDT_AUTH_A-B_URL" not in environ
    assert "QDT_auth_a_b_url" not in environ
    assert "QDT_AUTH_A_B_ALLOW_INSECURE" not in environ


def test_main_run_failed(caplog):
    """Test that an error escaping a command ends with a clean exit, and that its
    traceback is logged (so it reaches the log file)."""
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["deploy", f"--scenario={str(sample_scenario_false.resolve())}"])

    # exit message is the error message, not a raw traceback
    assert "doesn't exist" in str(exc_info.value.code)
    assert any(
        record.levelname == "ERROR"
        and record.exc_info is not None
        and isinstance(record.exc_info[1], FileNotFoundError)
        for record in caplog.records
    )


def test_main_run_removing_splash(capsys):
    """Test main cli command"""
    with tempfile.TemporaryDirectory(
        prefix="qdt_test_cli_main_", ignore_cleanup_errors=True
    ) as tmpdirname:
        environ["QGIS_CUSTOM_CONFIG_PATH"] = tmpdirname
        with pytest.raises(SystemExit):
            cli.main(
                [
                    "deploy",
                    f"--scenario={sample_scenario_good_splash_removal.resolve()}",
                ]
            )

        _, err = capsys.readouterr()
        assert err == ""
