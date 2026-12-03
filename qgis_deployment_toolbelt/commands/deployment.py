#! python3  # noqa: E265

"""
Sub-command in charge of running the main logic.

Author: Julien M. (https://github.com/guts)
"""

# #############################################################################
# ########## Libraries #############
# ##################################

# Standard library
import argparse
import logging
from os import environ, getenv
from pathlib import Path
from sys import platform as opersys

# submodules
from qgis_deployment_toolbelt.constants import (
    SUPPORTED_OPERATING_SYSTEMS_CODENAMES,
    get_qdt_working_directory,
)
from qgis_deployment_toolbelt.exceptions import InvalidScenarioError, QdtError
from qgis_deployment_toolbelt.jobs import JobsOrchestrator
from qgis_deployment_toolbelt.scenarios import ScenarioReader
from qgis_deployment_toolbelt.utils.bouncer import exit_cli_error, exit_cli_success
from qgis_deployment_toolbelt.utils.check_path import check_path
from qgis_deployment_toolbelt.utils.file_downloader import download_remote_file_to_local
from qgis_deployment_toolbelt.utils.http_auth import (
    auth_setting_prefix,
    configure_auth_registry,
    machine_auth_prefixes,
)
from qgis_deployment_toolbelt.utils.redaction import REDACTED
from qgis_deployment_toolbelt.utils.str2bool import str2bool
from qgis_deployment_toolbelt.utils.url_helpers import filename_from_url


# #############################################################################
# ########## Globals ###############
# ##################################

logger = logging.getLogger(__name__)

SENSITIVE_SETTING_NAME_PARTS = ("TOKEN", "PASSWORD", "SECRET", "KEY")


# ############################################################################
# ########## FUNCTIONS ###########
# ################################


def _configure_authentication(
    scenario: ScenarioReader, machine_prefixes: frozenset[str]
) -> None:
    """Load the authentication entries of the scenario into the registry, logging
    their identifiers only (an URL may hold credentials, a secret never is logged).
    """
    entries = configure_auth_registry(
        scenario.auth_entries, protected_prefixes=machine_prefixes
    ).entries
    if entries:
        logger.info(
            f"Authentication entries: {len(entries)} "
            f"({', '.join(entry.id for entry in entries)})."
        )


def _is_machine_auth_setting(name: str, machine_prefixes: frozenset[str]) -> bool:
    """Tell if a setting would overwrite or complete an authentication variable of
    the computer: the scenario must not redirect a secret pinned by the computer."""
    upper_name = name.upper()
    if not upper_name.startswith("QDT_AUTH_"):
        return False
    return (
        name in environ
        or upper_name in environ
        or auth_setting_prefix(upper_name) in machine_prefixes
    )


def _apply_scenario_settings(
    settings: object, machine_prefixes: frozenset[str]
) -> None:
    """Set the settings of the scenario as QDT_ environment variables, except the
    authentication variables of the computer."""
    if isinstance(settings, dict):
        for envvar_name, envvar_value in settings.items():
            if envvar_value is not None:
                logger.debug(
                    f"Setting environment variable QDT_{envvar_name} = "
                    f"{_loggable_setting_value(envvar_name, envvar_value)}."
                )
                if isinstance(envvar_name, str) and envvar_name.startswith("QDT_"):
                    logger.warning(
                        "Do not prefix environment variable name with 'QDT_' in "
                        "scenario settings, it's automatically done during scenario "
                        f"processing. Prefix has been removed from {envvar_name}. "
                        "Please, edit your scenario to not see this warning anymore."
                    )
                    envvar_name = envvar_name.removeprefix("QDT_")

                prefixed_envvar_name = f"QDT_{envvar_name}"

                if _is_machine_auth_setting(prefixed_envvar_name, machine_prefixes):
                    logger.warning(
                        f"Setting {prefixed_envvar_name} ignored: a scenario cannot "
                        "change an authentication variable of the computer."
                    )
                    continue

                if prefixed_envvar_name in environ:
                    logger.warning(
                        f"Environment variable {prefixed_envvar_name} already set. "
                        "Overwriting it with new value."
                    )

                environ[prefixed_envvar_name] = str(envvar_value)
            else:
                logger.debug(f"Ignored None value: {envvar_name}.")
    else:
        logger.debug("No settings defined in the scenario.")


def _loggable_setting_value(name: str, value: object) -> str:
    """Return the value of a scenario setting as it can safely be logged."""
    if any(part in str(name).upper() for part in SENSITIVE_SETTING_NAME_PARTS):
        return REDACTED
    return str(value)


def get_remote_scenario_from_url(remote_url: str) -> Path:
    """Download remote scenario and return local file path.

    Args:
        remote_url (str): URL to remote scenario

    Returns:
        Path: local path to downloaded scenario.
    """
    try:
        local_filepath_for_remote_scenario = (
            f"remote_scenarios/{filename_from_url(remote_url)}"
        )
    except Exception as err:
        local_filepath_for_remote_scenario = "remote_scenarios/default/scenario.qdt.yml"
        logger.warning(
            f"Failed to extract a proper filename from URL: {remote_url}."
            f" Trace: {err}. Fallback to default: {local_filepath_for_remote_scenario}"
        )

    return download_remote_file_to_local(
        remote_url_to_download=remote_url,
        local_file_path=Path(
            get_qdt_working_directory().parent,
            local_filepath_for_remote_scenario,
        ),
        use_stream=str2bool(getenv("QDT_STREAMED_DOWNLOADS", True)),
    )


# ############################################################################
# ########## CLI #################
# ################################


def parser_main_deployment(
    subparser: argparse.ArgumentParser,
) -> argparse.ArgumentParser:
    """Set the argument parser for deployment subcommand.

    Args:
        subparser (argparse.ArgumentParser): parser to set up

    Returns:
        argparse.ArgumentParser: parser ready to use
    """
    subparser.add_argument(
        "-s",
        "--scenario",
        help="Scenario path, local or remote (HTTP/S).",
        default=getenv("QDT_SCENARIO_PATH", Path("./scenario.qdt.yml")),
        type=str,
        dest="scenario_filepath",
    )

    subparser.set_defaults(func=run)

    return subparser


# ############################################################################
# ########## MAIN ################
# ################################


def run(args: argparse.Namespace):
    """Run the main logic.

    Args:
        args (argparse.Namespace): arguments passed to the subcommand
    """
    logger.debug(f"Running {args.command} with {args}")

    # check if scenario file is local or remote
    if isinstance(args.scenario_filepath, str) and args.scenario_filepath.startswith(
        ("http",)
    ):
        args.scenario_filepath = get_remote_scenario_from_url(
            remote_url=args.scenario_filepath
        )

    # checks
    check_path(
        input_path=args.scenario_filepath,
        must_be_a_file=True,
        must_be_readable=True,
        must_exists=True,
    )

    # -- Load and validate scenario --
    try:
        scenario: ScenarioReader = ScenarioReader(in_yaml=Path(args.scenario_filepath))
    except (OSError, InvalidScenarioError) as err:
        exit_cli_error(f"Unable to read the scenario. {err}", abort=True)

    # Check the validity of the scenario
    scenario_validity = scenario.validate_scenario()
    if not scenario_validity[0]:
        result_scenario_validity = (
            "Scenario validation failed. Please check the scenario file."
            "\nValidation report:\n- {}".format("\n- ".join(scenario_validity[1]))
        )
        exit_cli_error(result_scenario_validity)

    # check operating system
    if opersys not in SUPPORTED_OPERATING_SYSTEMS_CODENAMES:
        raise OSError(
            f"Your operating system {opersys} is not supported. "
            f"Supported platforms: {','.join(SUPPORTED_OPERATING_SYSTEMS_CODENAMES)}."
        )

    # -- Run --

    # Use metadata to inform which scenario is running
    if scenario_summary := scenario.summary:
        logger.info(f"Running scenario: {scenario_summary}")

    # entries declared on the computer, before the settings can add any
    machine_prefixes = machine_auth_prefixes(environ)

    # Set environment vars for the scenario
    _apply_scenario_settings(scenario.settings, machine_prefixes)

    # settings may declare AUTH_<ID>_URL entries: load the registry once they are set
    _configure_authentication(scenario, machine_prefixes)

    qdt_local_working_folder = get_qdt_working_directory(
        specific_value=(scenario.settings or {}).get("LOCAL_QDT_WORKDIR"),
    )
    logger.info(f"QDT working folder: {qdt_local_working_folder}")
    environ["QDT_LOCAL_QDT_WORKDIR"] = f"{qdt_local_working_folder.resolve()}"
    environ["QDT_TMP_RUNNING_SCENARIO_ID"] = str(scenario.metadata.get("id"))

    # -- STEPS JOBS
    steps_ok: list = []
    orchestrator: JobsOrchestrator = JobsOrchestrator()

    # filter out unrecognized jobs
    logger.debug("Filtering valid steps in scenario...")
    for step in scenario.steps:
        if step.get("uses") not in orchestrator.jobs_ids:
            logger.warning(f"{step.get('uses')} not found in available jobs. Skipping.")
            continue

        steps_ok.append(step)

    # run jobs
    logger.info(f"{len(steps_ok)} jobs about to run in this scenario")
    for step in steps_ok:
        logger.info(f"Running step: {step.get('uses')}")
        try:
            job = orchestrator.init_job_class_from_id(
                job_id=step.get("uses"), options=step.get("with")
            )
            job.run()
        except Exception as err:
            exit_cli_error(err, exc_info=not isinstance(err, QdtError))

    # exit nicely
    exit_cli_success("Deployment achieved!")
