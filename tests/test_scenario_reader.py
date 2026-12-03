#! python3  # noqa E265

"""Usage from the repo root folder:

.. code-block:: python

    # for whole test
    python -m unittest tests.test_scenario_reader
    # for specific
    python -m unittest tests.test_scenario_reader.TestScenarioReader.test_load_from_yaml
"""

# #############################################################################
# ########## Libraries #############
# ##################################

# Standard library
import logging
import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

# 3rd party
import pytest

# module target
from qgis_deployment_toolbelt.__about__ import __version_clean__
from qgis_deployment_toolbelt.exceptions import InvalidScenarioError
from qgis_deployment_toolbelt.scenarios.scenario_reader import ScenarioReader


# #############################################################################
# ########## Globals ###############
# ##################################

_AUTH_BASE = (
    b"metadata:\n  id: test\n  title: Test\n"
    b"settings:\n"
    b"steps:\n  - uses: qprofiles-synchronizer\n"
)


# #############################################################################
# ########## Classes ###############
# ##################################


class TestScenarioReader(unittest.TestCase):
    """Test module."""

    # -- Standard methods --------------------------------------------------------
    @classmethod
    def setUpClass(cls):
        """Executed when module is loaded before any test."""
        cls.good_scenario_files = sorted(
            Path("tests/fixtures/").glob("scenarios/good_*.y*ml")
        )

    # standard methods
    def setUp(self):
        """Fixtures prepared before each test."""
        pass

    def tearDown(self):
        """Executed after each test."""
        pass

    # -- TESTS ---------------------------------------------------------
    def test_load_from_yaml(self):
        """Test YAML loader"""
        for i in self.good_scenario_files:
            reader = ScenarioReader(in_yaml=i)
            self.assertIsInstance(reader.scenario, dict)

            # scenario sections
            self.assertIn("settings", reader.scenario)
            self.assertIn("metadata", reader.scenario)
            self.assertIn("steps", reader.scenario)

            # validation
            validation = reader.validate_scenario()
            self.assertIsInstance(validation, tuple)
            self.assertEqual(len(validation), 2)
            self.assertIsInstance(validation[0], bool)
            self.assertIsInstance(validation[1], list)

            # properties
            self.assertIsInstance(reader.metadata, dict)
            self.assertIsInstance(reader.settings, dict)
            self.assertIsInstance(reader.steps, list)

    def test_missing_scenario(self):
        """Test missing scenario."""
        with self.assertRaises(TypeError):
            ScenarioReader()

        with self.assertRaises(TypeError):
            yaml_as_dict = {"metadata": {"name": "test"}}
            ScenarioReader(yaml_as_dict)

    def test_invalid_yaml_syntax(self):
        """Test that a YAML syntax error raises InvalidScenarioError with its
        location, from a file and from a buffer."""
        bad_yaml = "metadata:\n  title: [unclosed\nsteps: []\n"

        with TemporaryDirectory(prefix="qdt_test_scenario_") as tmp_dir:
            scenario_path = Path(tmp_dir, "bad_syntax.qdt.yml")
            scenario_path.write_text(bad_yaml, encoding="UTF-8")

            with self.assertRaises(InvalidScenarioError) as ctx:
                ScenarioReader(in_yaml=scenario_path)

        self.assertIn("line", str(ctx.exception))
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertIsNotNone(ctx.exception.__cause__)

        with self.assertRaises(InvalidScenarioError):
            ScenarioReader(in_yaml=BytesIO(bad_yaml.encode("UTF-8")))

    def test_invalid_scenario_encoding(self):
        """Test that a scenario file not encoded in UTF-8 raises InvalidScenarioError."""
        with TemporaryDirectory(prefix="qdt_test_scenario_") as tmp_dir:
            scenario_path = Path(tmp_dir, "cp1252.qdt.yml")
            scenario_path.write_bytes(
                "metadata:\n  title: Déploiement\n".encode("cp1252")
            )

            with self.assertRaises(InvalidScenarioError) as ctx:
                ScenarioReader(in_yaml=scenario_path)

        self.assertIn("UTF-8", str(ctx.exception))
        self.assertIsInstance(ctx.exception.__cause__, UnicodeDecodeError)

    def test_empty_scenario_left_to_validation(self):
        """Test that an empty scenario is parsed and reported by validate_scenario."""
        reader = ScenarioReader(in_yaml=BytesIO(b""))
        self.assertIsNone(reader.scenario)
        self.assertFalse(reader.validate_scenario()[0])

    def test_qdt_min_version_satisfied(self):
        """Test qdt_min_version metadata when the running QDT version is recent
        enough."""
        reader = ScenarioReader(
            in_yaml="tests/fixtures/scenarios/good_scenario_sample.qdt.yml"
        )
        is_compatible, error_message = reader.is_qdt_version_compatible()
        self.assertTrue(is_compatible)
        self.assertIsNone(error_message)

        valid, report = reader.validate_scenario()
        self.assertTrue(valid)
        self.assertEqual(report, [])

    def test_qdt_min_version_too_high(self):
        """Test qdt_min_version metadata when it's higher than the running QDT
        version."""
        reader = ScenarioReader(
            in_yaml="tests/fixtures/scenarios/bad_scenario_qdt_min_version_too_high.qdt.yml"
        )
        is_compatible, error_message = reader.is_qdt_version_compatible()
        self.assertFalse(is_compatible)
        self.assertIsNotNone(error_message)
        self.assertIn(__version_clean__, error_message)

        valid, report = reader.validate_scenario()
        self.assertFalse(valid)
        self.assertEqual(len(report), 1)

    def test_qdt_min_version_invalid(self):
        """Test qdt_min_version metadata when it's not a valid version specifier."""
        reader = ScenarioReader(
            in_yaml="tests/fixtures/scenarios/bad_scenario_qdt_min_version_invalid.qdt.yml"
        )
        is_compatible, error_message = reader.is_qdt_version_compatible()
        self.assertIsNone(is_compatible)
        self.assertIsNotNone(error_message)

        valid, report = reader.validate_scenario()
        self.assertFalse(valid)
        self.assertEqual(len(report), 1)

    def test_qdt_min_version_absent(self):
        """Test qdt_min_version metadata when it's not set: scenario should
        remain valid."""
        for i in self.good_scenario_files:
            reader = ScenarioReader(in_yaml=i)
            if "qdt_min_version" not in reader.metadata:
                is_compatible, error_message = reader.is_qdt_version_compatible()
                self.assertTrue(is_compatible)
                self.assertIsNone(error_message)

    def test_summary_with_description(self):
        """Summary includes title, id and description when the latter is set."""
        reader = ScenarioReader(
            in_yaml=Path("tests/fixtures/scenarios/good_scenario_sample.qdt.yml")
        )
        summary = reader.summary
        self.assertTrue(summary.startswith(f"{reader.metadata['title']} "))
        self.assertIn(f"({reader.metadata['id']}).", summary)
        self.assertIn(reader.metadata["description"].strip()[:20], summary)

    def test_summary_without_description(self):
        """`metadata.description` is optional: no KeyError, no trailing text."""
        reader = ScenarioReader(
            in_yaml=Path(
                "tests/fixtures/scenarios/scenario_metadata_without_description.qdt.yml"
            )
        )
        self.assertNotIn("description", reader.metadata)
        valid, _ = reader.validate_scenario()
        self.assertTrue(valid)
        self.assertEqual(
            reader.summary,
            "Test scenario of QDT without description "
            "(test-scenario-without-description).",
        )

    def test_summary_with_empty_description(self):
        """An empty or null description is handled like a missing one."""
        reader = ScenarioReader(
            in_yaml=Path(
                "tests/fixtures/scenarios/scenario_metadata_without_description.qdt.yml"
            )
        )
        for empty in (None, "", "  \n"):
            reader.scenario["metadata"]["description"] = empty
            self.assertTrue(
                reader.summary.endswith("(test-scenario-without-description).")
            )

    def test_summary_without_metadata(self):
        """No metadata dict, no summary."""
        reader = ScenarioReader(
            in_yaml=Path(
                "tests/fixtures/scenarios/scenario_metadata_without_description.qdt.yml"
            )
        )
        reader.scenario["metadata"] = None
        self.assertIsNone(reader.summary)

    def test_validate_missing_required_metadata(self):
        """`metadata.id` and `metadata.title` are required by the schema."""
        path = Path(
            "tests/fixtures/scenarios/scenario_metadata_without_description.qdt.yml"
        )
        for key in ("id", "title"):
            for value in ("absent", None, "  "):
                reader = ScenarioReader(in_yaml=path)
                if value == "absent":
                    del reader.scenario["metadata"][key]
                else:
                    reader.scenario["metadata"][key] = value
                valid, report = reader.validate_scenario()
                self.assertFalse(valid, f"{key}={value!r}")
                self.assertEqual(len(report), 1)
                self.assertIn(key, report[0])

    def test_validate_empty_scenario(self):
        """An empty file is reported as invalid instead of raising a TypeError."""
        reader = ScenarioReader(in_yaml=BytesIO(b""))
        self.assertIsNone(reader.scenario)

        valid, report = reader.validate_scenario()
        self.assertFalse(valid)
        self.assertEqual(len(report), 1)

    def test_authentication_section_valid(self):
        """A well-formed authentication section is valid and exposes its entries."""
        reader = ScenarioReader(
            in_yaml=BytesIO(
                _AUTH_BASE
                + b"authentication:\n"
                + b"  - id: depot\n"
                + b"    url: https://sig.exemple.fr/p/\n"
                + b"    type: basic\n"
            )
        )
        self.assertEqual(reader.validate_scenario(), (True, []))
        self.assertEqual([entry.id for entry in reader.auth_entries], ["depot"])

    def test_authentication_section_invalid(self):
        """Invalid entries and a malformed section make the scenario invalid, without
        any entry URL in the report."""
        reader = ScenarioReader(
            in_yaml=BytesIO(
                _AUTH_BASE
                + b"authentication:\n"
                + b"  - id: depot\n"
                + b"    url: http://sig.exemple.fr/\n"
                + b"    type: basic\n"
            )
        )
        valid, report = reader.validate_scenario()
        self.assertFalse(valid)
        self.assertIn("depot", "\n".join(report))
        self.assertNotIn("sig.exemple.fr", "\n".join(report))
        self.assertEqual(reader.auth_entries, [])

        reader = ScenarioReader(in_yaml=BytesIO(_AUTH_BASE + b"authentication: oops\n"))
        valid, report = reader.validate_scenario()
        self.assertFalse(valid)
        self.assertEqual(len(report), 1)
        self.assertEqual(reader.auth_entries, [])

    def test_authentication_absent(self):
        """Without authentication section, there is no entry and the scenario is valid."""
        reader = ScenarioReader(in_yaml=BytesIO(_AUTH_BASE))
        self.assertIsNone(reader.authentication)
        self.assertEqual(reader.auth_entries, [])
        self.assertEqual(reader.validate_scenario(), (True, []))

    def test_settings_refuse_secrets(self):
        """Secrets are refused in settings, with or without the QDT_ prefix."""
        for settings in (
            b"  AUTH_DEPOT_TOKEN: abc\n",
            b"  QDT_AUTH_DEPOT_PASSWORD: abc\n",
            b"  auth_depot_token: abc\n",
            b"  Qdt_Auth_Depot_Password: abc\n",
        ):
            reader = ScenarioReader(
                in_yaml=BytesIO(
                    _AUTH_BASE.replace(b"settings:\n", b"settings:\n" + settings)
                )
            )
            valid, report = reader.validate_scenario()
            self.assertFalse(valid, settings)
            self.assertIn("holds a secret", "\n".join(report))

        reader = ScenarioReader(
            in_yaml=BytesIO(
                _AUTH_BASE.replace(
                    b"settings:\n", b"settings:\n  AUTH_DEPOT_TOKEN: abc\n"
                )
            )
        )
        self.assertEqual(
            reader.validate_scenario()[1],
            [
                "Setting 'AUTH_DEPOT_TOKEN' holds a secret: secrets must not be "
                "stored in a scenario. Set the QDT_AUTH_DEPOT_TOKEN environment "
                "variable on the computer instead."
            ],
        )

        reader = ScenarioReader(
            in_yaml=BytesIO(
                _AUTH_BASE.replace(
                    b"settings:\n", b"settings:\n  auth_depot_token: abc\n"
                )
            )
        )
        self.assertEqual(
            reader.validate_scenario()[1],
            [
                "Setting 'auth_depot_token' holds a secret: secrets must not be "
                "stored in a scenario. Set the QDT_AUTH_DEPOT_TOKEN environment "
                "variable on the computer instead."
            ],
        )

        reader = ScenarioReader(
            in_yaml=BytesIO(
                _AUTH_BASE.replace(
                    b"settings:\n",
                    b"settings:\n  AUTH_DEPOT_URL: https://x/\n  auth_depot_username: bob\n",
                )
            )
        )
        self.assertEqual(reader.validate_scenario(), (True, []))

    def test_validate_sections_types(self):
        """Settings and steps sections are type-checked, a null settings section
        being handled as no settings and at least one step being required."""
        base = b"metadata:\n  id: test\n  title: Test\n"
        one_step = b"steps:\n  - uses: qprofiles-synchronizer\n"
        cases: tuple[tuple[bytes, bool], ...] = (
            (b"settings:\n" + one_step, True),
            (b"settings: [a, b]\n" + one_step, False),
            (b"settings:\nsteps: []\n", False),
            (b"settings:\nsteps:\n", False),
            (b"settings:\nsteps:\n  - qprofiles-synchronizer\n", False),
            (b"settings:\nsteps:\n  - name: no job\n", False),
            (b"settings:\nsteps:\n  - uses:\n", False),
            (b"settings:\nsteps:\n  - uses: ''\n", False),
            (b"settings:\nsteps:\n  - uses: ' '\n", False),
            (b"settings:\nsteps:\n  - uses: 42\n", False),
        )
        for sections, expected_validity in cases:
            reader = ScenarioReader(in_yaml=BytesIO(base + sections))
            valid, report = reader.validate_scenario()
            self.assertIs(valid, expected_validity, sections)
            self.assertEqual(len(report), 0 if expected_validity else 1, report)


@pytest.mark.parametrize("with_min_version", [True, False])
def test_authentication_warns_without_min_version(caplog, with_min_version):
    base = _AUTH_BASE
    if with_min_version:
        base = base.replace(
            b"title: Test\n", b"title: Test\n  qdt_min_version: 0.1.0\n"
        )
    reader = ScenarioReader(in_yaml=BytesIO(base + b"authentication: []\n"))
    with caplog.at_level(logging.WARNING):
        valid, _ = reader.validate_scenario()
    assert valid
    assert ("qdt_min_version" in caplog.text) is not with_min_version
