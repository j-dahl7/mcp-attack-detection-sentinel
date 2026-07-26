import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEPLOY = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")
VERIFY = (ROOT / "scripts" / "Test-MCPDetections.ps1").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


class LabContractTests(unittest.TestCase):
    def test_expected_definitions_are_valid_json(self):
        rules = sorted((ROOT / "analytics-rules").glob("*.json"))
        hunting = sorted((ROOT / "hunting").glob("*.kql"))
        self.assertEqual(len(rules), 5)
        self.assertEqual(len(hunting), 7)
        for path in rules:
            definition = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(definition["kind"], "Scheduled")
            self.assertTrue(definition["properties"]["query"].strip())
        workbook = json.loads((ROOT / "workbook" / "mcp-security-posture.json").read_text(encoding="utf-8"))
        self.assertEqual(workbook["version"], "Notebook/1.0")

    def test_deployment_is_manifest_bound_and_deterministic(self):
        for required in (
            "SupportsShouldProcess",
            "Get-StableGuid",
            ".mcp-attack-detection-state.json",
            "nine-lives-mcp-attack-detection-v1",
            "Refusing to adopt",
            "Assert-OwnedRule",
            "Assert-OwnedSavedSearch",
            "Assert-OwnedWorkbook",
        ):
            self.assertIn(required, DEPLOY)

        broad_delete_patterns = (
            "alert-rule list",
            "saved-search list",
            "az resource list",
            "starts_with(displayName",
            "contains(name",
            "-like \"LAB - MCP*\"",
        )
        for forbidden in broad_delete_patterns:
            self.assertNotIn(forbidden, DEPLOY)

    def test_rules_are_disabled_without_explicit_opt_in(self):
        self.assertIn("$definition.properties.enabled = [bool]$EnableRules", DEPLOY)
        self.assertIn("-EnableRules", README)
        self.assertRegex(README, r"deployed disabled")

    def test_cleanup_and_validation_use_exact_manifest_resources(self):
        self.assertIn("Cleanup requires the exact ownership manifest", DEPLOY)
        self.assertIn("$state.rules", DEPLOY)
        self.assertIn("$state.savedSearches", DEPLOY)
        self.assertIn("$state.workbook.resourceId", DEPLOY)
        self.assertIn("exit 1", VERIFY)
        self.assertNotIn("alert-rule list", VERIFY)
        self.assertNotIn("saved-search list", VERIFY)
        self.assertNotIn("az resource list", VERIFY)

    def test_dynamic_set_membership_is_not_string_search(self):
        rule_text = "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "analytics-rules").glob("*.json"))
        self.assertIn("set_has_element", rule_text)
        self.assertNotRegex(rule_text, r"BaselineResources\s+!has")

    def test_publication_boundary_is_truthful(self):
        self.assertNotIn("/blog/mcp-attack-detection-sentinel/", README)
        self.assertIn("does not currently have a published Nine Lives companion article", README)
        self.assertIn("does not prove", README.replace("**", ""))

    def test_no_obvious_secret_or_subscription_literal(self):
        source = "\n".join(
            path.read_text(encoding="utf-8", errors="ignore")
            for path in ROOT.rglob("*")
            if path.is_file() and ".git" not in path.parts and "tests" not in path.parts
        )
        self.assertNotRegex(source, r"(?i)(client_secret|api_key|password)\s*[:=]\s*['\"][^<'\"$]{8,}")
        guids = set(re.findall(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", source, re.I))
        self.assertEqual(guids, set(), f"unexpected literal GUIDs: {sorted(guids)}")


if __name__ == "__main__":
    unittest.main()
