import json
import re
import subprocess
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
            self.assertIs(definition["properties"]["enabled"], False)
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
            self.assertIn(required, DEPLOY + (ROOT / "scripts/LabManifest.ps1").read_text())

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

    def test_signin_windows_use_success_and_stable_ids(self):
        workbook = json.loads((ROOT / "workbook/mcp-security-posture.json").read_text(encoding="utf-8"))
        panel = next(item["content"] for item in workbook["items"] if item["name"] == "cve-ssrf-table")
        rule = json.loads((ROOT / "analytics-rules/mcp-ssrf-token-theft.json").read_text())
        self.assertIn("13 days", panel["title"])
        for query in (rule["properties"]["query"], panel["query"]):
            self.assertIn('tostring(ResultType) == "0"', query)
            self.assertIn("by ServicePrincipalId;", query)
            self.assertNotIn("by ServicePrincipalId,", query)
            self.assertIn("set_has_element(BaselineResources, ResourceIdentity)", query)
            self.assertNotRegex(query, r"BaselineResources\s+!has")
            self.assertIn("TimeGenerated <= ago(1d)", query)
            self.assertIn("TimeGenerated > ago(1d)", query)
        for source in (DEPLOY, VERIFY):
            self.assertIn("Assert-DesiredManifest", source)

    def test_publication_boundary_is_truthful(self):
        self.assertNotIn("/blog/mcp-attack-detection-sentinel/", README)
        self.assertIn("does not currently have a published Nine Lives companion article", README)
        self.assertIn("does not prove", README.replace("**", ""))

    def test_no_obvious_secret_or_subscription_literal(self):
        tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "."], cwd=ROOT).decode().split("\0")
        self.assertIn("README.md", tracked)
        for name in tracked:
            if not name or name.startswith("tests/"):
                continue
            source = (ROOT / name).read_text(encoding="utf-8", errors="ignore")
            if re.search(r"(?i)(client_secret|api_key|password)\s*[:=]\s*['\"][^<'\"$]{8,}", source):
                self.fail(f"Review possible secret in {name}")
            if re.search(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", source, re.I):
                self.fail(f"Review literal GUID in {name}")

    def test_identity_chain_and_configuration_signal(self):
        def props(rule):
            return json.loads((ROOT / "analytics-rules" / rule).read_text())["properties"]
        chain = props("mcp-identity-post-exploitation.json")["query"]
        self.assertIn('tostring(ResultType) == "0" and isnotempty(ServicePrincipalId)', chain)
        config = props("mcp-tool-definition-mutation.json")
        self.assertIn("Configuration Write", config["displayName"])
        self.assertNotIn("Properties = Properties_d", config["query"])


class HuntingQueryIntegrityTests(unittest.TestCase):
    """A hunt must actually use what it defines, and claim only what it queries.

    Both defects these tests cover shipped to main: asi03 defined a
    role-assignment set and never joined it, and asi07 advertised non-TLS
    network detection while querying only sign-in logs.
    """

    #: Tables that would have to appear for a network-traffic claim to be real.
    NETWORK_TABLES = (
        "AzureNetworkAnalytics",
        "AzureDiagnostics",
        "CommonSecurityLog",
        "VMConnection",
        "AZFWNetworkRule",
        "AZFWApplicationRule",
        "DeviceNetworkEvents",
        "W3CIISLog",
    )

    #: Header phrases that assert network/transport-level visibility.
    NETWORK_CLAIMS = (
        "network connection",
        "network connections",
        "network traffic",
        "non-tls",
        "unencrypted",
        "unauthenticated",
        "unencrypted traffic",
        "packet",
    )

    def hunting_files(self):
        files = sorted((ROOT / "hunting").glob("*.kql"))
        self.assertTrue(files, "no hunting queries found")
        return files

    @staticmethod
    def split_header_and_body(text):
        lines = text.splitlines()
        header = [line for line in lines if line.strip().startswith("//")]
        body = [line for line in lines if not line.strip().startswith("//")]
        return "\n".join(header), "\n".join(body)

    def test_every_let_binding_is_used(self):
        for path in self.hunting_files():
            _, body = self.split_header_and_body(path.read_text(encoding="utf-8"))
            for name in re.findall(r"(?m)^\s*let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", body):
                # A binding is used if it is referenced anywhere other than the
                # single line that declares it.
                references = len(re.findall(rf"\b{re.escape(name)}\b", body)) - 1
                self.assertGreater(
                    references,
                    0,
                    f"{path.name}: 'let {name}' is defined but never used, so the "
                    "query silently ignores the data its header claims to analyze",
                )

    def test_headers_do_not_claim_untested_network_telemetry(self):
        for path in self.hunting_files():
            text = path.read_text(encoding="utf-8")
            header, body = self.split_header_and_body(text)
            claims_network = any(claim in header.lower() for claim in self.NETWORK_CLAIMS)
            if not claims_network:
                continue
            queries_network = any(table in body for table in self.NETWORK_TABLES)
            self.assertTrue(
                queries_network,
                f"{path.name}: header claims network-level detection but the query "
                "reads no network table; scope the header to what it actually proves",
            )

    def test_asi03_correlates_role_assignment_changes(self):
        text = (ROOT / "hunting" / "asi03-identity-privilege-abuse.kql").read_text(encoding="utf-8")
        title = text.splitlines()[0].lower()
        self.assertIn("broad mcp-associated activity and role-assignment changes", title)
        self.assertNotIn("over-privileged", title)
        self.assertNotIn("managed identities", title)
        self.assertIn("role_assignment_changes", text)
        self.assertIn("join kind=leftouter role_assignment_changes", text)
        self.assertIn("RoleAssignmentChanges", text)
        # The header must not overstate AzureActivity as an effective-RBAC source.
        self.assertIn("does not provide a complete effective-RBAC", text)

    def test_asi07_scopes_its_claim_to_signin_telemetry(self):
        text = (ROOT / "hunting" / "asi07-insecure-inter-agent-comms.kql").read_text(encoding="utf-8")
        title = text.splitlines()[0].lower()
        self.assertIn("service-principal sign-ins without successful conditional access", title)
        for unsupported_claim in (
            "unencrypted",
            "unauthenticated",
            "traffic",
            "network connection",
            "non-tls",
        ):
            self.assertNotIn(
                unsupported_claim,
                title,
                f"ASI07 title must not claim {unsupported_claim!r} detection",
            )
        self.assertIn("AADServicePrincipalSignInLogs", text)
        self.assertIn("Network telemetry is not queried here", text)
        self.assertNotIn("Hunts for network connections", text)


if __name__ == "__main__":
    unittest.main()
