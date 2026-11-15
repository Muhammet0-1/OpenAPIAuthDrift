"""Behavioral acceptance tests through the public command line only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "openapi_auth_drift.py"


def document(security=None, *, paths=None, version="3.0.3", schemes=None):
    result = {
        "openapi": version,
        "info": {"title": "Synthetic API", "version": "1"},
        "paths": paths if paths is not None else {"/private": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "components": {"securitySchemes": schemes if schemes is not None else {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "A": {"type": "apiKey", "in": "header", "name": "X-A"},
            "B": {"type": "apiKey", "in": "header", "name": "X-B"},
            "oauth": {"type": "oauth2", "flows": {"clientCredentials": {
                "tokenUrl": "https://example.invalid/token", "scopes": {"read": "Read", "write": "Write"}}}},
        }},
    }
    if security is not None:
        result["security"] = security
    return result


class CLITest(unittest.TestCase):
    def run_cli(self, before, after, *, policy=None, fmt="json"):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            arguments = []
            for name, data in (("before", before), ("after", after)):
                target = base / (name + (".yaml" if isinstance(data, (str, bytes)) else ".json"))
                if isinstance(data, bytes):
                    target.write_bytes(data)
                else:
                    target.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
                arguments.append(str(target))
            command = [sys.executable, str(CLI), *arguments, "--format", fmt]
            if policy is not None:
                target = base / "policy.json"
                target.write_text(policy if isinstance(policy, str) else json.dumps(policy), encoding="utf-8")
                command += ["--policy", str(target)]
            result = subprocess.run(command, text=True, capture_output=True, timeout=10)
            return result, json.loads(result.stdout) if fmt == "json" and result.stdout else None

    def test_unchanged_bearer_is_equivalent_and_ci_clean(self):
        """Catches a missing CLI or treating bearer [] as anonymous."""
        spec = document([{"bearerAuth": []}])
        result, report = self.run_cli(spec, spec)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report["operations"][0]["relation"], "equivalent")
        self.assertFalse(report["operations"][0]["after_anonymous"])
        self.assertEqual(report["findings"], [])

    def test_malformed_standard_security_scheme_fields_are_input_errors(self):
        """Catches partial scheme validation leading to false equivalence or a traceback."""
        cases = [None, [], {"type": "unknown"}, {"type": "http"}, {"type": "http", "scheme": None},
                 {"type": "apiKey", "name": "X-A"}, {"type": "apiKey", "name": "X-A", "in": "body"},
                 {"type": "openIdConnect"}, {"type": "oauth2", "flows": []},
                 {"type": "oauth2", "flows": {"clientCredentials": {"scopes": {}}}},
                 {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "url", "scopes": []}}},
                 {"type": "oauth2", "flows": {"invented": {}}},
                 {"type": "http", "scheme": "bearer", "flow": "typo"}]
        for index, scheme in enumerate(cases):
            with self.subTest(case=index):
                spec = document([{"A": []}])
                spec["components"]["securitySchemes"]["A"] = scheme
                result, report = self.run_cli(spec, spec)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(report["status"], "error")

    def test_splitting_a_joint_requirement_adds_authenticated_acceptance_paths(self):
        """Catches comparing scheme unions while losing AND versus OR."""
        result, report = self.run_cli(document([{"A": [], "B": []}]), document([{"A": []}, {"B": []}]))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIsNotNone(report, "CLI must report the authenticated weakening")
        self.assertEqual(report["operations"][0]["relation"], "weakened")
        self.assertFalse(report["operations"][0]["after_anonymous"])
        self.assertEqual(report["findings"][0]["code"], "authentication_weakened")
        self.assertIn("requirements_relaxed", report["findings"][0]["details"])

    def test_scope_and_role_reductions_remain_authenticated_and_have_distinct_labels(self):
        """Catches calling OAuth [] anonymous, or calling non-OAuth roles scopes."""
        for scheme, version, label in (("oauth", "3.0.3", "scope_reduced"), ("bearerAuth", "3.1.2", "role_reduced")):
            with self.subTest(scheme=scheme):
                result, report = self.run_cli(document([{scheme: ["read"]}], version=version),
                                              document([{scheme: []}], version=version))
                self.assertEqual(result.returncode, 1)
                self.assertFalse(report["operations"][0]["after_anonymous"])
                self.assertIn(label, report["findings"][0]["details"])

    def test_explicit_anonymous_override_replaces_global_security(self):
        """Catches treating operation security as additive or [] as no override."""
        before = document([{"bearerAuth": []}])
        for security in ([], [{}], [{"bearerAuth": []}, {}]):
            with self.subTest(security=security):
                after = document([{"bearerAuth": []}])
                after["paths"]["/private"]["get"]["security"] = security
                result, report = self.run_cli(before, after)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(report["operations"][0]["after_anonymous"])
                self.assertEqual([f["code"] for f in report["findings"]], ["anonymous_opened"])

    def test_operation_inventory_reports_new_public_and_authenticated_operations(self):
        """Catches skipping new paths, treating a new private route as public, or losing removals."""
        before = document([{"bearerAuth": []}])
        after = document([{"bearerAuth": []}], paths={
            "/health": {"get": {"security": []}},
            "/new-private": {"post": {}},
        })
        result, report = self.run_cli(before, after)
        self.assertEqual(result.returncode, 1)
        self.assertIsNotNone(report, "Inventory changes need a report")
        self.assertEqual({f["code"] for f in report["findings"]},
                         {"new_anonymous_operation", "new_authenticated_operation", "operation_removed"})
        self.assertEqual(report["summary"]["actionable"], 1)
        self.assertEqual(report["summary"]["operations_before"], 1)
        self.assertEqual(report["summary"]["operations_after"], 2)

    def test_invalid_duplicate_and_stale_public_rules_are_errors(self):
        """Catches typo rules silently looking like approved public exposure."""
        good = {"method": "GET", "path": "/private", "reason": "Intentional public route"}
        cases = [None, [], {}, {"allow_public": None}, {"allow_public": [], "ignore_all": True},
                 {"allow_public": ["GET /private"]}, {"allow_public": [good, good]},
                 '{"allow_public":[],"allow_public":[]}']
        # None means no --policy in the helper, so use the JSON null spelling.
        cases[0] = "null"
        for updates in ({"reason": ""}, {"reason": "   "}, {"reason": 1}, {"method": "get"},
                        {"method": "*"}, {"path": "/missing"}, {"path": "/private*"}, {"path": 3},
                        {"extra": True}):
            cases.append({"allow_public": [good | updates]})
        for index, policy in enumerate(cases):
            with self.subTest(case=index):
                result, report = self.run_cli(document(), document(), policy=policy)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIsNotNone(report)
                self.assertEqual(report["status"], "error")
                self.assertNotIn("operations", report)

    def test_unsafe_ambiguous_and_unbounded_serialization_is_an_error_not_a_clean_report(self):
        """Catches silent duplicate keys, unsafe YAML and parsing resource bombs."""
        cases = {
            "duplicate_json": '{"openapi":"3.0.3","paths":{},"paths":{}}',
            "duplicate_yaml": 'openapi: 3.0.3\npaths: {}\npaths: {}\n',
            "alias": 'openapi: 3.0.3\npaths: &p {}\nx-copy: *p\n',
            "merge": 'openapi: 3.0.3\npaths: {}\nx: {<<: {value: 1}}\n',
            "unsafe_tag": '!!python/object/apply:os.system ["echo BAD"]',
            "nan_json": '{"openapi":"3.0.3","paths":{},"x":NaN}',
            "nan_yaml": 'openapi: 3.0.3\npaths: {}\nx: .nan\n',
            "timestamp": 'openapi: 3.0.3\npaths: {}\nx: 2026-11-15\n',
            "nonstring_key": 'openapi: 3.0.3\npaths: {}\nx: {1: value}\n',
            "invalid_utf8": b'\xff',
            "depth_json": '[' * 1000 + '0' + ']' * 1000,
            "depth_yaml": 'x: ' + '[' * 1000 + '0' + ']' * 1000,
            "many_nodes": '{"openapi":"3.0.3","paths":{},"x":[' + ','.join('0' for _ in range(50010)) + ']}',
            "large_file": ' ' * (2 * 1024 * 1024 + 1),
            "malformed": '{"openapi":',
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                result, report = self.run_cli(raw, document())
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIsNotNone(report)
                self.assertEqual(report["status"], "error")
                self.assertNotIn("operations", report)
                self.assertNotIn("Traceback", result.stderr)

    def test_local_path_item_and_scheme_pointers_resolve_percent_and_tilde_escapes(self):
        """Catches losing authentication when supported local references replace inline objects."""
        before = document([{"A": []}])
        after = document([{"A": []}])
        after["x-definitions"] = {"key/~": before["components"]["securitySchemes"]["A"],
                                  "path item": before["paths"]["/private"]}
        after["components"]["securitySchemes"]["A"] = {"$ref": "#/x-definitions/key%7E1%7E0"}
        after["paths"]["/private"] = {"$ref": "#/x-definitions/path%20item"}
        result, report = self.run_cli(before, after)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report["operations"][0]["relation"], "equivalent")
        self.assertFalse(report["operations"][0]["after_anonymous"])

    def test_invalid_auth_models_fail_closed_including_hidden_requirements(self):
        """Catches accepting malformed auth as anonymous or ignoring unknown schemes behind {}."""
        cases = []
        for security in (None, {}, "bearerAuth", [{"missing": []}], [{}, {"missing": []}],
                         [{"bearerAuth": "read"}], [{"bearerAuth": ["admin"]}], [{"oauth": [1]}], [{"$ref": "#/security"}]):
            spec = document()
            spec["security"] = security
            cases.append(spec)
        spec = document([{"missing": []}])
        spec["paths"]["/private"]["get"]["security"] = []
        cases.append(spec)
        for version in ("2.0", "3.2.0", "3.1", 3.1):
            spec = document(version=version)
            cases.append(spec)
        for malformed in (None, [], {"/bad": []}, {"bad": {}}, {"/bad": {"GET": {}}},
                          {"/bad": {"security": []}}, {"/bad": {"connect": {}}},
                          {"/bad": {"get": {"$ref": "#/x"}}}):
            spec = document()
            spec["paths"] = malformed
            cases.append(spec)
        for index, spec in enumerate(cases):
            with self.subTest(case=index):
                result, report = self.run_cli(spec, document())
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIsNotNone(report)
                self.assertEqual(report["status"], "error")
                self.assertNotIn("operations", report)

    def test_used_functional_scheme_change_is_reviewed_but_documentation_and_unused_changes_are_not(self):
        """Catches missing an API-key location change or noisy documentation-only drift."""
        before = document([{"A": []}])
        after = document([{"A": []}])
        after["components"]["securitySchemes"]["A"]["in"] = "cookie"
        result, report = self.run_cli(before, after)
        self.assertEqual(result.returncode, 1)
        self.assertEqual([f["code"] for f in report["findings"]], ["scheme_changed"])
        after = document([{"A": []}])
        after["components"]["securitySchemes"]["A"]["description"] = "New wording"
        after["components"]["securitySchemes"]["B"]["in"] = "cookie"
        result, report = self.run_cli(before, after)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["findings"], [])

    def test_public_policy_preserves_raw_finding_and_does_not_mute_scope_or_scheme_drift(self):
        """Catches global ignore rules or hiding acknowledged findings from review."""
        before = document([{"oauth": ["read"]}])
        after = document([{"oauth": []}])
        after["paths"]["/health"] = {"get": {"security": []}}
        reason = "Kasıtlı public liveness endpoint"
        policy = {"allow_public": [{"method": "GET", "path": "/health", "reason": reason},
                                   {"method": "GET", "path": "/private", "reason": "Declared public exception"}]}
        result, report = self.run_cli(before, after, policy=policy)
        self.assertEqual(result.returncode, 1)
        public = next(f for f in report["findings"] if f["code"] == "new_anonymous_operation")
        self.assertTrue(public["acknowledged"])
        self.assertEqual(public["reason"], reason)
        self.assertEqual(report["summary"]["actionable"], 1)
        self.assertEqual(report["summary"]["acknowledged"], 1)
        after = document([{"oauth": ["read"]}])
        after["paths"]["/private"]["get"]["security"] = []
        result, report = self.run_cli(before, after, policy={"allow_public": [policy["allow_public"][1]]})
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["findings"][0]["code"], "anonymous_opened")
        self.assertTrue(report["findings"][0]["acknowledged"])
        after["components"]["securitySchemes"]["oauth"]["flows"]["clientCredentials"]["tokenUrl"] = "https://example.invalid/new-token"
        result, report = self.run_cli(before, after, policy={"allow_public": [policy["allow_public"][1]]})
        self.assertEqual(result.returncode, 1)
        self.assertEqual(report["summary"]["actionable"], 1)

    def test_unsupported_auth_surfaces_and_references_never_yield_partial_success(self):
        """Catches skipping callbacks/webhooks or treating unresolved auth references as public."""
        cases = []
        for reference in ("https://example.invalid/auth.yaml#/a", "local.yaml#/a", "#/missing", "#/bad~2", "#/bad%ZZ"):
            spec = document()
            spec["paths"]["/private"] = {"$ref": reference}
            cases.append(spec)
        spec = document()
        spec["paths"]["/private"] = {"$ref": "#/paths/~1private"}
        cases.append(spec)
        spec = document()
        spec["paths"]["/private"] = {"$ref": "#/x-target", "get": {}}
        spec["x-target"] = {"get": {}}
        cases.append(spec)
        spec = document([{"A": []}])
        spec["components"]["securitySchemes"]["A"] = {"$ref": "#/components/securitySchemes/A"}
        cases.append(spec)
        spec = document()
        spec["webhooks"] = {"incoming": {"post": {}}}
        cases.append(spec)
        spec = document()
        spec["paths"]["/private"]["get"]["callbacks"] = {"onEvent": {"{$request.body#/url}": {"post": {}}}}
        cases.append(spec)
        spec = document()
        spec["components"]["callbacks"] = {"unused": {"https://example.invalid": {"get": {}}}}
        cases.append(spec)
        for index, spec in enumerate(cases):
            with self.subTest(case=index):
                result, report = self.run_cli(document(), spec)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIsNotNone(report)
                self.assertEqual(report["status"], "error")
                self.assertNotIn("operations", report)


    def test_terminal_output_is_readable_and_escapes_untrusted_controls(self):
        """Catches JSON masquerading as text and terminal/log injection via paths or reasons."""
        path = "/health\x1b[31m\n\u202e"
        before = document([{"bearerAuth": []}], paths={})
        after = document([{"bearerAuth": []}], paths={path: {"get": {"security": []}}})
        policy = {"allow_public": [{"method": "GET", "path": path, "reason": "Kasıtlı\r\x1b[2J\u0085\u2028"}]}
        result, _ = self.run_cli(before, after, policy=policy, fmt="text")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.startswith("OpenAPI Auth Drift\n"))
        self.assertIn("ACKNOWLEDGED GET", result.stdout)
        self.assertIn("new_anonymous_operation", result.stdout)
        self.assertIn("Kasıtlı", result.stdout)
        for character in ("\x1b", "\r", "\u0085", "\u202e", "\u2028"):
            self.assertNotIn(character, result.stdout)
        self.assertIn("\\u001b", result.stdout)
        self.assertIn("not proof of a live vulnerability", result.stdout)


    def test_auth_complexity_limits_fail_closed_before_expensive_comparison(self):
        """Catches unbounded DNF alternatives, terms, operations, or repeated quadratic work."""
        cases = []
        cases.append(document([{"oauth": [str(index)]} for index in range(129)]))
        cases.append(document([{"oauth": [str(index) for index in range(129)]}]))
        cases.append(document(paths={f"/operation-{index}": {"get": {}} for index in range(1001)}))
        schemes = {f"key-{index}": {"type": "apiKey", "in": "header", "name": f"X-Key-{index}"} for index in range(65)}
        cases.append(document([{name: [] for name in schemes}], schemes=schemes))
        policy = [{"oauth": [str(index)]} for index in range(128)]
        cases.append(document(paths={f"/expensive-{index}": {"get": {"security": policy}} for index in range(30)}))
        for index, spec in enumerate(cases):
            with self.subTest(case=index):
                result, report = self.run_cli(spec, spec)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(report["status"], "error")
                self.assertIn("limit", " ".join(report["errors"]))


    def test_semantic_relation_table_handles_redundancy_strengthening_and_incomparability(self):
        """Catches one-way diffing, ordering noise, or flattening alternatives into a union."""
        cases = [
            ([{"oauth": ["read", "write"]}], [{"oauth": ["write", "read", "read"]}], "equivalent", 0),
            ([{"A": []}], [{"A": [], "B": []}, {"A": []}, {"A": []}], "equivalent", 0),
            ([{"A": []}, {"B": []}], [{"A": [], "B": []}], "strengthened", 1),
            ([{"A": []}], [{"B": []}], "changed", 1),
            ([{"oauth": ["read"]}], [{"oauth": ["write"]}], "changed", 1),
            ([], [{"A": []}], "strengthened", 1),
            ([], [{}], "equivalent", 0),
        ]
        for old, new, relation, exit_code in cases:
            with self.subTest(old=old, new=new):
                result, report = self.run_cli(document(old), document(new))
                self.assertEqual(result.returncode, exit_code)
                self.assertEqual(report["operations"][0]["relation"], relation)

    def test_json_yaml_examples_match_independent_semantic_expectations_and_saved_reports(self):
        """Catches example drift, format-dependent behavior, and unstable report ordering."""
        before = json.loads((ROOT / "examples/before.json").read_text())
        after = json.loads((ROOT / "examples/after.json").read_text())
        expected = [("/dual", "authentication_weakened", "requirements_relaxed"),
                    ("/export", "authentication_weakened", "scope_reduced"),
                    ("/health", "new_anonymous_operation", None),
                    ("/invoices", "anonymous_opened", "requirements_relaxed")]
        for is_yaml in (False, True):
            old = (ROOT / "examples/before.yaml").read_text() if is_yaml else before
            new = (ROOT / "examples/after.yaml").read_text() if is_yaml else after
            result, report = self.run_cli(old, new)
            self.assertEqual(result.returncode, 1)
            actual = [(item["path"], item["code"], item["details"][0] if item["details"] else None) for item in report["findings"]]
            self.assertEqual(actual, expected)
            self.assertEqual(result.stdout, (ROOT / "examples/expected.json").read_text())
        policy = json.loads((ROOT / "examples/policy.json").read_text())
        for fmt, extension in (("json", "json"), ("text", "txt")):
            result, _ = self.run_cli(before, after, policy=policy, fmt=fmt)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, (ROOT / ("examples/expected.with-policy." + extension)).read_text())
        reordered = json.loads(json.dumps(after, sort_keys=True))
        result, _ = self.run_cli(before, reordered)
        self.assertEqual(result.stdout, (ROOT / "examples/expected.json").read_text())

    def test_schema_cycles_and_properties_named_callbacks_are_outside_the_auth_surface(self):
        """Catches a broad recursive key scan falsely rejecting unrelated Schema data."""
        spec = document()
        spec["components"]["schemas"] = {"Node": {"type": "object", "properties": {
            "callbacks": {"type": "string"}, "webhooks": {"type": "string"},
            "next": {"$ref": "#/components/schemas/Node"},
            "other": {"$ref": "https://example.invalid/schema.json"}}}}
        result, report = self.run_cli(spec, spec)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["findings"], [])

    def test_non_json_yaml_boolean_names_are_kept_as_strings(self):
        """Catches YAML 1.1 interpreting a valid scheme name 'on' as boolean true."""
        raw = '''openapi: 3.1.2
info: {title: Synthetic, version: '1'}
security: [{on: []}]
paths: {/private: {get: {}}}
components:
  securitySchemes:
    on: {type: http, scheme: bearer}
'''
        result, report = self.run_cli(raw, raw)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["operations"][0]["after_security"], [{"on": []}])
        self.assertFalse(report["operations"][0]["after_anonymous"])


    def test_unbounded_numeric_json_pointer_index_is_an_input_error(self):
        """Catches Python's giant-integer guard leaking as a traceback in reference resolution."""
        spec = document([{"A": []}])
        spec["x-list"] = [{"type": "http", "scheme": "bearer"}]
        spec["components"]["securitySchemes"]["A"] = {"$ref": "#/x-list/" + "9" * 5000}
        result, report = self.run_cli(spec, document())
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(report["status"], "error")
        self.assertNotIn("Traceback", result.stderr)


    def test_ordinary_file_boundary_rejects_fifo_device_directory_symlink_url_and_missing_file(self):
        """Catches accidental blocking stream reads, symlink following or URL fetching."""
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            good = base / "good.json"
            good.write_text(json.dumps(document()))
            fifo = base / "pipe"
            os.mkfifo(fifo)
            link = base / "link.json"
            link.symlink_to(good)
            for source in (fifo, link, base, base / "missing.json", "/dev/null", "https://example.invalid/openapi.json"):
                with self.subTest(source=str(source)):
                    result = subprocess.run([sys.executable, str(CLI), str(source), str(good), "--format", "json"],
                                            capture_output=True, text=True, timeout=2)
                    self.assertEqual(result.returncode, 2)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["status"], "error")
                    self.assertNotIn(directory, result.stdout + result.stderr)
                    self.assertNotIn("example.invalid", result.stdout + result.stderr)
                    self.assertEqual(result.stderr, "")

    def test_cli_usage_errors_are_sanitized_without_echoing_untrusted_arguments(self):
        """Catches argparse copying arbitrary terminal controls or secrets into diagnostics."""
        secret = "synthetic-sensitive-value\x1b[31m"
        result = subprocess.run([sys.executable, str(CLI), "before.json", "after.json", "--format", "json", "--unknown=" + secret],
                                capture_output=True, text=True, timeout=2)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertTrue(result.stdout, "Invalid command lines need a deterministic error report")
        self.assertEqual(json.loads(result.stdout)["status"], "error")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
