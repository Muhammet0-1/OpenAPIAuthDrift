#!/usr/bin/env python3
"""Compare declared effective authentication requirements in two local specs."""
import argparse
import json
import sys
import unicodedata

from safe_input import InputError, load_local
from auth_model import Budget, METHODS, functional_scheme, implies, inventory, relaxation_details

CAVEAT = "Schema changes are review signals, not proof of a live vulnerability."


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError("invalid command line; use --help for the supported interface")


def compare(before, after):
    operations, findings = [], []
    budget = Budget()
    (old_operations, old_schemes), (new_operations, new_schemes) = inventory(before, budget), inventory(after, budget)
    old_fingerprints = {name: functional_scheme(scheme) for name, scheme in old_schemes.items()}
    new_fingerprints = {name: functional_scheme(scheme) for name, scheme in new_schemes.items()}
    for method, path in sorted(old_operations.keys() | new_operations.keys()):
        old, new = old_operations.get((method, path)), new_operations.get((method, path))
        code, severity, details = None, "review", []
        if old is None:
            relation = "added"
            code = "new_anonymous_operation" if {} in new else "new_authenticated_operation"
            severity = "review" if {} in new else "info"
        elif new is None:
            relation, code, severity = "removed", "operation_removed", "info"
        else:
            forward, reverse = implies(new, old, budget), implies(old, new, budget)
            relation = ("equivalent" if forward and reverse else "strengthened" if forward else
                        "weakened" if reverse else "changed")
            if relation != "equivalent":
                code = "anonymous_opened" if {} in new and {} not in old else "authentication_" + relation
                details = (relaxation_details(old, new, old_schemes, budget) if relation == "weakened" else
                           ["requirements_tightened"] if relation == "strengthened" else ["requirements_changed"])
        operations.append({"method": method, "path": path, "relation": relation,
                           "before_security": old, "after_security": new,
                           "before_anonymous": None if old is None else {} in old,
                           "after_anonymous": None if new is None else {} in new})
        if code:
            findings.append({"code": code, "method": method, "path": path,
                             "severity": severity, "acknowledged": False, "details": details})
        used = {name for requirement in (old or []) + (new or []) for name in requirement}
        changed = sorted(name for name in used & old_schemes.keys() & new_schemes.keys()
                         if old_fingerprints[name] != new_fingerprints[name])
        if changed:
            findings.append({"code": "scheme_changed", "method": method, "path": path,
                             "severity": "review", "acknowledged": False,
                             "details": ["functional_scheme_definition_changed"], "schemes": changed})
    return {"format_version": 1, "status": "ok", "operations": operations, "findings": findings,
            "summary": {"operations_before": len(old_operations), "operations_after": len(new_operations),
                        "findings": len(findings), "actionable": sum(f["severity"] == "review" for f in findings),
                        "acknowledged": 0}, "caveat": CAVEAT}


def apply_policy(report, policy):
    if not isinstance(policy, dict) or set(policy) != {"allow_public"} or not isinstance(policy["allow_public"], list):
        raise InputError("policy requires only an allow_public array")
    if len(policy["allow_public"]) > 1000:
        raise InputError("public policy rule limit exceeded")
    operations = {(operation["method"], operation["path"]) for operation in report["operations"]}
    rules = {}
    for rule in policy["allow_public"]:
        if not isinstance(rule, dict) or set(rule) != {"method", "path", "reason"}:
            raise InputError("public policy rules require exactly method, path and reason")
        if any(not isinstance(rule[field], str) for field in ("method", "path", "reason")):
            raise InputError("public policy rule fields must be strings")
        if rule["method"] not in {method.upper() for method in METHODS} or not rule["path"].startswith("/") or "*" in rule["path"]:
            raise InputError("public policy requires an exact uppercase HTTP method and path without wildcards")
        if not rule["reason"].strip() or len(rule["reason"]) > 1000:
            raise InputError("public policy reason must contain 1 to 1000 characters")
        key = (rule["method"], rule["path"])
        if key in rules:
            raise InputError("duplicate public policy target")
        if key not in operations:
            raise InputError("public policy target matches no before/after operation; stale rule or typo")
        rules[key] = rule["reason"]
    for finding in report["findings"]:
        key = (finding["method"], finding["path"])
        if finding["code"] in ("anonymous_opened", "new_anonymous_operation") and key in rules:
            finding["acknowledged"] = True
            finding["reason"] = rules[key]
    report["summary"]["acknowledged"] = sum(f["acknowledged"] for f in report["findings"])
    report["summary"]["actionable"] = sum(f["severity"] == "review" and not f["acknowledged"] for f in report["findings"])


def safe_text(value, *, quoted=False):
    result = json.dumps(value, ensure_ascii=False)
    if not quoted:
        result = result[1:-1]
    return "".join(("\\u%04x" % ord(char) if ord(char) <= 0xffff else "\\U%08x" % ord(char))
                   if unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else char for char in result)


def render_text(report):
    lines = ["OpenAPI Auth Drift"]
    if report["status"] == "error":
        return "\n".join(lines + ["ERROR: " + safe_text(error) for error in report["errors"]])
    summary = report["summary"]
    lines += [f"Operations: {summary['operations_before']} before -> {summary['operations_after']} after",
              f"Findings: {summary['findings']} | actionable: {summary['actionable']} | acknowledged: {summary['acknowledged']}"]
    operations = {(operation["method"], operation["path"]): operation for operation in report["operations"]}
    for finding in report["findings"]:
        label = "ACKNOWLEDGED" if finding["acknowledged"] else finding["severity"].upper()
        details = " [" + ", ".join(finding["details"]) + "]" if finding["details"] else ""
        lines.append(f"{label} {finding['method']} {safe_text(finding['path'])}: {finding['code']}{details}")
        if "reason" in finding:
            lines.append("  reason: " + safe_text(finding["reason"], quoted=True))
        if "schemes" in finding:
            lines.append("  schemes: " + json.dumps(finding["schemes"], sort_keys=True))
        operation = operations[(finding["method"], finding["path"])]
        old = json.dumps(operation["before_security"], sort_keys=True, separators=(",", ":"))
        new = json.dumps(operation["after_security"], sort_keys=True, separators=(",", ":"))
        lines.append(f"  security: {old} -> {new}")
    if not report["findings"]:
        lines.append("No authentication drift found in the supported surface.")
    lines.append(CAVEAT)
    return "\n".join(lines)


def emit(report, output_format):
    print(json.dumps(report, sort_keys=True, indent=2) if output_format == "json" else render_text(report))


def main():
    parser = SafeArgumentParser(prog="openapi_auth_drift.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--policy")
    argv = sys.argv[1:]
    output_format = "json" if "--format=json" in argv or any(
        arg == "--format" and argv[index + 1:index + 2] == ["json"] for index, arg in enumerate(argv)) else "text"
    try:
        arguments = parser.parse_args(argv)
        output_format = arguments.format
        before = load_local(arguments.before, "before")
        after = load_local(arguments.after, "after")
        report = compare(before, after)
        if arguments.policy:
            apply_policy(report, load_local(arguments.policy, "policy", json_only=True))
    except InputError as error:
        emit({"format_version": 1, "status": "error", "errors": [str(error)]}, output_format)
        return 2
    emit(report, arguments.format)
    return 1 if report["summary"]["actionable"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
