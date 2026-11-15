"""Effective security validation and positive DNF semantics."""
import json
import re
from urllib.parse import unquote

from safe_input import InputError

METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
MAX_ALTERNATIVES = 128
MAX_SCHEMES = 64
MAX_QUALIFIERS = 128
MAX_ATOMS = 256
MAX_OPERATIONS = 1000
MAX_WORK = 200_000


class Budget:
    """A shared cost bound for normalization and both implication directions."""

    def __init__(self):
        self.remaining = MAX_WORK

    def subset(self, left, right):
        self.remaining -= 1 + len(left) + len(right)
        if self.remaining < 0:
            raise InputError("auth comparison work limit exceeded")
        return left <= right


def atoms(requirement):
    return frozenset((name,) for name in requirement) | frozenset(
        (name, value) for name, values in requirement.items() for value in values)


def canonical(security, budget):
    unique = sorted({atoms(requirement) for requirement in (security or [{}])}, key=lambda candidate: sorted(candidate))
    minimal = [candidate for candidate in unique if not any(
        other != candidate and budget.subset(other, candidate) for other in unique)]
    requirements = []
    for candidate in minimal:
        requirement = {atom[0]: [] for atom in sorted(candidate) if len(atom) == 1}
        for atom in sorted(candidate):
            if len(atom) == 2:
                requirement[atom[0]].append(atom[1])
        requirements.append(requirement)
    return sorted(requirements, key=lambda item: json.dumps(item, sort_keys=True))


def implies(left, right, budget):
    left_atoms, right_atoms = [atoms(value) for value in left], [atoms(value) for value in right]
    return all(any(budget.subset(b, a) for b in right_atoms) for a in left_atoms)


def relaxation_details(old, new, schemes, budget):
    details = set()
    for earlier in old:
        for later in new:
            if earlier.keys() == later.keys() and atoms(later) != atoms(earlier) and budget.subset(atoms(later), atoms(earlier)):
                for name, values in earlier.items():
                    if set(values) - set(later[name]):
                        details.add("scope_reduced" if schemes[name]["type"] in ("oauth2", "openIdConnect") else "role_reduced")
    return sorted(details) or ["requirements_relaxed"]


def functional_scheme(scheme):
    """Fingerprint standard functional fields; documentation is not an auth condition."""
    fields = {"apiKey": ("type", "name", "in"), "http": ("type", "scheme"),
              "oauth2": ("type", "flows"), "openIdConnect": ("type", "openIdConnectUrl"),
              "mutualTLS": ("type",)}[scheme["type"]]
    value = {field: scheme[field] for field in fields if field in scheme}
    if "flows" in value:
        value["flows"] = {name: {key: (sorted(data) if key == "scopes" else data)
                                for key, data in flow.items() if key in {"authorizationUrl", "tokenUrl", "refreshUrl", "scopes"}}
                          for name, flow in value["flows"].items() if not name.startswith("x-")}
    return value


def mapping(value, message):
    if not isinstance(value, dict):
        raise InputError(message + " must be an object")
    return value


def string_field(value, key):
    if not isinstance(value.get(key), str) or not value[key].strip():
        raise InputError("security scheme requires a nonempty string field: " + key)


def known_fields(value, allowed):
    if any(key not in allowed and not key.startswith("x-") for key in value):
        raise InputError("invalid or unsupported security scheme field")


def validate_scheme(scheme, minor):
    mapping(scheme, "security scheme")
    kind = scheme.get("type")
    fields = {"apiKey": {"name", "in"}, "http": {"scheme", "bearerFormat"}, "oauth2": {"flows"},
              "openIdConnect": {"openIdConnectUrl"}, "mutualTLS": set()}
    if not isinstance(kind, str) or kind not in fields or (kind == "mutualTLS" and minor == "0"):
        raise InputError("invalid or unsupported security scheme type")
    known_fields(scheme, fields[kind] | {"type", "description", "summary"})
    for annotation in ("description", "summary", "bearerFormat"):
        if annotation in scheme and not isinstance(scheme[annotation], str):
            raise InputError("security scheme annotation must be a string")
    if kind == "apiKey":
        string_field(scheme, "name")
        if scheme.get("in") not in ("header", "query", "cookie"):
            raise InputError("apiKey location must be header, query or cookie")
    elif kind == "http":
        string_field(scheme, "scheme")
    elif kind == "openIdConnect":
        string_field(scheme, "openIdConnectUrl")
    elif kind == "oauth2":
        flows = mapping(scheme.get("flows"), "OAuth flows")
        required = {"implicit": {"authorizationUrl"}, "password": {"tokenUrl"},
                    "clientCredentials": {"tokenUrl"}, "authorizationCode": {"authorizationUrl", "tokenUrl"}}
        known_fields(flows, set(required))
        for name, flow in flows.items():
            if name.startswith("x-"):
                continue
            mapping(flow, "OAuth flow")
            known_fields(flow, required[name] | {"refreshUrl", "scopes"})
            for field in required[name] | ({"refreshUrl"} if "refreshUrl" in flow else set()):
                string_field(flow, field)
            scopes = mapping(flow.get("scopes"), "OAuth scopes")
            if any(not isinstance(description, str) for description in scopes.values()):
                raise InputError("OAuth scope descriptions must be strings")


def resolve(document, value):
    """Resolve only same-document JSON Pointers in auth-relevant objects."""
    visited = set()
    while isinstance(value, dict) and "$ref" in value:
        if len(value) != 1:
            raise InputError("auth reference siblings are unsupported or ambiguous")
        if id(value) in visited or len(visited) >= 64:
            raise InputError("cyclic or overly long auth reference chain")
        visited.add(id(value))
        reference = value["$ref"]
        if not isinstance(reference, str) or not reference.startswith("#"):
            raise InputError("external file and remote auth references are unsupported; nothing was fetched")
        fragment = reference[1:]
        if re.search(r"%(?![0-9a-fA-F]{2})", fragment):
            raise InputError("invalid auth JSON Pointer encoding")
        try:
            pointer = unquote(fragment, errors="strict")
        except UnicodeError:
            raise InputError("invalid auth JSON Pointer encoding") from None
        if pointer and not pointer.startswith("/"):
            raise InputError("only local JSON Pointer auth references are supported")
        value = document
        for token in pointer.split("/")[1:]:
            if re.search(r"~(?![01])", token):
                raise InputError("invalid auth JSON Pointer escape")
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(value, dict) and token in value:
                value = value[token]
            elif (isinstance(value, list) and len(token) <= len(str(len(value)))
                  and re.fullmatch(r"0|[1-9][0-9]*", token) and int(token) < len(value)):
                value = value[int(token)]
            else:
                raise InputError("unresolved auth reference")
    return value


def validate_security(security, schemes, minor, budget):
    if not isinstance(security, list):
        raise InputError("security must be an array")
    if len(security) > MAX_ALTERNATIVES:
        raise InputError("security alternative limit exceeded")
    for requirement in security:
        mapping(requirement, "security requirement")
        if "$ref" in requirement:
            raise InputError("security requirement references are illegal")
        for name, values in requirement.items():
            if name not in schemes:
                raise InputError("security requirement uses an undefined scheme")
            if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                raise InputError("security requirement values must be arrays of strings")
            if len(values) > MAX_QUALIFIERS:
                raise InputError("security qualifier limit exceeded")
            if minor == "0" and values and schemes[name]["type"] not in ("oauth2", "openIdConnect"):
                raise InputError("OpenAPI 3.0 non-OAuth security values must be empty")
        if len(atoms(requirement)) > MAX_ATOMS:
            raise InputError("security requirement atom limit exceeded")
    return canonical(security, budget)


def inventory(document, budget):
    mapping(document, "OpenAPI document")
    version = document.get("openapi")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.\d+", version):
        raise InputError("only OpenAPI 3.0.x and 3.1.x documents are supported")
    minor = version.split(".")[1]
    components = mapping(document.get("components", {}), "components")
    if mapping(document.get("webhooks", {}), "webhooks"):
        raise InputError("webhook operations are unsupported; no complete auth comparison is available")
    if mapping(components.get("callbacks", {}), "component callbacks"):
        raise InputError("callback definitions are unsupported; no complete auth comparison is available")
    schemes = {name: resolve(document, scheme) for name, scheme in
               mapping(components.get("securitySchemes", {}), "securitySchemes").items()}
    if len(schemes) > MAX_SCHEMES:
        raise InputError("security scheme count limit exceeded")
    for scheme in schemes.values():
        validate_scheme(scheme, minor)
    inherited = validate_security(document.get("security", []), schemes, minor, budget)
    paths = mapping(document.get("paths"), "paths")
    operations = {}
    for path, item in sorted(paths.items()):
        if path.startswith("x-"):
            continue
        if not path.startswith("/"):
            raise InputError("paths keys must start with a slash")
        item = resolve(document, item)
        mapping(item, "Path Item")
        for key, operation in sorted(item.items()):
            if key in METHODS:
                mapping(operation, "operation")
                if "$ref" in operation:
                    raise InputError("operation references are illegal")
                if mapping(operation.get("callbacks", {}), "operation callbacks"):
                    raise InputError("callback operations are unsupported; no complete auth comparison is available")
                operations[(key.upper(), path)] = (validate_security(operation["security"], schemes, minor, budget)
                                                   if "security" in operation else inherited)
                if len(operations) > MAX_OPERATIONS:
                    raise InputError("operation count limit exceeded")
            elif key not in {"summary", "description", "servers", "parameters"} and not key.startswith("x-"):
                raise InputError("invalid or unsupported Path Item field")
    return operations, schemes
