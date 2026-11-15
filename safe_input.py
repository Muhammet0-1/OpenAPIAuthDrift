"""Bounded local JSON/YAML loading. No network or reference fetching."""
import json
import math
import os
import re
import stat

import yaml

MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 50_000


class InputError(ValueError):
    """A deterministic, safe-to-print input diagnostic."""


class LimitedSafeLoader(yaml.SafeLoader):
    """SafeLoader with duplicate rejection and JSON-compatible booleans."""

    yaml_implicit_resolvers = {
        key: [(tag, pattern) for tag, pattern in values if tag != "tag:yaml.org,2002:bool"]
        for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise InputError("mapping keys must be strings")
            if key == "<<":
                raise InputError("YAML merges are unsupported")
            if key in result:
                raise InputError("duplicate mapping key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


LimitedSafeLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate mapping key")
        result[key] = value
    return result


def finite_constant(_):
    raise InputError("non-finite numbers are unsupported")


def preflight_json(text):
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise InputError("document nesting limit exceeded")
        elif char in "]}":
            depth -= 1


def preflight_yaml(text):
    depth, nodes = 0, 0
    for event in yaml.parse(text, Loader=LimitedSafeLoader):
        if isinstance(event, yaml.events.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise InputError("YAML anchors and aliases are unsupported")
        if isinstance(event, (yaml.events.CollectionStartEvent, yaml.events.ScalarEvent)):
            nodes += 1
            if nodes > MAX_NODES:
                raise InputError("document node limit exceeded")
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
            if depth > MAX_DEPTH:
                raise InputError("document nesting limit exceeded")
        elif isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1


def validate_tree(value):
    stack, nodes, seen = [(value, 0)], 0, set()
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise InputError("document node limit exceeded")
        if depth > MAX_DEPTH:
            raise InputError("document nesting limit exceeded")
        if isinstance(current, (dict, list)):
            identity = id(current)
            if identity in seen:
                raise InputError("shared or cyclic document nodes are unsupported")
            seen.add(identity)
            children = list(current.items()) if isinstance(current, dict) else enumerate(current)
            for key, child in children:
                if isinstance(current, dict) and not isinstance(key, str):
                    raise InputError("mapping keys must be strings")
                if isinstance(current, dict):
                    stack.append((key, depth + 1))
                stack.append((child, depth + 1))
        elif current is not None and type(current) not in (str, int, float, bool):
            raise InputError("non-JSON scalar is unsupported")
        elif isinstance(current, float) and not math.isfinite(current):
            raise InputError("non-finite numbers are unsupported")


def load_local(path, label, *, json_only=False):
    """Load an ordinary non-symlink file, bounding reads before deserialization."""
    try:
        if "://" in path:
            raise InputError("only ordinary local files are accepted")
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise InputError("only ordinary local files are accepted")
            if info.st_size > MAX_BYTES:
                raise InputError("file size limit exceeded")
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise InputError("file size limit exceeded")
        text = raw.decode("utf-8")
        if json_only or path.lower().endswith(".json") or text.lstrip().startswith(("{", "[")):
            preflight_json(text)
            value = json.loads(text, object_pairs_hook=unique_pairs, parse_constant=finite_constant)
        else:
            preflight_yaml(text)
            value = yaml.load(text, Loader=LimitedSafeLoader)
        validate_tree(value)
        return value
    except InputError as error:
        raise InputError(label + ": " + str(error)) from None
    except (OSError, UnicodeError):
        raise InputError(label + ": unreadable ordinary UTF-8 local file") from None
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError):
        raise InputError(label + ": invalid or unsupported JSON/YAML") from None
