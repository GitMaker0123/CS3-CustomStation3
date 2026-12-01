# SPDX-License-Identifier: GPL-3.0-only
"""Read-only laboratory policy validation. Never authorizes firmware writes."""
import hashlib
import json
import sys
from pathlib import Path

MAX_BYTES = 65536
MAX_DEPTH = 32
SCHEMA_SHA256 = "84fcb536e2e0c7f52d5d5aecb8f951dbed4d2e3531c2354f382ddb88ab71dd7a"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property")
        result[key] = value
    return result


def reject_number(value):
    raise ValueError("Non-integer JSON number is forbidden")


def read_json(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES or raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("Invalid file size or UTF-8 BOM")
    value = json.loads(raw.decode("utf-8", errors="strict"),
                       object_pairs_hook=unique_object,
                       parse_float=reject_number,
                       parse_constant=reject_number)
    def check(node, depth):
        if depth > MAX_DEPTH:
            raise ValueError("Maximum JSON depth exceeded")
        if isinstance(node, dict):
            for key, child in node.items():
                key.encode("utf-8", errors="strict")
                check(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                check(child, depth + 1)
        elif isinstance(node, str):
            node.encode("utf-8", errors="strict")
    check(value, 1)
    if not isinstance(value, dict):
        raise ValueError("JSON root must be an object")
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def validate(policy_path, schema_path):
    schema = read_json(schema_path)
    if hashlib.sha256(canonical(schema)).hexdigest() != SCHEMA_SHA256:
        raise ValueError("Schema differs from pinned laboratory reference")
    policy = read_json(policy_path)
    # Exact canonical comparison also distinguishes booleans from integers.
    if canonical(policy) != canonical(schema["const"]):
        raise ValueError("Policy differs from approved V2 reference")


def main():
    base = Path(__file__).resolve().parent
    try:
        validate(base / "policy.json", base / "policy.schema.json")
    except (OSError, ValueError, RecursionError, KeyError) as error:
        print("BLOCKED: " + str(error), file=sys.stderr)
        return 1
    print("PASS: V2 laboratory policy matches pinned schema.")
    print("Firmware installation remains BLOCKED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
