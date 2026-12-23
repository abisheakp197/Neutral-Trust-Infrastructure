"""What a tool call is allowed to do, read from a policy file.

The policy is loaded strictly: a rule file that repeats a key is a rule file two
operators can read differently, and a gate must not pick one reading.
"""

from __future__ import annotations

import re

from .jsonstrict import DuplicateKeyError, loads_strict


class PolicyError(Exception):
    pass


MATCHERS = {
    "prefix": lambda value, ref: isinstance(value, str) and value.startswith(ref),
    "suffix": lambda value, ref: isinstance(value, str) and value.endswith(ref),
    "equals": lambda value, ref: value == ref,
    "one_of": lambda value, ref: value in ref,
    "regex": lambda value, ref: isinstance(value, str) and re.search(ref, value) is not None,
    "max_len": lambda value, ref: isinstance(value, (str, list, dict)) and len(value) <= ref,
}

_MISSING = object()

REDACTION_MODES = ("hash", "keep", "off")
KEY_MODES = ("names", "none")


def load_policy(path):
    try:
        with open(path, encoding="utf-8") as handle:
            policy = loads_strict(handle.read())
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    except DuplicateKeyError as exc:
        raise PolicyError(f"policy {path}: {exc}") from exc
    except ValueError as exc:
        raise PolicyError(f"policy {path} is not valid JSON: {exc}") from exc

    if not isinstance(policy, dict):
        raise PolicyError("policy must be a JSON object")
    policy.setdefault("default", "deny")
    if policy["default"] not in ("allow", "deny"):
        raise PolicyError("default must be 'allow' or 'deny'")
    for key in ("allow", "deny"):
        policy.setdefault(key, [])
        if not isinstance(policy[key], list) or not all(isinstance(t, str) for t in policy[key]):
            raise PolicyError(f"{key} must be a list of tool names")
    policy.setdefault("rules", [])
    if not isinstance(policy["rules"], list):
        raise PolicyError("rules must be a list")

    for rule in policy["rules"]:
        if not isinstance(rule, dict):
            raise PolicyError("each rule must be an object")
        for field in ("tool", "arg", "match", "value"):
            if field not in rule:
                raise PolicyError(f"rule is missing '{field}': {rule}")
        if rule["match"] not in MATCHERS:
            raise PolicyError(
                f"unknown match '{rule['match']}' in rule {rule}; use one of {sorted(MATCHERS)}"
            )

    policy["receipts"] = _check_receipts_block(policy.get("receipts"))
    return policy


def _check_receipts_block(block):
    """Redaction settings live in the policy so they travel with the rules."""
    if block is None:
        return {"redaction": {"mode": "hash", "keep": [], "keys": "names"}}
    if not isinstance(block, dict):
        raise PolicyError("receipts must be an object")
    redaction = block.get("redaction", {})
    if not isinstance(redaction, dict):
        raise PolicyError("receipts.redaction must be an object")
    mode = redaction.get("mode", "hash")
    if mode not in REDACTION_MODES:
        raise PolicyError(f"receipts.redaction.mode must be one of {list(REDACTION_MODES)}")
    keep = redaction.get("keep", [])
    if not isinstance(keep, list) or not all(isinstance(path, str) for path in keep):
        raise PolicyError("receipts.redaction.keep must be a list of dotted paths")
    keys = redaction.get("keys", "names")
    if keys not in KEY_MODES:
        raise PolicyError(f"receipts.redaction.keys must be one of {list(KEY_MODES)}")
    return {"redaction": {"mode": mode, "keep": keep, "keys": keys}}


def get_arg(args, path):
    node = args
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def evaluate(policy, tool, args):
    if tool in policy["deny"]:
        return False, "explicitly denied"
    if tool in policy["allow"]:
        for rule in policy["rules"]:
            if rule["tool"] != tool:
                continue
            value = get_arg(args, rule["arg"])
            if value is _MISSING:
                return False, f"{rule['arg']} is missing"
            if not MATCHERS[rule["match"]](value, rule["value"]):
                return False, f"{rule['arg']} failed {rule['match']} rule"
        return True, "granted"
    if policy["default"] == "allow":
        return True, "default allow"
    return False, "not granted"


def name_allowed(policy, tool):
    if tool in policy["deny"]:
        return False
    if tool in policy["allow"]:
        return True
    return policy["default"] == "allow"
