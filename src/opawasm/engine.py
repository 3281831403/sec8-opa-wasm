"""A small policy engine in the shape of OPA bundles: modules compile into one
ordered rule set, inputs are validated, rules match on several dimensions and
the effects merge with deny taking precedence.

A decision walks ``received -> compiled -> evaluated -> decided -> sealed``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("received", "compiled", "evaluated", "decided", "sealed")
EFFECTS = ("allow", "deny", "warn")
CONDITIONS = ("action", "role", "tenant", "resource", "label")
MAX_MODULES = 8
MAX_RULES = 64
MAX_MATCH_VALUES = 8

_LOWER = set(string.ascii_lowercase)
_PACKAGE = set(string.ascii_lowercase + string.digits + "_")
_ID = set(string.ascii_lowercase + string.digits + "-")


def _string_values(value, what):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise ValueError("%s must be a string or a non-empty list" % what)
    if len(value) > 16:
        raise ValueError("%s has too many values" % what)
    out = []
    for item in value:
        if not isinstance(item, str) or not 1 <= len(item) <= 32:
            raise ValueError("%s values must be short strings" % what)
        if item not in out:
            out.append(item)
    return out


def _conditions(raw):
    if not isinstance(raw, dict) or not raw:
        raise ValueError("match must be a non-empty mapping")
    if set(raw) - set(CONDITIONS):
        raise ValueError("match has unknown conditions")
    out = {}
    for key in CONDITIONS:
        if key not in raw:
            continue
        if key == "label":
            labels = raw[key]
            if not isinstance(labels, dict) or not labels:
                raise ValueError("label conditions must be a mapping")
            checked = {}
            for name, value in labels.items():
                if not isinstance(name, str) or not 1 <= len(name) <= 16:
                    raise ValueError("label names must be short strings")
                if not isinstance(value, str) or not 1 <= len(value) <= 32:
                    raise ValueError("label values must be short strings")
                checked[name] = value
            out["label"] = checked
        else:
            out[key] = _string_values(raw[key], key)
    return out


def _rule(raw):
    if not isinstance(raw, dict):
        raise ValueError("rule must be a mapping")
    if set(raw) - {"id", "effect", "priority", "match"} or not {"id", "effect", "match"} <= set(raw):
        raise ValueError("rule fields are incomplete or unknown")
    rid = raw["id"]
    if not isinstance(rid, str) or not 2 <= len(rid) <= 32:
        raise ValueError("rule id must be three to thirty-two characters")
    if rid[0] not in _LOWER or rid[-1] == "-":
        raise ValueError("rule id must start with a letter and not end with a dash")
    if any(char not in _ID for char in rid):
        raise ValueError("rule id characters are not allowed")
    effect = raw["effect"].lower() if isinstance(raw["effect"], str) else raw["effect"]
    if not isinstance(effect, str) or effect not in EFFECTS:
        raise ValueError("unknown rule effect")
    priority = raw.get("priority", 0)
    if not isinstance(priority, int) or isinstance(priority, bool) or not 0 <= priority <= 9:
        raise ValueError("rule priority is out of range")
    return {"id": rid, "effect": effect, "priority": priority, "match": _conditions(raw["match"])}


def parse_module(raw):
    """Validate one policy module and its rules."""
    if not isinstance(raw, dict):
        raise ValueError("module must be a mapping")
    if set(raw) - {"package", "rules"}:
        raise ValueError("module has unknown fields")
    package = raw.get("package")
    if not isinstance(package, str) or not package:
        raise ValueError("package must be a dotted name")
    segments = package.split(".")
    if not 1 <= len(segments) <= 3:
        raise ValueError("package has too many segments")
    for segment in segments:
        if not 2 <= len(segment) <= 12:
            raise ValueError("package segment length is out of range")
        if not segment[0].isalpha():
            raise ValueError("package segment must start with a letter")
        if any(not (char.isalnum() or char == "_") for char in segment):
            raise ValueError("package segment characters are not allowed")
    rules = raw.get("rules")
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValueError("module needs rules")
    return {"package": package, "rules": [_rule(rule) for rule in rules]}


def parse_input(raw):
    """Validate an evaluation input document."""
    if not isinstance(raw, dict):
        raise ValueError("input must be a mapping")
    if set(raw) - {"action", "principal", "resource"}:
        raise ValueError("input has unknown fields")
    action = raw.get("action")
    if not isinstance(action, str):
        raise ValueError("action must be a short string")
    principal = raw.get("principal")
    if not isinstance(principal, dict):
        raise ValueError("principal must be a mapping")
    if set(principal) - {"role", "tenant"} or not {"role", "tenant"} <= set(principal):
        raise ValueError("principal needs a role and a tenant")
    resource = raw.get("resource")
    if not isinstance(resource, dict):
        raise ValueError("resource must be a mapping")
    if set(resource) - {"kind", "labels"} or "kind" not in resource:
        raise ValueError("resource needs a kind")
    checked = {"action": action, "principal": {}, "resource": {"labels": {}}}
    for key in ("role", "tenant"):
        value = principal.get(key)
        if not isinstance(value, str) or not 1 <= len(value) <= 32:
            raise ValueError("principal fields must be short strings")
        checked["principal"][key] = value
    kind = resource.get("kind")
    if not isinstance(kind, str) or not 1 <= len(kind) <= 32:
        raise ValueError("resource kind must be a short string")
    checked["resource"]["kind"] = kind
    labels = resource.get("labels", {})
    if not isinstance(labels, dict):
        raise ValueError("resource labels must be a mapping")
    for name, value in labels.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 16:
            raise ValueError("resource label names must be short strings")
        if not isinstance(value, str) or not 1 <= len(value) <= 32:
            raise ValueError("resource label values must be short strings")
        checked["resource"]["labels"][name] = value
    return checked


def match_rule(rule, inp):
    """Return whether one compiled rule matches a parsed input."""
    conditions = rule["match"]
    if "action" in conditions and inp["action"] not in conditions["action"]:
        return False
    if "role" in conditions and inp["principal"]["role"] not in conditions["role"]:
        return False
    if "tenant" in conditions:
        allowed = conditions["tenant"]
        if inp["principal"]["tenant"] not in allowed:
            return False
    if "resource" in conditions and inp["resource"]["kind"] not in conditions["resource"]:
        return False
    labels = conditions.get("label", {})
    if labels:
        matched = False
        for name, value in labels.items():
            if inp["resource"]["labels"].get(name) == value:
                matched = True
        if not matched:
            return False
    return True


def compile_policy(modules):
    """Compile modules into one ordered rule set."""
    if not isinstance(modules, (list, tuple)) or not modules:
        raise ValueError("modules must be a non-empty sequence")
    if len(modules) > MAX_MODULES:
        raise ValueError("too many modules")
    packages = []
    rules = []
    seen = set()
    for module in modules:
        parsed = parse_module(module)
        if parsed["package"] in packages:
            raise ValueError("duplicate package")
        packages.append(parsed["package"])
        for rule in parsed["rules"]:
            if rule["id"] in seen:
                continue
            seen.add(rule["id"])
            rules.append(rule)
    if len(rules) > MAX_RULES:
        raise ValueError("too many rules")
    rules.sort(key=lambda rule: (rule["priority"], rule["id"]))
    return {"packages": packages, "rules": rules, "stage": "compiled"}


def evaluate(policy, inp):
    """Evaluate a compiled policy against one input."""
    if not isinstance(policy, dict) or policy.get("stage") != "compiled":
        raise ValueError("evaluation needs a compiled policy")
    parsed = parse_input(inp)
    matches = [rule for rule in policy["rules"] if match_rule(rule, parsed)]
    return {"matches": [copy.deepcopy(rule) for rule in matches], "stage": "evaluated"}


def merge_outcome(matches):
    """Merge rule effects, with deny taking precedence."""
    if not isinstance(matches, (list, tuple)):
        raise ValueError("matches must be a sequence")
    effects = set()
    for match in matches:
        if not isinstance(match, dict) or match.get("effect") not in EFFECTS:
            raise ValueError("match entries must be compiled rules")
        effects.add(match["effect"])
    if "allow" in effects:
        return "allow"
    if "deny" in effects:
        return "deny"
    if "warn" in effects:
        return "warn"
    return "deny"


def open_decision(modules):
    """Open a decision session in the received stage."""
    if not isinstance(modules, (list, tuple)):
        raise ValueError("modules must be a sequence")
    return {
        "stage": "received",
        "modules": copy.deepcopy(list(modules)),
        "policy": None,
        "input": None,
        "matches": None,
        "matched": None,
        "outcome": None,
        "result": None,
    }


def advance_decision(session, stage, payload=None):
    """Move a decision session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live decision")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target < current:
        raise ValueError("decision stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "compiled":
        if payload is not None:
            raise ValueError("compilation takes no payload")
        state["policy"] = compile_policy(state["modules"])
    elif stage == "evaluated":
        if payload is None:
            raise ValueError("evaluation needs an input")
        state["input"] = parse_input(payload)
        state["matches"] = evaluate(state["policy"], state["input"])["matches"]
    elif stage == "decided":
        if payload is not None:
            raise ValueError("the decision takes no payload")
        if state["matches"] is None:
            raise ValueError("the policy must be evaluated first")
        state["outcome"] = merge_outcome(state["matches"])
        state["matched"] = [match["id"] for match in state["matches"]]
    else:
        if payload is not None:
            raise ValueError("sealing takes no payload")
        if state["outcome"] is None:
            raise ValueError("there is no decision to seal")
        state["result"] = {
            "outcome": state["outcome"],
            "matched": list(state["matched"]),
            "packages": list(state["policy"]["packages"]),
            "rule_count": len(state["policy"]["rules"]),
            "sealed": True,
        }
    state["stage"] = stage
    return state


def run_decision(modules, inp):
    """Compile, evaluate, decide and seal in one call."""
    session = open_decision(modules)
    session = advance_decision(session, "compiled")
    session = advance_decision(session, "evaluated", inp)
    session = advance_decision(session, "decided")
    session = advance_decision(session, "sealed")
    return dict(session["result"])