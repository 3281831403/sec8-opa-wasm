"""A small policy engine in the shape of OPA bundles: modules compile into one
ordered rule set, inputs are validated, rules match on several dimensions and
the effects merge with deny taking precedence.

A decision walks ``received -> compiled -> evaluated -> decided -> sealed``.

The rules implemented here correspond to the eight review rounds:

1. module package / rule identifier text constraints, with rule ids unique
   across the whole policy and cross-module duplicates rejected at compile;
2. effect is exactly ``allow``/``deny``/``warn`` (case sensitive) and
   priority is a real integer in 0..9 (booleans are rejected);
3. the five match dimensions (action/role/tenant/resource/label), string or
   deduplicated string-list values (at most eight), conjunctive label pairs
   and ``*`` tenant wildcard;
4. strict input document validation: action length, mandatory role+tenant,
   mandatory resource kind, string-to-string labels and no unknown fields;
5. at most eight modules / sixty-four rules and a deterministic ordering by
   ``(priority asc, id asc)``;
6. merge precedence deny > allow > warn, default deny with no hits;
7. a strict five-stage session machine where only the next stage is
   reachable, only ``evaluated`` carries a payload and repeating a stage is
   an error;
8. every transition returns a new session, a failed transition leaves the
   caller session at its original stage, and modules/inputs/results are
   isolated through deep copies.
"""

from __future__ import annotations

import copy

STAGES = ("received", "compiled", "evaluated", "decided", "sealed")
EFFECTS = ("allow", "deny", "warn")
# Round 6 merge order: deny first, then allow, then warn.
EFFECT_PRECEDENCE = ("deny", "allow", "warn")
CONDITIONS = ("action", "role", "tenant", "resource", "label")

MAX_MODULES = 8
MAX_RULES = 64
MAX_MATCH_VALUES = 8
MAX_PACKAGE_SEGMENTS = 3

_LOWERCASE = frozenset("abcdefghijklmnopqrstuvwxyz")
_PACKAGE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _is_real_int(value):
    """True only for genuine ints; ``bool`` is an int subclass but forbidden."""
    return isinstance(value, int) and not isinstance(value, bool)


def _clean_value_list(value, what):
    """Normalize a string-or-list condition value.

    A bare string becomes a one-item list; lists are deduplicated while
    preserving order and must hold at most ``MAX_MATCH_VALUES`` items after
    deduplication.
    """
    if isinstance(value, str):
        raw_items = [value]
    elif isinstance(value, (list, tuple)):
        raw_items = list(value)
    else:
        raise ValueError("%s must be a string or a list of strings" % what)
    if not raw_items:
        raise ValueError("%s must be a non-empty string or list" % what)

    items = []
    for item in raw_items:
        if not isinstance(item, str) or not 1 <= len(item) <= 32:
            raise ValueError(
                "%s values must be non-empty strings of at most 32 characters" % what
            )
        if item not in items:
            items.append(item)
    if len(items) > MAX_MATCH_VALUES:
        raise ValueError(
            "%s may contain at most %d values after deduplication"
            % (what, MAX_MATCH_VALUES)
        )
    return items


def _parse_label_condition(raw_labels):
    """Validate a label match condition: a non-empty str->str mapping."""
    if not isinstance(raw_labels, dict) or not raw_labels:
        raise ValueError("label condition must be a non-empty mapping of key/value pairs")
    labels = {}
    for name, value in raw_labels.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 16:
            raise ValueError("label condition names must be strings of 1..16 characters")
        if not isinstance(value, str) or not 1 <= len(value) <= 32:
            raise ValueError("label condition values must be strings of 1..32 characters")
        labels[name] = value
    return labels


def _parse_conditions(raw_match):
    """Validate and normalize the five match dimensions."""
    if not isinstance(raw_match, dict) or not raw_match:
        raise ValueError("match must be a non-empty mapping")
    unknown = set(raw_match) - set(CONDITIONS)
    if unknown:
        raise ValueError("match has unknown conditions: %s" % sorted(unknown))

    conditions = {}
    # Iterate the canonical dimension order so normalized output is stable.
    for key in CONDITIONS:
        if key not in raw_match:
            continue
        if key == "label":
            conditions["label"] = _parse_label_condition(raw_match[key])
        else:
            conditions[key] = _clean_value_list(raw_match[key], key)
    return conditions


def _parse_rule(raw):
    """Validate one rule's text fields and its match conditions."""
    if not isinstance(raw, dict):
        raise ValueError("rule must be a mapping")
    allowed_fields = {"id", "effect", "priority", "match"}
    required_fields = {"id", "effect", "match"}
    if set(raw) - allowed_fields or not required_fields <= set(raw):
        raise ValueError("rule fields are incomplete or contain unknown fields")

    rid = raw["id"]
    if not isinstance(rid, str) or not 3 <= len(rid) <= 32:
        raise ValueError("rule id must be three to thirty-two characters")
    if rid[0] not in _LOWERCASE:
        raise ValueError("rule id must start with a lowercase letter")
    if rid[-1] == "-":
        raise ValueError("rule id must not end with a hyphen")
    if any(char not in _ID_CHARS for char in rid):
        raise ValueError(
            "rule id may only contain lowercase letters, digits and hyphens"
        )

    # Round 2: exact case; no lowercasing/coercion of the effect token.
    effect = raw["effect"]
    if not isinstance(effect, str) or effect not in EFFECTS:
        raise ValueError("effect must be exactly one of 'allow', 'deny', 'warn'")

    priority = raw.get("priority", 0)
    if not _is_real_int(priority) or not 0 <= priority <= 9:
        raise ValueError(
            "priority must be an integer from 0 to 9; booleans are not accepted"
        )

    match = _parse_conditions(raw["match"])
    return {"id": rid, "effect": effect, "priority": priority, "match": match}


def parse_module(raw):
    """Validate one policy module and return its normalized form."""
    if not isinstance(raw, dict):
        raise ValueError("module must be a mapping")
    if set(raw) - {"package", "rules"}:
        raise ValueError("module has unknown fields")

    package = raw.get("package")
    if not isinstance(package, str) or not package:
        raise ValueError("package must be a dotted name with one to three segments")
    segments = package.split(".")
    if not 1 <= len(segments) <= MAX_PACKAGE_SEGMENTS:
        raise ValueError("package must have one to three dot-separated segments")
    for segment in segments:
        if not 2 <= len(segment) <= 12:
            raise ValueError("each package segment must be two to twelve characters")
        if segment[0] not in _LOWERCASE:
            raise ValueError("each package segment must start with a lowercase letter")
        if any(char not in _PACKAGE_CHARS for char in segment):
            raise ValueError(
                "package segments may only contain lowercase letters, digits and underscore"
            )

    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, (list, tuple)) or not rules_raw:
        raise ValueError("module must contain at least one rule")

    rules = [_parse_rule(rule) for rule in rules_raw]
    return {"package": package, "rules": rules}


def parse_input(raw):
    """Validate an evaluation input document and return a normalized copy."""
    if not isinstance(raw, dict):
        raise ValueError("input must be a mapping")
    if set(raw) - {"action", "principal", "resource"}:
        raise ValueError("input has unknown fields")

    action = raw.get("action")
    if not isinstance(action, str) or not 1 <= len(action) <= 32:
        raise ValueError("action must be a string of one to thirty-two characters")

    principal = raw.get("principal")
    if not isinstance(principal, dict):
        raise ValueError("principal must be a mapping containing role and tenant")
    if set(principal) - {"role", "tenant"} or not {"role", "tenant"} <= set(principal):
        raise ValueError("principal must contain exactly role and tenant")
    role = principal["role"]
    tenant = principal["tenant"]
    if not isinstance(role, str) or not 1 <= len(role) <= 32:
        raise ValueError("principal.role must be a string of one to thirty-two characters")
    if not isinstance(tenant, str) or not 1 <= len(tenant) <= 32:
        raise ValueError(
            "principal.tenant must be a string of one to thirty-two characters"
        )

    resource = raw.get("resource")
    if not isinstance(resource, dict):
        raise ValueError("resource must be a mapping containing kind")
    if set(resource) - {"kind", "labels"} or "kind" not in resource:
        raise ValueError("resource must contain kind and must not have unknown fields")
    kind = resource["kind"]
    if not isinstance(kind, str) or not 1 <= len(kind) <= 32:
        raise ValueError("resource.kind must be a string of one to thirty-two characters")

    labels_raw = resource.get("labels", {})
    if not isinstance(labels_raw, dict):
        raise ValueError("resource.labels must be a string-to-string mapping")
    labels = {}
    for name, value in labels_raw.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 16:
            raise ValueError("resource label names must be strings of 1..16 characters")
        if not isinstance(value, str) or not 1 <= len(value) <= 32:
            raise ValueError("resource label values must be strings of 1..32 characters")
        labels[name] = value

    return {
        "action": action,
        "principal": {"role": role, "tenant": tenant},
        "resource": {"kind": kind, "labels": labels},
    }


def _as_match_list(value):
    """Coerce a normalized list or a raw string/list condition to a list."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def match_rule(rule, inp):
    """Return whether one rule matches an input document.

    Every present dimension must hold (conjunction). Within a dimension any
    of the listed values may match; label pairs are conjunctive as well --
    every key/value pair in the label condition must equal the input label.
    A tenant condition containing ``*`` matches every tenant.
    """
    if not isinstance(rule, dict) or not isinstance(inp, dict):
        return False
    conditions = rule.get("match")
    if not isinstance(conditions, dict):
        return False

    if "action" in conditions and inp.get("action") not in _as_match_list(
        conditions["action"]
    ):
        return False

    principal = inp.get("principal")
    principal = principal if isinstance(principal, dict) else {}
    if "role" in conditions and principal.get("role") not in _as_match_list(
        conditions["role"]
    ):
        return False

    if "tenant" in conditions:
        tenant_values = _as_match_list(conditions["tenant"])
        tenant = principal.get("tenant")
        # Round 3: a star denotes "any tenant".
        if "*" not in tenant_values and tenant not in tenant_values:
            return False

    resource = inp.get("resource")
    resource = resource if isinstance(resource, dict) else {}
    if "resource" in conditions and resource.get("kind") not in _as_match_list(
        conditions["resource"]
    ):
        return False

    label_conditions = conditions.get("label")
    if isinstance(label_conditions, dict) and label_conditions:
        input_labels = resource.get("labels")
        input_labels = input_labels if isinstance(input_labels, dict) else {}
        # All given label pairs must match (AND semantics).
        for name, expected in label_conditions.items():
            if input_labels.get(name) != expected:
                return False

    return True


def compile_policy(modules):
    """Compile modules into one ordered, uniqueness-checked rule set."""
    if not isinstance(modules, (list, tuple)) or not modules:
        raise ValueError("modules must be a non-empty sequence")
    if len(modules) > MAX_MODULES:
        raise ValueError("at most %d modules are allowed" % MAX_MODULES)

    packages = []
    rules = []
    seen_ids = set()
    for module in modules:
        parsed = parse_module(module)
        if parsed["package"] in packages:
            raise ValueError("duplicate package: %s" % parsed["package"])
        packages.append(parsed["package"])
        for rule in parsed["rules"]:
            rid = rule["id"]
            # Round 1: ids are globally unique within one policy; a repeated
            # id across modules is a compile-time error (never silently drop).
            if rid in seen_ids:
                raise ValueError("duplicate rule id in policy: %s" % rid)
            seen_ids.add(rid)
            rules.append(rule)

    if len(rules) > MAX_RULES:
        raise ValueError("at most %d rules are allowed" % MAX_RULES)

    # Round 5: priority ascending, then identifier ascending. ids are unique,
    # so this total order is deterministic for a given module list.
    rules.sort(key=lambda rule: (rule["priority"], rule["id"]))

    return {"packages": packages, "rules": rules, "stage": "compiled"}


def evaluate(policy, inp):
    """Evaluate a compiled policy against one input; return ordered hits."""
    if not isinstance(policy, dict) or policy.get("stage") != "compiled":
        raise ValueError("evaluation requires a compiled policy")
    parsed_input = parse_input(inp)
    matches = [rule for rule in policy["rules"] if match_rule(rule, parsed_input)]
    # Return copies so callers cannot mutate the compiled policy via hits.
    return {"matches": [copy.deepcopy(rule) for rule in matches], "stage": "evaluated"}


def merge_outcome(matches):
    """Merge matched rule effects with deny > allow > warn precedence."""
    if not isinstance(matches, (list, tuple)):
        raise ValueError("matches must be a sequence of compiled rules")
    effects = set()
    for hit in matches:
        if not isinstance(hit, dict) or hit.get("effect") not in EFFECTS:
            raise ValueError("match entries must be rules with a valid effect")
        effects.add(hit["effect"])
    for effect in EFFECT_PRECEDENCE:
        if effect in effects:
            return effect
    # No hits: default deny (round 6).
    return "deny"


def open_decision(modules):
    """Open a decision session in the ``received`` stage.

    The module list is deep-copied so later mutation of the caller's data
    cannot reach the session or the policy compiled from it.
    """
    if not isinstance(modules, (list, tuple)):
        raise ValueError("modules must be a sequence of module mappings")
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
    """Advance a decision session by exactly one stage.

    The target ``stage`` must be the immediate successor of the session's
    current stage. Only ``evaluated`` may carry a payload (the input
    document); every other stage must be called without one.

    A full deep copy is taken before any transition work, so a failed call
    leaves the caller's session at its original stage and every successful
    call returns an independent new session.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a decision opened by open_decision")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown decision stage: %r" % (stage,))

    current_index = STAGES.index(session["stage"])
    target_index = STAGES.index(stage)
    if target_index != current_index + 1:
        raise ValueError("decision stages must advance exactly one step at a time")

    if stage == "evaluated":
        if payload is None:
            raise ValueError("the evaluated stage requires an input payload")
    elif payload is not None:
        raise ValueError("the %s stage does not accept a payload" % stage)

    state = copy.deepcopy(session)

    if stage == "compiled":
        state["policy"] = compile_policy(state["modules"])
    elif stage == "evaluated":
        parsed_input = parse_input(payload)
        state["input"] = parsed_input
        state["matches"] = evaluate(state["policy"], parsed_input)["matches"]
    elif stage == "decided":
        state["outcome"] = merge_outcome(state["matches"])
        state["matched"] = [hit["id"] for hit in state["matches"]]
    else:  # sealed
        if state["outcome"] is None:
            raise ValueError("there is no decision to seal")
        # Build fresh lists so the sealed snapshot owns its data.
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
    """Run received -> compiled -> evaluated -> decided -> sealed and return
    the sealed result snapshot."""
    session = open_decision(modules)
    session = advance_decision(session, "compiled")
    session = advance_decision(session, "evaluated", inp)
    session = advance_decision(session, "decided")
    session = advance_decision(session, "sealed")
    return copy.deepcopy(session["result"])
