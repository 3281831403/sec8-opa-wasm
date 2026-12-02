"""Public contract tests for the policy engine."""

from __future__ import annotations

import pytest

from opawasm import (
    advance_decision,
    compile_policy,
    evaluate,
    match_rule,
    merge_outcome,
    open_decision,
    parse_input,
    parse_module,
    run_decision,
)

INPUT = {
    "action": "write",
    "principal": {"role": "dev", "tenant": "prod"},
    "resource": {"kind": "config", "labels": {}},
}


def module_a():
    return {
        "package": "authz.rbac",
        "rules": [
            {
                "id": "allow-read",
                "effect": "allow",
                "priority": 5,
                "match": {"action": ["read", "list"], "role": "dev"},
            },
            {
                "id": "deny-write-prod",
                "effect": "deny",
                "priority": 2,
                "match": {"action": "write", "tenant": "prod"},
            },
            {
                "id": "allow-write-prod",
                "effect": "allow",
                "priority": 3,
                "match": {"action": "write", "tenant": ["prod"]},
            },
        ],
    }


def module_b():
    return {
        "package": "authz.tenant",
        "rules": [
            {
                "id": "warn-any-tenant",
                "effect": "warn",
                "priority": 9,
                "match": {"tenant": "*", "resource": "config"},
            },
            {
                "id": "allow-tier-gold",
                "effect": "allow",
                "priority": 4,
                "match": {"label": {"tier": "gold", "env": "prod"}},
            },
        ],
    }


def modules():
    return [module_a(), module_b()]


def test_module_and_rule_text() -> None:
    parsed = parse_module(module_a())
    assert parsed["package"] == "authz.rbac"
    assert [rule["id"] for rule in parsed["rules"]] == [
        "allow-read",
        "deny-write-prod",
        "allow-write-prod",
    ]
    with pytest.raises(ValueError):
        parse_module(dict(module_a(), package="Authz.rbac"))
    with pytest.raises(ValueError):
        parse_module(dict(module_a(), package="authz.rbac.more.extra"))
    with pytest.raises(ValueError):
        parse_module(dict(module_a(), package="a"))
    with pytest.raises(ValueError):
        parse_module(dict(module_a(), package="authz.rbc!"))
    broken = {"package": "authz.rbac", "rules": [dict(module_a()["rules"][0], id="xy")]}
    with pytest.raises(ValueError):
        parse_module(broken)
    with pytest.raises(ValueError):
        parse_module({"package": "authz.rbac", "rules": [dict(module_a()["rules"][0], id="deny-write-")]})
    with pytest.raises(ValueError):
        parse_module({"package": "authz.rbac", "rules": [dict(module_a()["rules"][0], effect="ALLOW")]})
    with pytest.raises(ValueError):
        parse_module({"package": "authz.rbac", "rules": [dict(module_a()["rules"][0], priority=10)]})
    with pytest.raises(ValueError):
        parse_module({"package": "authz.rbac", "rules": [dict(module_a()["rules"][0], match={})]})
    with pytest.raises(ValueError):
        parse_module({"package": "authz.rbac", "rules": [dict(module_a()["rules"][0], match={"group": "x"})]})


def test_input_document_validation() -> None:
    parsed = parse_input(INPUT)
    assert parsed["action"] == "write"
    assert parsed["principal"]["tenant"] == "prod"
    assert parsed["resource"] == {"kind": "config", "labels": {}}
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, action=""))
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, action="x" * 33))
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, extra=1))
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, principal={"role": "dev"}))
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, principal={"role": "dev", "tenant": "prod", "group": "x"}))
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, resource={"labels": {}}))
    with pytest.raises(ValueError):
        parse_input(dict(INPUT, resource={"kind": "config", "labels": {"tier": 1}}))


def test_compile_orders_and_rejects_duplicates() -> None:
    policy = compile_policy(modules())
    assert policy["stage"] == "compiled"
    assert policy["packages"] == ["authz.rbac", "authz.tenant"]
    assert [rule["id"] for rule in policy["rules"]] == [
        "deny-write-prod",
        "allow-write-prod",
        "allow-tier-gold",
        "allow-read",
        "warn-any-tenant",
    ]
    with pytest.raises(ValueError):
        compile_policy([])
    with pytest.raises(ValueError):
        compile_policy([module_a(), module_a()])
    duplicate = {
        "package": "authz.other",
        "rules": [{"id": "allow-read", "effect": "allow", "match": {"action": "read"}}],
    }
    with pytest.raises(ValueError):
        compile_policy([module_a(), duplicate])


def test_matching_and_effect_merge() -> None:
    policy = compile_policy(modules())
    hits = evaluate(policy, INPUT)["matches"]
    assert [hit["id"] for hit in hits] == ["deny-write-prod", "allow-write-prod", "warn-any-tenant"]
    assert merge_outcome(hits) == "deny"
    labels = dict(INPUT, resource={"kind": "config", "labels": {"tier": "gold", "env": "dev"}})
    assert [hit["id"] for hit in evaluate(policy, labels)["matches"]] == [
        "deny-write-prod",
        "allow-write-prod",
        "warn-any-tenant",
    ]
    full = dict(INPUT, action="read", resource={"kind": "config", "labels": {"tier": "gold", "env": "prod"}})
    allowed = evaluate(policy, full)["matches"]
    assert [hit["id"] for hit in allowed] == ["allow-tier-gold", "allow-read", "warn-any-tenant"]
    assert merge_outcome(allowed) == "allow"
    assert merge_outcome([]) == "deny"
    two_dimensions = {"id": "x", "effect": "allow", "priority": 0, "match": {"action": "write"}}
    assert match_rule(two_dimensions, parse_input(INPUT)) is True
    assert match_rule(dict(two_dimensions, match={"action": "read"}), parse_input(INPUT)) is False


def test_decision_pipeline_is_ordered_and_sealed() -> None:
    result = run_decision(modules(), INPUT)
    assert result == {
        "outcome": "deny",
        "matched": ["deny-write-prod", "allow-write-prod", "warn-any-tenant"],
        "packages": ["authz.rbac", "authz.tenant"],
        "rule_count": 5,
        "sealed": True,
    }
    session = open_decision(modules())
    with pytest.raises(ValueError):
        advance_decision(session, "evaluated", INPUT)
    compiled = advance_decision(session, "compiled")
    with pytest.raises(ValueError):
        advance_decision(compiled, "compiled")
    with pytest.raises(ValueError):
        advance_decision(compiled, "evaluated")
    evaluated = advance_decision(compiled, "evaluated", INPUT)
    with pytest.raises(ValueError):
        advance_decision(evaluated, "sealed")
    decided = advance_decision(evaluated, "decided")
    with pytest.raises(ValueError):
        advance_decision(decided, "decided")
    sealed = advance_decision(decided, "sealed")
    assert sealed["result"]["outcome"] == "deny"
    assert session["stage"] == "received"
    assert session["policy"] is None