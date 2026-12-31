from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from secure_mcp_gateway.catalog import Catalog
from secure_mcp_gateway.policy import Policy, PolicyError, load_policy

ROOT = Path(__file__).parents[2]


@pytest.fixture
def raw() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "policy.yaml").read_text(encoding="utf-8"))


@pytest.fixture
def catalog() -> Catalog:
    return Catalog.load(ROOT / "tools.lock.json")


def test_shipped_policy_is_valid(catalog: Catalog) -> None:
    load_policy(ROOT / "policy.yaml").check_against(catalog.tools)


def test_every_write_tool_of_every_role_needs_approval(raw: Any, catalog: Catalog) -> None:
    for role in raw["roles"].values():
        for tool, rule in role["tools"].items():
            assert (rule["effect"] == "allow") == catalog.tools[tool].read_only


def test_a_write_can_never_be_allowed_without_approval(raw: Any, catalog: Catalog) -> None:
    raw["roles"]["sales"]["tools"]["crm_send_email"]["effect"] = "allow"
    with pytest.raises(PolicyError, match="can write"):
        Policy.model_validate(raw).check_against(catalog.tools)


def test_unknown_tool_in_policy_is_refused(raw: Any, catalog: Catalog) -> None:
    raw["roles"]["sales"]["tools"]["crm_delete_everything"] = {"effect": "approve"}
    with pytest.raises(PolicyError, match="not in the pinned catalogue"):
        Policy.model_validate(raw).check_against(catalog.tools)


def test_a_limit_on_an_argument_the_tool_does_not_have_is_refused(
    raw: Any, catalog: Catalog
) -> None:
    rule = raw["roles"]["sales"]["tools"]["crm_send_email"]
    rule["args"] = {"recipient": rule["args"]["to"]}
    with pytest.raises(PolicyError, match="has no argument 'recipient'"):
        Policy.model_validate(raw).check_against(catalog.tools)


def test_a_misspelt_field_to_remove_is_refused(raw: Any, catalog: Catalog) -> None:
    assert "unit_cost" in catalog.tools["erp_search_products"].result_fields
    raw["roles"]["sales"]["tools"]["erp_search_products"]["redact_fields"] = ["unit_costs"]
    with pytest.raises(PolicyError, match="has no field 'unit_costs'"):
        Policy.model_validate(raw).check_against(catalog.tools)


def test_unnamed_tools_and_users_get_nothing(raw: Any) -> None:
    policy = Policy.model_validate(raw)
    assert policy.rule_for("sales-agent", "erp_adjust_stock") is None
    assert policy.rule_for("sales-agent", "crm_export_contacts") is None
    assert policy.rule_for("stranger", "crm_get_lead") is None


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda p: p["users"].update(x={"role": "nobody", "token_env": "X"}), "unknown role"),
        (lambda p: p["operators"].update({"sales-agent": {"token_env": "Y"}}), "also be operators"),
        (lambda p: p["users"]["ops-agent"].update(token_env="SALES_AGENT_TOKEN"), "of their own"),
        (lambda p: p["roles"]["sales"]["tools"].update(crm_get_lead={"effect": "maybe"}), "effect"),
        (lambda p: p.update(surprise=1), "surprise"),
    ],
)
def test_inconsistent_policies_are_refused(
    raw: Any, tmp_path: Path, change: Any, message: str
) -> None:
    change(raw)
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(PolicyError, match=message):
        load_policy(path)
