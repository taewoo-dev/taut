from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.catalog import Effect, EffectResolutionState
from taut.configuration.effective_policy import BoundaryPolicy
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.loading.config_loader import default_project_configuration
from taut.loading.effect_configuration import load_catalog
from taut.loading.errors import PolicyConfigError
from taut.policy.engine import PolicyEngine
from taut.policy.rules import builtin_rule_registry


def test_local_response_and_result_operations_are_not_unknown_risky_calls() -> None:
    source = make_source(
        "app/probe.py",
        """
import httpx
import subprocess

def inspect(client: httpx.Client):
    response = client.get('https://example.invalid')
    response.json()
    response.raise_for_status()
    response.cookies.get('session')
    result = subprocess.CompletedProcess([], 0, stdout='done')
    result.check_returncode()
    result.stdout.strip()
    client.unknown_operation()
""",
    )
    context = make_context(
        analyze(source),
        roles={"adapter": ("app/*.py",)},
        security_policy=default_project_configuration().policy.security,
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    catalog_findings = [item for item in result.findings if item.rule_id == RuleId("CAT001")]
    assert len(catalog_findings) == 1
    assert catalog_findings[0].evidence[0].value == "httpx.Client.unknown_operation"
    calls = context.model.module(ModuleId("app.probe")).calls
    constructor = next(
        call for call in calls if call.ref.written_name == "subprocess.CompletedProcess"
    )
    assert context.effect_of(constructor).state is EffectResolutionState.NO_EFFECTS


def test_real_requests_process_execution_and_pipe_io_remain_detected_in_async() -> None:
    source = make_source(
        "app/probe.py",
        """
import httpx
import subprocess

async def inspect(client: httpx.Client):
    response = client.get('https://example.invalid')
    response.read()
    response.json()
    result = subprocess.run(['unused'], capture_output=True, text=True)
    result.stdout.strip()
    process = subprocess.Popen(['unused'], stdout=subprocess.PIPE)
    process.stdout.close()
    process.wait()
""",
    )
    context = make_context(
        analyze(source),
        roles={"adapter": ("app/*.py",)},
        security_policy=default_project_configuration().policy.security,
        boundary_policy=BoundaryPolicy(logged_external_calls=(SymbolId("httpx"),)),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    blocking = [item for item in result.findings if item.rule_id == RuleId("ASYNC001")]
    assert len(blocking) == 6
    logged = [item for item in result.findings if item.rule_id == RuleId("LOG001")]
    assert {item.evidence[0].value for item in logged} == {"client.get", "response.read"}
    assert not [item for item in result.findings if item.rule_id == RuleId("CAT001")]


def test_requests_json_and_stream_operations_remain_blocking_in_async() -> None:
    source = make_source(
        "app/probe.py",
        """
import requests

async def inspect(client: requests.Session):
    response = client.get('https://example.invalid', stream=True)
    response.json()
    response.iter_content()
    response.iter_lines()
    response.close()
    response.raise_for_status()
    response.cookies.get('session')
""",
    )
    context = make_context(analyze(source), roles={"adapter": ("app/*.py",)})
    result = PolicyEngine(builtin_rule_registry()).run(context)
    blocking = [item for item in result.findings if item.rule_id == RuleId("ASYNC001")]
    assert len(blocking) == 5
    assert not [item for item in result.findings if item.rule_id == RuleId("CAT001")]


def test_async_client_lifecycle_is_distinct_from_requests_and_unclassified_methods() -> None:
    source = make_source(
        "app/client.py",
        """
import httpx

class Adapter:
    def __init__(self):
        self.client = httpx.AsyncClient()
    async def send(self, url):
        await self.client.__aenter__()
        await self.client.post(url)
        await self.client.put(url)
        await self.client.new_operation()
        await self.client.aclose()
        await self.client.__aexit__(None, None, None)
""",
    )
    context = make_context(
        analyze(source),
        roles={"adapter": ("app/*.py",)},
        security_policy=default_project_configuration().policy.security,
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    catalog = [item for item in result.findings if item.rule_id == RuleId("CAT001")]
    assert [item.evidence[0].value for item in catalog] == ["httpx.AsyncClient.new_operation"]
    logged = [item for item in result.findings if item.rule_id == RuleId("LOG001")]
    assert {item.evidence[0].value for item in logged} == {"self.client.post", "self.client.put"}
    calls = context.model.module(ModuleId("app.client")).calls
    assert sum(context.effect_of(c).state is EffectResolutionState.NO_EFFECTS for c in calls) == 3


def test_custom_transport_can_add_but_cannot_remove_a_direct_effect() -> None:
    symbol = "httpx.AsyncClient.aclose"
    external = {"symbol": symbol, "effects": ["external.call"]}
    catalog = load_catalog({"effects": [external]})
    assert catalog.entries[SymbolId(symbol)].effects == {Effect.EXTERNAL_CALL}
    with pytest.raises(PolicyConfigError, match="cannot override"):
        load_catalog({"effects": [external, {"symbol": symbol, "effects": []}]})
    with pytest.raises(PolicyConfigError, match="cannot override"):
        load_catalog({"effects": [{**external, "access": "approved_wrapper"}]})
