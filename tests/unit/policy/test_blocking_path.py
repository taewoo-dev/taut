"""A possible path explains a blocking call without changing its identity."""

from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.catalog import AccessPath, CatalogEntry, Effect
from taut.configuration.effective_policy import PolicyApproval
from taut.domain.diagnostics import FindingDisposition
from taut.domain.evaluations import RuleVerdict
from taut.domain.findings import EvidenceItem, Finding, make_fingerprint
from taut.domain.frozen import FrozenMap
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.finding_processing.finding_processor import FindingProcessor
from taut.policy.context import PolicyContext
from taut.policy.engine import PolicyEngine
from taut.policy.rules import builtin_rule_registry

_RULE = RuleId("ASYNC001")


def _context(
    source: str,
    *,
    catalog: tuple[CatalogEntry, ...] = (),
    approvals: tuple[PolicyApproval, ...] = (),
) -> PolicyContext:
    return make_context(
        analyze(make_source("app/api.py", source)),
        roles={"service": ("app/**",)},
        extra_catalog_entries=catalog,
        approvals=approvals,
    )


def _blocking(context: PolicyContext) -> Finding:
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    (finding,) = [item for item in result.findings if item.rule_id == _RULE]
    assert finding.fingerprint == make_fingerprint(
        rule_id=_RULE,
        rule_version=finding.rule_version,
        module_id=finding.module_id,
        enclosing_symbol=finding.enclosing_symbol,
        normalized_subject=f"{finding.arguments['call']}:{finding.subject}",
        evidence_key="effect=io.blocking",
    )
    return finding


def test_direct_call_keeps_original_site_and_evidence() -> None:
    finding = _blocking(_context("import time\nasync def run(): time.sleep(0)"))
    assert finding.message_key == "async.blocking_call"
    assert finding.evidence == (EvidenceItem("effect", "io.blocking"),)
    assert not finding.related_locations


def test_shortest_path_wins_with_source_order_breaking_ties_even_in_cycles() -> None:
    context = _context("""import time
def first():
    root()
    time.sleep(1)
def second(): open('file')
def long(): second()
def root():
    long()
    first()
    second()
async def run(): root()
""")
    finding = _blocking(context)
    assert finding.evidence[-1] == EvidenceItem(
        "call_chain", ("app.api.root", "app.api.first", "time.sleep")
    )
    assert [site.location.display_line for site in finding.related_locations] == [9, 4]


def test_forwarded_callback_explains_only_the_executed_argument() -> None:
    context = _context("""import time
def invoke(unused, fn):
    fn(1)
def route(callback):
    invoke(open, callback)
async def run(): route(time.sleep)
""")
    finding = _blocking(context)
    assert finding.evidence[-1] == EvidenceItem(
        "call_chain", ("app.api.route", "app.api.invoke", "time.sleep")
    )
    assert [site.location.display_line for site in finding.related_locations] == [5, 3]


def test_approved_operation_is_not_used_as_a_shorter_explanation() -> None:
    approved = CatalogEntry(
        SymbolId("vendor.offload"), frozenset({Effect.IO_BLOCKING}), AccessPath.APPROVED_WRAPPER
    )
    context = _context(
        """import time
import vendor
def wait(): time.sleep(1)
def wrapper():
    vendor.offload()
    wait()
async def run():
    vendor.offload()
    wrapper()
""",
        catalog=(approved,),
    )
    finding = _blocking(context)
    assert finding.evidence[-1] == EvidenceItem(
        "call_chain", ("app.api.wrapper", "app.api.wait", "time.sleep")
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    (direct,) = [
        item
        for item in result.evaluations
        if item.rule_id == _RULE
        and item.target.fact_id
        and context.model.call(item.target.fact_id).location.display_line == 8
    ]
    assert direct.verdict is RuleVerdict.PASS


@pytest.mark.parametrize(
    ("target", "expected"),
    [("time.sleep", FindingDisposition.ACTIVE), ("app.api.wrapper", FindingDisposition.IGNORED)],
)
def test_paths_are_explanations_not_new_suppression_targets(
    target: str, expected: FindingDisposition
) -> None:
    approval = PolicyApproval(_RULE, SymbolId("app.api.run"), "Reviewed", target=target)
    context = _context(
        "import time\ndef wrapper(): time.sleep(0)\nasync def run(): wrapper()",
        approvals=(approval,),
    )
    result = FindingProcessor().process(
        findings=(_blocking(context),),
        policy=context.policy,
        help_by_rule=FrozenMap(),
        ignores=(),
        classifications=context.classification,
    )
    assert result.diagnostics[0].disposition is expected


def test_search_limit_keeps_the_failure_without_claiming_a_partial_path() -> None:
    helpers = "".join(f"def f{i}(): f{i + 1}()\n" for i in range(30))
    context = _context(helpers + "def f30(): open('file')\nasync def run(): f0()")
    finding = _blocking(context)
    assert finding.message_key == "async.possible_blocking_io"
    assert finding.module_id == ModuleId("app.api")
    assert finding.related_locations == ()
    assert finding.evidence == (EvidenceItem("effect", "io.blocking"),)
