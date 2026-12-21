"""Keep lightweight, comparable observations from one complete Taut run."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from taut.check_runtime import CheckRuntime
from taut.check_service import CheckRequest, ResidentCheckSession, discover_check_sources
from taut.domain.diagnostics import Diagnostic, FindingDisposition
from taut.domain.evaluations import RuleLevel
from taut.domain.reports import CallRisk, RunReport
from taut.review.evidence import CallTarget, Evidence, Owner, collect_evidence


@dataclass(frozen=True)
class RunSummary:
    snapshot_id: str
    policy_digest: str
    decision_digest: str
    exit_code: int
    analyzed: int
    discovered: int
    diagnostics: int
    enforced: int
    indeterminate: int
    call_risks_by_rule: dict[str, int]
    total_calls: int
    unresolved_calls: int
    lexical_only_calls: int
    assurance_complete: bool
    issues: dict[str, int]
    examples: list[str]
    approvals: int
    inline_ignores: int


@dataclass(frozen=True)
class Point:
    diagnostic: Diagnostic
    symbol: str
    call: CallTarget | None = None

    @property
    def owner(self) -> Owner:
        return self.diagnostic.primary_location.path.value, self.symbol

    @property
    def active(self) -> bool:
        return self.diagnostic.disposition is FindingDisposition.ACTIVE

    @property
    def enforced(self) -> bool:
        return self.active and self.diagnostic.level is RuleLevel.ENFORCED


@dataclass(frozen=True)
class Measurement:
    summary: RunSummary
    points: tuple[Point, ...]
    sources: dict[str, str]
    inventory: frozenset[str]
    edges: Counter[tuple[str, str]]
    imports: dict[str, frozenset[str]]
    roles: dict[str, str]
    zones: dict[str, str]
    evidence: Evidence
    call_risks: tuple[CallRisk, ...]


def _issues(report: RunReport) -> tuple[dict[str, int], list[str]]:
    counts: Counter[str] = Counter()
    examples: list[str] = []

    def add(code: str, message: str) -> None:
        if code not in counts:
            examples.append(f"{code} — {message}")
        counts[code] += 1

    for error in report.engine_issues:
        add(error.code, error.message)
    for issue in report.assurance.issues:
        add(issue.code, f"{issue.subject} — {issue.remediation}")
    for gap in (*report.coverage.skipped, *report.coverage.gaps):
        add(f"{gap.rule_id}/{gap.reason.code}", gap.reason.message)
    return dict(sorted(counts.items())), examples


def measure(runtime: CheckRuntime) -> Measurement:
    observed = discover_check_sources(runtime)
    request = CheckRequest(runtime.project_root, runtime.requested_config_path)
    with ResidentCheckSession(runtime.project_root) as session:
        result = session.check(request, runtime=runtime, sources=observed)
        snapshot = session.last_snapshot
        if snapshot is None:
            raise ValueError("review requires an analysis snapshot")
        evidence = collect_evidence(snapshot, result.findings)
        classifications = runtime.config.manifest.classify(snapshot)
    report = result.report
    if report is None or result.imports is None:
        raise ValueError("review requires a complete local analysis")
    owners = {
        finding.fingerprint: finding.enclosing_symbol.value
        for finding in result.findings
        if finding.enclosing_symbol is not None
    }
    points = tuple(
        Point(d, owners.get(d.fingerprint, ""), evidence.targets.get(d.fingerprint))
        for d in report.diagnostics
    )
    issues, examples = _issues(report)
    summary = RunSummary(
        snapshot_id=report.run.snapshot_id.value,
        policy_digest=runtime.config.digest(),
        decision_digest=report.run.decision_digest,
        exit_code=result.exit_code,
        analyzed=report.assurance.analyzed_python_files,
        discovered=report.assurance.discovered_python_files,
        diagnostics=sum(point.active for point in points),
        enforced=sum(point.enforced for point in points),
        indeterminate=report.coverage.indeterminate,
        call_risks_by_rule=dict(
            sorted(Counter(risk.rule_id for risk in report.coverage.call_risks).items())
        ),
        total_calls=report.analysis_coverage.calls.total,
        lexical_only_calls=report.analysis_coverage.lexical_only_calls,
        unresolved_calls=report.analysis_coverage.calls.total
        - report.analysis_coverage.calls.resolved,
        assurance_complete=report.assurance.complete,
        issues=issues,
        examples=examples,
        approvals=len(report.approval_audit.used),
        inline_ignores=len(report.ignore_audit.used),
    )
    paths = {s.module_id: s.path.value for s in observed.discovery.sources}
    roles: dict[str, str] = {}
    zones: dict[str, str] = {}
    for module, path in paths.items():
        matched = classifications.get(module)
        roles[path] = matched.role.value if matched.role else "(unclassified)"
        zones[path] = matched.zone.value
    # Count actual internal module dependencies, including allowed ones. An edge
    # exists once per importing/imported module pair, regardless of call volume.
    edges = Counter(
        (roles[paths[source]], roles[paths[target]])
        for source, targets in result.imports.items()
        for target in targets
    )
    return Measurement(
        summary,
        points,
        {s.path.value: s.content for s in observed.discovery.sources},
        frozenset(observed.inventory),
        edges,
        {
            paths[source]: frozenset(paths[t] for t in targets if source != t)
            for source, targets in result.imports.items()
        },
        roles,
        zones,
        evidence,
        report.coverage.call_risks,
    )
