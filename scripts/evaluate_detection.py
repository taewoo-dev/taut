"""Evaluate a labeled snippet corpus or review precise calls in a multi-file project."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
import tomllib
from collections import Counter, defaultdict
from pathlib import Path, PureWindowsPath
from typing import Literal

import msgspec

from taut import __version__
from taut.check_runtime import prepare_check_runtime
from taut.check_service import CheckRequest, ResidentCheckSession, run_check_request
from taut.configuration.manifest import Role, Zone
from taut.domain.diagnostics import FindingDisposition
from taut.domain.evaluations import RuleLevel, RuleTarget
from taut.domain.facts import CallFact, ResolutionState
from taut.domain.ids import RuleId, SymbolId
from taut.domain.location import ConfigPath, ProjectPath
from taut.domain.snapshot import lexical_only
from taut.policy.rules import builtin_rule_registry


class Case(msgspec.Struct, frozen=True, forbid_unknown_fields=True):
    id: str
    rule: str
    source: str
    violation: bool
    reason: str


class Corpus(msgspec.Struct, frozen=True, forbid_unknown_fields=True):
    schema_version: int
    kind: Literal["synthetic", "reviewed_snippets"]
    reviewer: str
    cases: tuple[Case, ...]


class Site(msgspec.Struct, frozen=True, forbid_unknown_fields=True):
    id: str
    rule: str
    path: str
    line: int
    column: int
    role: str
    target: str
    violation: bool
    reason: str


class ProjectCorpus(msgspec.Struct, frozen=True, forbid_unknown_fields=True):
    schema_version: int
    kind: Literal["synthetic_project", "reviewed_project"]
    reviewer: str
    cases: tuple[Site, ...]
    files: dict[str, str] = msgspec.field(default_factory=dict[str, str])


type Dataset = Corpus | ProjectCorpus
type Row = dict[str, object]
type Location = tuple[str, int, int]


def _safe_path(value: str) -> None:
    if ProjectPath(value).value != value or PureWindowsPath(value).drive or ":" in value:
        raise ValueError("expected a normalized project-relative path")


def _validate(corpus: Dataset) -> None:
    version = 1 if isinstance(corpus, Corpus) else 2
    if corpus.schema_version != version or not corpus.reviewer.strip() or not corpus.cases:
        raise ValueError(f"a v{version} corpus requires a reviewer and at least one labeled case")
    if len({case.id for case in corpus.cases}) != len(corpus.cases):
        raise ValueError("case IDs must be unique")
    known = builtin_rule_registry().definitions
    labels: dict[str, set[bool]] = defaultdict(set)
    locations: set[tuple[str, str, int, int]] = set()
    for case in corpus.cases:
        if RuleId(case.rule) not in known or not case.id.strip() or not case.reason.strip():
            raise ValueError("every case requires a known rule, ID, and label reason")
        if isinstance(case, Case):
            if not case.source.strip():
                raise ValueError(f"empty snippet: {case.id}")
            continue
        _safe_path(case.path)
        Role(case.role)
        SymbolId(case.target)
        if not case.path.endswith((".py", ".pyi")) or min(case.line, case.column) < 1:
            raise ValueError(f"expected a Python path and one-based coordinates: {case.id}")
        key = case.rule, case.path, case.line, case.column
        if key in locations:
            raise ValueError(f"duplicate rule and location: {case.id}")
        if known[RuleId(case.rule)].target is not RuleTarget.CALL and case.rule not in {
            "BOUNDARY001",
            "LOG001",
            "TEST002",
        }:
            raise ValueError(f"unsupported call-site rule: {case.rule}")
        locations.add(key)
        labels[case.rule].add(case.violation)
    for rule, sides in labels.items():
        if len(sides) != 2:
            raise ValueError(f"{rule} requires both violations and explicit safe controls")


def _identity(case: Case | Site) -> str:
    if isinstance(case, Case):
        data = case.source.encode()
    else:
        data = msgspec.json.encode(msgspec.structs.replace(case, reason=""))
    return hashlib.sha256(data).hexdigest()


def verify_baseline(before: Dataset, current: Dataset) -> None:
    """Allow additions and editorial changes without replacing any measured case."""
    _validate(before)
    _validate(current)
    if before.kind != current.kind:
        raise ValueError("the corpus kind has changed")
    cases = {case.id: case for case in current.cases}
    for prior in before.cases:
        new = cases.get(prior.id)
        if new is None:
            raise ValueError(f"baseline case removed: {prior.id}")
        if (new.rule, new.violation, _identity(new)) != (
            prior.rule,
            prior.violation,
            _identity(prior),
        ):
            raise ValueError(f"baseline case changed: {prior.id}. Add a new case with its own ID")
    if (
        isinstance(before, ProjectCorpus)
        and isinstance(current, ProjectCorpus)
        and (
            bool(before.files) != bool(current.files)
            or not before.files.items() <= current.files.items()
        )
    ):
        raise ValueError("baseline project changed. Preserve previous source and policy files")


def _row(case: Case | Site, found: bool, gaps: list[str]) -> Row:
    return {
        "id": case.id,
        "rule": case.rule,
        "violation": case.violation,
        "observed": "violation" if found else "indeterminate" if gaps else "no_finding",
        "uncertain": bool(gaps),
        "gaps": sorted(set(gaps)),
        "reason": case.reason,
        "source_sha256" if isinstance(case, Case) else "label_sha256": _identity(case),
    }


def _snippets(corpus: Corpus, root: Path) -> list[Row]:
    rows: list[Row] = []
    (root / "app").mkdir()
    (root / "pyproject.toml").write_text(
        "[tool.taut]\nschema_version = 5\nstrict = false\n"
        '[tool.taut.roles]\nservice = ["app/*.py"]\n'
        '[tool.taut.allow]\nservice = ["service"]\n'
    )
    for case in corpus.cases:
        rule = RuleId(case.rule)
        (root / "app/service.py").write_text(case.source)
        result = run_check_request(CheckRequest(root))
        if result.report is None or result.issues:
            raise ValueError(f"analysis failed for case {case.id}. No quality score emitted")
        found = any(finding.rule_id == rule for finding in result.findings)
        coverage = result.report.coverage
        gaps = [i.reason.code for i in (*coverage.skipped, *coverage.gaps) if i.rule_id == rule]
        flagged = bool(gaps) or found
        if (
            dict(coverage.rule_levels).get(rule, RuleLevel.OFF) is RuleLevel.OFF
            or Zone("prod") not in builtin_rule_registry().definitions[rule].applies_to_zones
            or case.rule == "BOUNDARY001"
        ):
            gaps.append("rule_inactive")
        rows.append({**_row(case, found, gaps), "flagged": flagged})
    return rows


def _write_project(corpus: ProjectCorpus, root: Path) -> None:
    configs = {"pyproject.toml", "taut.toml"}.intersection(corpus.files)
    if len(configs) != 1:
        raise ValueError("an embedded project needs exactly one root policy file")
    for path, content in corpus.files.items():
        _safe_path(path)
        if path in configs:
            document = tomllib.loads(content)
            if "extend" in document.get("tool", {}).get("taut", {}):
                raise ValueError("embedded projects cannot inherit configuration")
        elif not path.endswith((".py", ".pyi")):
            raise ValueError("only Python sources and a root policy file can be embedded")
        destination = root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as stream:
            stream.write(content)


def _project(
    corpus: ProjectCorpus, root: Path, config_path: ConfigPath | None = None
) -> tuple[list[Row], Row]:
    runtime = prepare_check_runtime(root, config_path)
    with ResidentCheckSession(root) as session:
        result = session.check(CheckRequest(root, config_path, show_inactive=True), runtime=runtime)
        snapshot = session.last_snapshot
    report = result.report
    if snapshot is None or report is None or result.issues:
        raise ValueError("project analysis failed. No quality score emitted")
    config = runtime.config
    policy = config.policy
    classes = config.manifest.classify(snapshot)
    levels = dict(report.coverage.rule_levels)
    modules = {m.module.path.value: m for m in snapshot.modules.values()}
    wanted = {(s.path, s.line, s.column) for s in corpus.cases}
    calls: dict[Location, list[CallFact]] = defaultdict(list)
    async_functions: set[SymbolId] = set()
    functions: set[SymbolId] = set()
    class_symbols: set[SymbolId] = set()
    for path, facts in modules.items():
        functions.update(f.symbol_id for f in facts.functions)
        class_symbols.update(cls.symbol_id for cls in facts.classes)
        async_functions.update(f.symbol_id for f in facts.functions if f.is_async)
        for call in facts.calls:
            site = path, call.location.display_line, call.location.display_column
            if site in wanted:
                calls[site].append(call)
    positives: Counter[tuple[str, Location]] = Counter()
    ignored: set[tuple[str, Location]] = set()
    rules = {s.rule for s in corpus.cases}
    for diagnostic in report.diagnostics:
        loc = diagnostic.primary_location
        if diagnostic.rule_id.value in rules:
            key = diagnostic.rule_id.value, (loc.path.value, loc.display_line, loc.display_column)
            if diagnostic.disposition is FindingDisposition.ACTIVE:
                positives[key] += 1
            else:
                ignored.add(key)
    issues = (*report.coverage.skipped, *report.coverage.gaps)
    rows: list[Row] = []
    for label in corpus.cases:
        location = label.path, label.line, label.column
        rule_id = RuleId(label.rule)
        definition = runtime.registry.definitions.get(rule_id)
        module = modules.get(label.path)
        gaps: list[str] = []
        if not report.assurance.complete:
            gaps.append("assurance_incomplete")
        if definition is None or levels.get(rule_id, RuleLevel.OFF) is RuleLevel.OFF:
            gaps.append("rule_inactive")
        if module is None or not module.module.is_policy_target:
            gaps.append("source_out_of_scope")
        else:
            assignment = classes.get(module.module.id)
            if assignment.role != Role(label.role):
                gaps.append("role_mismatch")
            if definition and assignment.zone not in policy.rule_zones.get(
                rule_id, definition.applies_to_zones
            ):
                gaps.append("zone_inactive")
            if label.rule == "BOUNDARY001" and not any(
                assignment.role in b.roles and b.forbidden_calls for b in policy.import_boundaries
            ):
                gaps.append("no_call_boundary")
            if label.rule == "TEST002" and assignment.role in policy.code.test_http_fixture_roles:
                gaps.append("exempt_role")
        flagged = False
        candidates = calls.get(location, [])
        if len(candidates) != 1:
            gaps.append("call_missing_or_ambiguous")
        else:
            call = candidates[0]
            if call.ref.state is not ResolutionState.RESOLVED:
                gaps.append("target_unresolved")
            elif call.ref.symbol != SymbolId(label.target):
                gaps.append("target_mismatch")
            elif lexical_only(call, functions, class_symbols):
                gaps.append("lexical_binding_only")
            if label.rule == "ASYNC001" and call.enclosing_symbol not in async_functions:
                gaps.append("not_async")
            reported_gaps = [
                issue.reason.code
                for issue in issues
                if issue.rule_id == rule_id
                and issue.target.module_id in (None, call.module_id)
                and issue.target.fact_id in (None, call.id)
                and (not issue.reason.call_ids or call.id in issue.reason.call_ids)
            ]
            flagged = bool(reported_gaps)
            gaps.extend(reported_gaps)
        if (label.rule, location) in ignored:
            gaps.append("suppressed")
        count = positives.pop((label.rule, location), 0)
        if count > 1:
            gaps.append("duplicate_diagnostics")
        # No credit for hitting an unrelated call at a stale label's coordinates.
        found = count > 0 and (not label.violation or not gaps)
        row = _row(label, found, gaps)
        row.update(
            path=label.path,
            line=label.line,
            column=label.column,
            role=label.role,
            target=label.target,
            findings=count,
            flagged=found or flagged,
        )
        rows.append(row)
    return rows, {
        "snapshot_id": snapshot.id.value,
        "strict": config.strict,
        "assurance_complete": report.assurance.complete,
        "policy_digest": config.digest(),
        "decision_digest": report.run.decision_digest,
        "unlabeled_findings": dict(
            Counter(rule for (rule, _), count in positives.items() for _ in range(count))
        ),
    }


def _metrics(rows: list[Row]) -> Row:
    tp = fp = fn = tn = uncertain_positive = uncertain_negative = flagged = 0
    for row in rows:
        found = row["observed"] == "violation"
        uncertain = row["observed"] == "indeterminate"
        if row["violation"]:
            flagged += int(bool(row["flagged"]))
            tp += int(found)
            fn += int(not found)
            uncertain_positive += int(uncertain)
        else:
            fp += int(found)
            tn += int(not found and not uncertain)
            uncertain_negative += int(uncertain)
    return {
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "indeterminate_positive": uncertain_positive,
        "indeterminate_negative": uncertain_negative,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "positive_flag_rate": flagged / (tp + fn) if tp + fn else None,
    }


def evaluate(corpus: Dataset, project: Path | None = None, config: Path | None = None) -> Row:
    _validate(corpus)
    details: Row = {}
    if config is not None and (project is None or not config.is_absolute()):
        raise ValueError("--config requires --project and an absolute policy path")
    if project is not None:
        if not isinstance(corpus, ProjectCorpus) or corpus.files or not project.is_dir():
            raise ValueError("--project requires a directory and a v2 manifest without files")
        rows, details = _project(
            corpus, project.resolve(), ConfigPath(str(config)) if config else None
        )
    else:
        with tempfile.TemporaryDirectory(prefix="taut-detection-") as directory:
            root = Path(directory)
            if isinstance(corpus, Corpus):
                rows = _snippets(corpus, root)
            else:
                _write_project(corpus, root)
                rows, details = _project(corpus, root)
    groups: dict[str, list[Row]] = defaultdict(list)
    for row in rows:
        groups[str(row["rule"])].append(row)
    by_rule: dict[str, Row] = {}
    for rule, group in sorted(groups.items()):
        gaps = sum(bool(row["uncertain"]) for row in group)
        safe = [row for row in group if not row["violation"]]
        by_rule[rule] = {
            **_metrics(group),
            "count": len(group),
            "uncertainty_rate": gaps / len(group),
            "safe_control_pass_rate": sum(_correct(r) for r in safe) / len(safe) if safe else None,
        }
    return {
        "schema_version": corpus.schema_version,
        "engine_version": __version__,
        "kind": corpus.kind,
        "reviewer": corpus.reviewer,
        "scope": "rule detection on snippets, not project assurance"
        if isinstance(corpus, Corpus)
        else "labeled call sites only",
        "cases": rows,
        "metrics": _metrics(rows),
        "by_rule": by_rule,
        **details,
    }


def _load(path: Path) -> Dataset:
    data = path.read_bytes()
    header = msgspec.json.decode(data, type=dict[str, object])
    if header.get("schema_version") == 2:
        return msgspec.json.decode(data, type=ProjectCorpus)
    return msgspec.json.decode(data, type=Corpus)


def _correct(row: Row) -> bool:
    return not row["uncertain"] and row["observed"] == (
        "violation" if row["violation"] else "no_finding"
    )


def _regressions(baseline: Path, result: Row, rows: list[Row]) -> list[str]:
    old = msgspec.json.decode(baseline.read_bytes(), type=Row)
    if old["kind"] != result["kind"] or old["schema_version"] != result["schema_version"]:
        raise ValueError("baseline report is from a different corpus kind")
    prior = msgspec.convert(old["cases"], type=list[Row])
    current = {row["id"]: row for row in rows}
    keys = ("rule", "violation", "source_sha256", "label_sha256")
    if not prior or len({r["id"] for r in prior}) != len(prior):
        raise ValueError("baseline report requires unique labeled cases")
    regressions: list[str] = []
    for row in prior:
        if row["observed"] not in ("violation", "no_finding", "indeterminate") or not isinstance(
            row["uncertain"], bool
        ):
            raise ValueError("invalid baseline observation")
        case = current.get(row["id"])
        if not case or any(row.get(k) != case.get(k) for k in keys):
            raise ValueError(f"baseline label removed or changed: {row['id']}")
        if _correct(row) and not _correct(case):
            regressions.append(str(row["id"]))
    return sorted(regressions)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--project", type=Path, help="Analyze a local project using its policy")
    parser.add_argument("--config", type=Path, help="Absolute external policy for --project")
    parser.add_argument("--baseline", type=Path, help="Require every prior labeled case unchanged")
    parser.add_argument(
        "--baseline-report", type=Path, help="Reject previously correct case regressions"
    )
    parser.add_argument(
        "--require-clean", action="store_true", help="Fail on any miss, false alarm or uncertainty"
    )
    arguments = parser.parse_args()
    try:
        corpus = _load(Path(arguments.corpus))
        if arguments.baseline:
            verify_baseline(_load(Path(arguments.baseline)), corpus)
        result = evaluate(corpus, arguments.project, arguments.config)
        rows = msgspec.convert(result["cases"], type=list[Row])
        regressions = (
            _regressions(Path(arguments.baseline_report), result, rows)
            if arguments.baseline_report
            else []
        )
        result["regressions"] = regressions
    except (OSError, ValueError, KeyError, TypeError, msgspec.DecodeError) as error:
        parser.exit(2, f"Invalid detection corpus: {error}\n")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    if regressions or (arguments.require_clean and not all(_correct(row) for row in rows)):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
