from __future__ import annotations

import unicodedata
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import TYPE_CHECKING

from taut.domain.diagnostics import Diagnostic, FindingDisposition
from taut.domain.evaluations import RuleLevel
from taut.domain.location import ConfigLocation, SourceRange

if TYPE_CHECKING:
    from taut.domain.reports import RunReport

_RED = "\033[31m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_DIM = "\033[2m"
_RESET = "\033[0m"
DEFAULT_TEXT_WIDTH = 120
MINIMUM_TEXT_WIDTH = 60
SUMMARY_THRESHOLD = 12


def rule_totals(sites: Iterable[tuple[str, str, int]]) -> list[str]:
    """Count individual findings and distinct files before any display limit."""
    counts: Counter[str] = Counter()
    paths: dict[str, set[str]] = defaultdict(set)
    for rule, path, count in sites:
        counts[rule] += count
        paths[rule].add(path)
    return [
        f"{rule} — {counts[rule]:,} finding{'s' if counts[rule] != 1 else ''} "
        f"in {len(paths[rule]):,} file{'s' if len(paths[rule]) != 1 else ''}"
        for rule in sorted(counts, key=lambda name: (-counts[name], name))
    ]


def render_text(
    report: RunReport,
    *,
    show_inactive: bool = False,
    verbose: bool = False,
    color: bool = False,
    width: int = DEFAULT_TEXT_WIDTH,
) -> str:
    width = max(width, MINIMUM_TEXT_WIDTH)
    lines = _diagnostic_lines(
        report, show_inactive=show_inactive, verbose=verbose, color=color, width=width
    )
    lines.extend(_analysis_issues(report, verbose=verbose, color=color, width=width))
    lines.extend(_coverage_issues(report, color=color, width=width))
    lines.extend(_summary_lines(report, color=color, width=width))
    if verbose:
        lines.extend(_verbose_lines(report, width))
    return "\n".join(lines)


def _diagnostic_lines(
    report: RunReport, *, show_inactive: bool, verbose: bool, color: bool, width: int
) -> list[str]:
    lines: list[str] = []
    for diagnostic in report.diagnostics:
        if not show_inactive and diagnostic.disposition is not FindingDisposition.ACTIVE:
            continue
        location = diagnostic.primary_location
        label, label_color = _diagnostic_label(diagnostic)
        lines.extend(
            _render_issue(
                prefix=(
                    f"{location.path.value}:{location.display_line}:{location.display_column}: "
                ),
                label=label,
                label_color=label_color,
                message=diagnostic.message,
                code=diagnostic.rule_id.value,
                color=color,
                width=width,
            )
        )
        if verbose:
            for related in diagnostic.related_locations:
                item = related.location
                lines.extend(
                    _wrap(
                        f"  Related: {item.path.value}:{item.display_line}:"
                        f"{item.display_column}: {related.message}",
                        width,
                    )
                )
            if diagnostic.help:
                lines.extend(_wrap(f"  Help: {diagnostic.help}", width))
    return lines


def _analysis_issues(report: RunReport, *, verbose: bool, color: bool, width: int) -> list[str]:
    lines: list[str] = []
    for issue in report.engine_issues:
        lines.extend(
            _render_issue(
                prefix=_issue_location(issue.location),
                label="error",
                label_color=_RED,
                message=issue.message,
                code=f"engine:{issue.code}",
                color=color,
                width=width,
            )
        )
        if verbose and issue.cause:
            lines.extend(_wrap(f"  Cause: {issue.cause}", width))
    for assurance_issue in report.assurance.issues:
        lines.extend(
            _render_issue(
                prefix="",
                label="error",
                label_color=_RED,
                message=f"{assurance_issue.message} ({assurance_issue.subject})",
                code=f"assurance:{assurance_issue.code}",
                color=color,
                width=width,
            )
        )
        if verbose:
            lines.extend(_wrap(f"  Help: {assurance_issue.remediation}", width))
    return lines


def _coverage_issues(report: RunReport, *, color: bool, width: int) -> list[str]:
    lines: list[str] = []
    for skipped in report.coverage.skipped:
        target = skipped.target
        subject = target.module_id or target.symbol_id or target.fact_id or "project"
        label = "error" if skipped.required_level is RuleLevel.ENFORCED else "warning"
        label_color = _RED if skipped.required_level is RuleLevel.ENFORCED else _YELLOW
        lines.extend(
            _render_issue(
                prefix="",
                label=label,
                label_color=label_color,
                message=f"Indeterminate: {skipped.reason.message} ({subject})",
                code=skipped.rule_id.value,
                color=color,
                width=width,
            )
        )
    for gap in report.coverage.gaps:
        target = gap.target
        subject = target.module_id.value if target.module_id is not None else target.kind.value
        label = "error" if gap.required_level is RuleLevel.ENFORCED else "warning"
        label_color = _RED if gap.required_level is RuleLevel.ENFORCED else _YELLOW
        lines.extend(
            _render_issue(
                prefix="",
                label=label,
                label_color=label_color,
                message=f"Coverage gap: {gap.reason.message} ({subject})",
                code=gap.rule_id.value,
                color=color,
                width=width,
            )
        )
    return lines


def _summary_lines(report: RunReport, *, color: bool, width: int) -> list[str]:
    lines: list[str] = []
    active = tuple(
        item for item in report.diagnostics if item.disposition is FindingDisposition.ACTIVE
    )
    errors = sum(item.level is RuleLevel.ENFORCED for item in active)
    warnings = sum(item.level is RuleLevel.ADVISORY for item in active)
    check_issues = (
        len(report.engine_issues) + len(report.assurance.issues) + len(report.coverage.gaps)
    )
    summary = _summary(errors, warnings, check_issues, report.coverage.indeterminate)
    summary_color = _RED if report.exit_decision.code else _YELLOW if warnings else _GREEN
    if len(active) > SUMMARY_THRESHOLD:
        lines.extend(
            rule_totals((d.rule_id.value, d.primary_location.path.value, 1) for d in active)
        )
    lines.append(_paint(summary, summary_color, color))

    if report.coverage.call_risks:
        lines.append(
            f"Call sites for review: {len(report.coverage.call_risks)} rule/site pairs. "
            "Use --verbose for locations."
        )
    calls = report.analysis_coverage.calls
    uncertain_calls = calls.total - calls.resolved
    if uncertain_calls:
        lines.extend(
            _wrap(
                f"Coverage: {uncertain_calls} unresolved call targets; use --verbose for details",
                width,
            )
        )
    return lines


def _verbose_lines(report: RunReport, width: int) -> list[str]:
    lines: list[str] = []
    coverage = report.coverage
    for risk in coverage.call_risks[:SUMMARY_THRESHOLD]:
        targets = f" Candidates include {', '.join(risk.candidates)}." if risk.candidates else ""
        message = (
            "Verify the receiver type before assuming a transaction"
            if risk.evidence == "operation"
            else f"Review {risk.reason}"
        )
        lines.extend(
            _wrap(
                f"{risk.path}:{risk.line}:{risk.column} {risk.rule_id} {risk.call} "
                f"({risk.state}) — {message}.{targets}",
                width,
            )
        )
    if len(coverage.call_risks) > SUMMARY_THRESHOLD:
        lines.append(f"{len(coverage.call_risks) - SUMMARY_THRESHOLD} more in --format json")
    if report.analysis_coverage.lexical_only_calls:
        lines.extend(
            _wrap(
                f"Of the resolved calls, {report.analysis_coverage.lexical_only_calls} "
                "identify only a local binding. Their callable types remain unverified.",
                width,
            )
        )
    advisory = [rule.value for rule, level in coverage.rule_levels if level is RuleLevel.ADVISORY]
    if advisory:
        lines.extend(_wrap("Advisory rules (findings do not block): " + ", ".join(advisory), width))
    lines.extend(
        _wrap(
            "Scope: supported semantics and configured policy. This does not prove runtime safety.",
            width,
        )
    )
    lines.append(
        "Decisions: "
        f"passed {coverage.passed}, failed {coverage.failed}, "
        f"not applicable {coverage.not_applicable}, "
        f"indeterminate {coverage.indeterminate}"
    )
    lines.append(
        f"ignore: used {len(report.ignore_audit.used)}, unused {len(report.ignore_audit.unused)}"
    )
    lines.append(
        "approval: "
        f"used {len(report.approval_audit.used)}, unused {len(report.approval_audit.unused)}"
    )
    lines.append(
        "assurance: "
        f"analyzed {report.assurance.analyzed_python_files}/"
        f"discovered {report.assurance.discovered_python_files}, "
        f"excluded {report.assurance.excluded_python_files}, "
        f"issues {len(report.assurance.issues)}"
    )
    lines.append(f"Decision digest: {report.run.decision_digest}")
    reason = f" ({', '.join(report.exit_decision.reasons)})" if report.exit_decision.reasons else ""
    lines.append(f"Exit code: {report.exit_decision.code}{reason}")
    return lines


def _diagnostic_label(diagnostic: Diagnostic) -> tuple[str, str]:
    if diagnostic.disposition is FindingDisposition.IGNORED:
        return "ignored", _DIM
    if diagnostic.level is RuleLevel.ENFORCED:
        return "error", _RED
    return "warning", _YELLOW


def _summary(errors: int, warnings: int, engine_issues: int, indeterminate: int) -> str:
    if not any((errors, warnings, engine_issues, indeterminate)):
        return "Check complete: no policy violations within supported scope"
    parts = [
        f"{errors:,} error{'s' if errors != 1 else ''}",
        f"{warnings:,} warning{'s' if warnings != 1 else ''}",
    ]
    if engine_issues:
        parts.append(f"{engine_issues:,} engine issue{'s' if engine_issues != 1 else ''}")
    if indeterminate:
        parts.append(f"{indeterminate:,} indeterminate")
    return f"Check complete: {', '.join(parts)}"


def _paint(value: str, style: str, enabled: bool) -> str:
    if not enabled:
        return value
    return f"{style}{value}{_RESET}"


def _render_issue(
    *,
    prefix: str,
    label: str,
    label_color: str,
    message: str,
    code: str,
    color: bool,
    width: int,
) -> tuple[str, ...]:
    label_token = f"{label}:"
    code_token = f"[{code}]"
    rendered = list(_wrap(f"{prefix}{label_token} {code_token} {message}", width))
    for index, line in enumerate(rendered):
        if label_token not in line:
            continue
        rendered[index] = line.replace(
            label_token,
            _paint(label_token, label_color, color),
            1,
        )
        break
    for index, line in enumerate(rendered):
        if code_token not in rendered[index]:
            continue
        rendered[index] = line.replace(
            code_token,
            _paint(code_token, _CYAN, color),
            1,
        )
        break
    return tuple(rendered)


def _wrap(value: str, width: int) -> tuple[str, ...]:
    stripped = value.strip()
    if not stripped:
        return ("",)
    initial_indent = value[: len(value) - len(value.lstrip())]
    words = stripped.split()
    current = f"{initial_indent}{words[0]}"
    lines: list[str] = []
    for word in words[1:]:
        candidate = f"{current} {word}"
        if _display_width(candidate) <= width:
            current = candidate
            continue
        lines.append(current)
        current = f"    {word}"
    lines.append(current)
    return tuple(lines)


def _display_width(value: str) -> int:
    width = 0
    for character in value:
        if unicodedata.combining(character):
            continue
        width += 2 if unicodedata.east_asian_width(character) in {"F", "W"} else 1
    return width


def _issue_location(location: SourceRange | ConfigLocation | None) -> str:
    if isinstance(location, SourceRange):
        return f"{location.path.value}:{location.display_line}:{location.display_column}: "
    if isinstance(location, ConfigLocation):
        line = f":{location.line + 1}" if location.line is not None else ""
        return f"{location.path.value}{line}: "
    return ""
