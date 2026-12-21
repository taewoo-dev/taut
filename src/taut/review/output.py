"""A bounded PR summary. The JSON report retains every location."""

from __future__ import annotations

from dataclasses import dataclass

from taut.reporting.text import SUMMARY_THRESHOLD, rule_totals
from taut.review.compare import MemberReview
from taut.review.diagnostics import Group
from taut.review.growth import GrowthPolicy
from taut.review.measurement import RunSummary


@dataclass(frozen=True)
class Review:
    schema_version: int
    engine_version: str
    kind: str
    base: str
    head: str
    fixed_config: bool
    fail_on: str
    fail_on_weakening: bool
    growth_policy: GrowthPolicy
    members: list[MemberReview]
    removed_members: list[str]
    new_unowned: list[str]
    exit_code: int


def _summary(run: RunSummary) -> str:
    return (
        f"{run.analyzed}/{run.discovered} files, {run.enforced} enforced, "
        f"{run.indeterminate} indeterminate, {run.unresolved_calls} unresolved calls, "
        f"{run.lexical_only_calls} local bindings only, "
        f"exit {run.exit_code}, policy {run.policy_digest[:12]}, snapshot {run.snapshot_id[:12]}"
    )


def _group(group: Group) -> str:
    first = group.locations[0]
    owner = f" in {group.symbol}" if group.symbol else ""
    count = len(group.locations)
    repeats = f" (+{count - 1} related)" if count > 1 else ""
    return (
        f"{group.rule} [{group.level}] {group.path}:{first.line}{owner}{repeats} "
        f"— {first.message} {group.help}"
    ).rstrip()


def _section(title: str, rows: list[str]) -> list[str]:
    if not rows:
        return []
    if len(rows) > SUMMARY_THRESHOLD:
        remaining = len(rows) - SUMMARY_THRESHOLD
        rows = [*rows[:SUMMARY_THRESHOLD], f"{remaining} more entries in --format json"]
    return [title, *rows]


def _groups(title: str, groups: list[Group]) -> list[str]:
    total = sum(len(group.locations) for group in groups)
    rows = _section(f"{title} ({total})", [_group(group) for group in groups])
    if total > SUMMARY_THRESHOLD:
        counts = rule_totals((g.rule, g.path, len(g.locations)) for g in groups)
        rows[1:1] = _section("Totals by rule", counts)
    return rows


def _member_rows(member: MemberReview, *, include_existing: bool) -> list[str]:
    rows = [f"Project {member.member}"]
    if member.base:
        rows.append(f"Base — {_summary(member.base)}")
        if member.base.exit_code == 2:
            rows.extend(_section("Base analysis issues", member.base.examples))
    rows.append(f"Head — {_summary(member.head)}")
    rows.extend(member.reasons)
    rows.extend(_section("Head analysis issues", member.head.examples))
    rows.extend(
        _section(
            "New calls to verify",
            [
                f"{risk.path}:{risk.line}:{risk.column} {risk.rule_id} {risk.call} ({risk.reason})"
                for risk in member.new_call_risks
            ],
        )
    )
    scope = member.scope
    rows.append(
        f"Files added {len(scope.added)}, deleted {len(scope.deleted)}, "
        f"lost from scope {len(scope.lost)}, reassigned {len(scope.reassigned)}"
    )
    rows.extend(
        _section(
            "Lost coverage",
            [
                f"{path} -> {scope.moved_outside[path]}" if path in scope.moved_outside else path
                for path in scope.lost
            ],
        )
    )
    rows.extend(
        _section("New files outside analysis (including exclusions)", scope.new_outside_scope)
    )
    rows.extend(_section("Role changes", scope.reassigned))
    rows.extend(_groups("New active findings", member.introduced))
    if include_existing:
        rows.extend(_groups("Existing active findings", member.existing))
    rows.extend(_groups("New suppressions", member.newly_ignored))
    if member.head_with_base_policy:
        controlled = member.head_with_base_policy
        rows.append(f"Head under base policy — {_summary(controlled)}")
        if controlled.exit_code == 2:
            rows.append("The base policy could not fully assess the new tree. Compare with care.")
            rows.extend(_section("Comparison issues", controlled.examples))
        rows.extend(
            _section(
                "Policy changes",
                [
                    f"{c['field']} [{'mixed' if 'weakening' in c else c['impact']}] "
                    f"{c['before']} -> {c['after']}"
                    for c in member.policy_changes
                ],
            )
        )
        rows.extend(_groups("Hidden or downgraded by policy", member.policy_hidden))
        rows.extend(_groups("Activated by policy", member.policy_added))
    rows.extend(
        _groups("Unverified removals — new opaque calls in the same scope", member.unverified)
    )
    rows.extend(_groups("Removed, moved or reclassified code", member.retired))
    rows.extend(_groups("Removed by source changes", member.resolved))
    rows.extend(
        _section(
            "Call resolution lost",
            [
                f"{loss.path}:{loss.example_line} {loss.symbol} — {loss.call} ({loss.count})"
                for loss in member.resolution_losses
            ],
        )
    )
    rows.extend(
        _section(
            "Internal module fan-out growth",
            [
                f"{item.path} — {item.before} -> {item.after}, added {', '.join(item.added)}"
                for item in sorted(member.fan_out_growth, key=lambda change: -change.after)
            ],
        )
    )
    rows.extend(
        _section(
            "Function growth",
            [
                f"{c['path']}:{c['line']} {c['qualified_name']} "
                f"— lines {c['previous_lines']} -> {c['lines']}, "
                f"branches {c['previous_branches']} -> {c['branches']}"
                for c in member.complexity
            ],
        )
    )
    rows.extend(
        _section(
            "Internal module dependencies by role",
            [f"{d.source} -> {d.target}  {d.before} -> {d.after}" for d in member.dependencies],
        )
    )
    return rows


def _safe(value: str) -> str:
    return "".join(c if c.isprintable() else " " for c in value)[:800]


def _markdown(value: str) -> str:
    # A line break or backtick in a diagnostic must not end the code span.
    return "` " + _safe(value).replace("`", "'") + " `"


def _graph(member: MemberReview) -> list[str]:
    # Role names are validated identifiers. Use generated node IDs so even
    # roles named "end" or "graph" cannot be parsed as Mermaid keywords.
    if not member.dependencies:
        return []
    labels: dict[str, int] = {}
    lines = ["", "#### Changed dependencies between roles", "", "```mermaid", "flowchart LR"]
    for edge in member.dependencies[:12]:
        left = labels.setdefault(edge.source, len(labels))
        right = labels.setdefault(edge.target, len(labels))
        lines.append(
            f'  r{left}["{edge.source}"] -->|"{edge.before} → {edge.after}"| '
            f'r{right}["{edge.target}"]'
        )
    return [*lines, "```"]


def _policy_messages(policy: GrowthPolicy) -> list[str]:
    lines: list[str] = []
    if policy.fail_on_complexity:
        lines.append("Function growth limits enforced.")
    if policy.fail_on_resolution_loss:
        lines.append("Call resolution loss blocks review.")
    if policy.fail_on_new_call_risks:
        lines.append("New call risks block review.")
    if policy.max_fan_out is not None:
        lines.append(f"Internal import fan-out limit on growth — {policy.max_fan_out}")
    return lines


def render_review(review: Review, *, markdown: bool) -> str:
    verdict = ("passed", "changes required", "incomplete")[review.exit_code]
    title = f"Taut review — {verdict}"
    lines = [f"## {title}" if markdown else title]
    lines.append(
        f"{review.base[:12]} -> {review.head[:12]}  |  Taut {review.engine_version}"
        f"  |  gate {review.fail_on}"
    )
    lines.extend(_policy_messages(review.growth_policy))
    if review.fixed_config:
        lines.append("Both trees use the same external configuration.")
    for row in _section("New Python files outside workspace members", review.new_unowned):
        lines.append(f"- {_markdown(row)}" if markdown else _safe(row))
    for name in review.removed_members:
        lines.append("Removed workspace member " + (_markdown(name) if markdown else _safe(name)))
    for member in review.members:
        rows = _member_rows(member, include_existing=review.fail_on == "all")
        if markdown:
            lines.extend(["", "### " + _markdown(rows[0]), ""])
            lines.extend(f"- {_markdown(row)}" for row in rows[1:])
            lines.extend(_graph(member))
        else:
            lines.extend(f"  {_safe(row)}" for row in rows)
    return "\n".join(lines)
