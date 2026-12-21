from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import CallFact, GuardKind, ResolutionState
from taut.domain.ids import ModuleId, SymbolId

_TIMEZONE = SymbolId("datetime.datetime.astimezone")
_DATE = SymbolId("datetime.datetime.date")
_IMPORT = "from datetime import date, datetime"


def _calls(source: str) -> list[CallFact]:
    result = analyze(make_source("app/time.py", source))
    assert not result.issues
    return list(result.modules[ModuleId("app.time")].calls)


def _zones(source: str) -> list[CallFact]:
    return [c for c in _calls(source) if c.ref.written_name == "value.astimezone"]


def test_conditional_expression_uses_the_narrowed_chain_and_rejoins_the_date() -> None:
    calls = _calls("""
from datetime import date, datetime
def label(value: date):
    day = (
        value.astimezone(settings().zone).date()
        if isinstance(value, datetime)
        else value
    )
    return day.strftime("%Y"), day.weekday()
""")
    known = {c.ref.symbol for c in calls}
    assert {
        _TIMEZONE,
        _DATE,
        SymbolId("datetime.date.strftime"),
        SymbolId("datetime.date.weekday"),
    } <= known
    assert len([c for c in calls if c.ref.written_name == "settings"]) == 1
    assert (
        next(c for c in calls if c.ref.symbol == _TIMEZONE).context.guard is GuardKind.CONDITIONAL
    )


def test_argument_summary_resolves_the_same_branch_as_the_call_fact() -> None:
    calls = _calls("""
import datetime as dt
from builtins import isinstance as check
def run(value: dt.date):
    log(value if not check(value, dt.datetime) else value.astimezone(zone).date())
    value.astimezone(zone)
""")
    logged = next(c for c in calls if c.ref.written_name == "log")
    assert {_DATE, _TIMEZONE} <= set(logged.arguments[0].value.symbols)
    assert [c.ref.symbol for c in calls if c.ref.written_name == "value.astimezone"] == [
        _TIMEZONE,
        None,
    ]


@pytest.mark.parametrize("stop", ["return", "raise TypeError()"])
def test_negated_guard_after_an_early_exit(stop: str) -> None:
    calls = _zones(f"""
{_IMPORT}
def run(value: date):
    if not isinstance(value, datetime):
        {stop}
    value.astimezone(zone)
    value = unknown()
    value.astimezone(zone)
""")
    assert [call.ref.symbol for call in calls] == [_TIMEZONE, None]


def test_a_test_without_reassignment_restores_the_original_union() -> None:
    calls = _calls("""
def run(value: str | bytes):
    if isinstance(value, str):
        value.strip()
    value.strip()
""")
    yes, joined = (c.ref for c in calls if c.ref.written_name == "value.strip")
    assert yes.symbol == SymbolId("builtins.str.strip")
    assert joined.state is ResolutionState.AMBIGUOUS
    assert set(joined.candidates) == {
        SymbolId("builtins.str.strip"),
        SymbolId("builtins.bytes.strip"),
    }


def test_arm_assignment_survives_join_without_becoming_a_definite_type() -> None:
    calls = _zones(f"""
{_IMPORT}
def run(value: date):
    if isinstance(value, datetime):
        value.astimezone(zone)
    else:
        value = unknown()
    value.astimezone(zone)
""")
    assert calls[0].ref.symbol == _TIMEZONE
    assert calls[1].ref.state is ResolutionState.CONDITIONAL
    assert calls[1].ref.candidates == (_TIMEZONE,)


@pytest.mark.parametrize(
    "prefix,parameters,test,setup",
    [
        (_IMPORT, ", isinstance", "isinstance(value, datetime)", ""),
        (_IMPORT, ", datetime", "isinstance(value, datetime)", ""),
        (_IMPORT, "", "isinstance(value, datetime)", "isinstance = check"),
        (_IMPORT, "", "isinstance(value, datetime)", "datetime = replacement"),
        (_IMPORT + "\nfrom other import *", "", "isinstance(value, datetime)", ""),
        (_IMPORT, "", "isinstance(value, get_type())", ""),
        (_IMPORT, "", "isinstance(value, (datetime, date))", ""),
        (_IMPORT, "", "isinstance((value := other), datetime)", ""),
        (_IMPORT, "", "isinstance(value, (cls := datetime))", ""),
        (_IMPORT, "", "isinstance(value, datetime) and (value := other)", ""),
        (_IMPORT, "", "isinstance(value, datetime)", "if flag: datetime = other"),
        (_IMPORT, "", "isinstance(value, datetime)", "isinstance = alias if flag else other"),
    ],
)
def test_unproven_checks_do_not_narrow(prefix: str, parameters: str, test: str, setup: str) -> None:
    source = f"""
{prefix}
def run(value: date{parameters}):
{indent(setup, "    ")}
    if {test}:
        value.astimezone(zone)
"""
    (call,) = _zones(source)
    assert call.ref.symbol != _TIMEZONE and _TIMEZONE not in call.ref.candidates


def test_opaque_user_classes_do_not_prove_a_method_owner() -> None:
    calls = _calls("""
class Client: pass
def run(obj):
    if isinstance(obj, Client):
        obj.send()
""")
    assert calls[-1].ref.symbol != SymbolId("app.time.Client.send")


def test_conditional_walrus_does_not_reuse_the_old_subject() -> None:
    calls = _zones(f"""
{_IMPORT}
def run(value: date):
    return ((value := other), value.astimezone(zone)) if isinstance(value, datetime) else None
""")
    assert calls[0].ref.symbol != _TIMEZONE
