"""Resolved standard-library results must expose only the right owner's API."""

from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.python.known_types import supports_member
from taut.domain.facts import ResolutionState
from taut.domain.ids import ModuleId, SymbolId

_IMPORTS = """import argparse
import asyncio
import datetime as dt
import logging
from pathlib import Path, PosixPath, WindowsPath
"""


@pytest.mark.parametrize(
    ("factory", "owner", "valid", "invalid"),
    [
        ("Path('x').parent", "pathlib.Path", "read_text", "commit"),
        ("PosixPath('x').resolve()", "pathlib.PosixPath", "exists", "execute"),
        ("WindowsPath('x') / 'file'", "pathlib.WindowsPath", "read_bytes", "rollback"),
        ("dt.date.today()", "datetime.date", "isoformat", "timestamp"),
        ("dt.datetime.now()", "datetime.datetime", "timestamp", "total_seconds"),
        ("dt.datetime.now().timetz()", "datetime.time", "strftime", "date"),
        ("dt.datetime.now() - dt.datetime.now()", "datetime.timedelta", "total_seconds", "now"),
        ("asyncio.Event()", "asyncio.Event", "is_set", "acquire"),
        ("asyncio.Lock()", "asyncio.Lock", "locked", "wait"),
        ("asyncio.Condition()", "asyncio.Condition", "release", "cancel"),
        ("asyncio.Queue()", "asyncio.Queue", "get_nowait", "set"),
        ("asyncio.TaskGroup()", "asyncio.TaskGroup", "create_task", "get_name"),
        ("asyncio.create_task(coro)", "asyncio.Task", "cancel", "create_task"),
        ("asyncio.get_running_loop()", "asyncio.AbstractEventLoop", "time", "result"),
        ("logging.getLogger('x').getChild('y')", "logging.Logger", "warning", "basicConfig"),
        ("argparse.ArgumentParser()", "argparse.ArgumentParser", "parse_args", "get"),
    ],
)
def test_result_methods_are_specific_to_the_resolved_owner(
    factory: str, owner: str, valid: str, invalid: str
) -> None:
    source = _IMPORTS + f"result = {factory}\nresult.{valid}()\nresult.{invalid}()"
    calls = analyze(make_source("check.py", source)).modules[ModuleId("check")].calls
    known, unrelated = calls[-2:]
    assert known.ref.symbol == SymbolId(f"{owner}.{valid}")
    assert unrelated.ref.state is ResolutionState.UNRESOLVED
    assert unrelated.ref.symbol is None and not unrelated.ref.candidates


def test_transforms_preserve_legitimate_chains_and_reject_impossible_calls() -> None:
    source = (
        _IMPORTS
        + """
folder = Path('data').resolve().parent
(folder / 'index').read_text().strip()
folder.name.lower()
(dt.datetime.now() + dt.timedelta(days=2)).date().isoformat().upper()
asyncio.get_running_loop().create_task(coro).get_name()
logging.getLogger('worker').commit()
"""
    )
    calls = analyze(make_source("check.py", source)).modules[ModuleId("check")].calls
    resolved = {c.ref.symbol.value for c in calls if c.ref.symbol}
    assert {
        "pathlib.Path.read_text",
        "builtins.str.strip",
        "builtins.str.lower",
        "datetime.datetime.date",
        "datetime.date.isoformat",
        "builtins.str.upper",
        "asyncio.AbstractEventLoop.create_task",
        "asyncio.Task.get_name",
    } <= resolved
    invalid = next(c for c in calls if c.ref.written_name.endswith(".commit"))
    assert invalid.ref.state is ResolutionState.UNRESOLVED


def test_union_keeps_only_plausible_methods_without_promoting_a_branch() -> None:
    source = (
        _IMPORTS
        + """
from app.ledger import Account
def save(target: Path | Account):
    target.commit()
"""
    )
    (call,) = analyze(make_source("check.py", source)).modules[ModuleId("check")].calls
    assert call.ref.state is ResolutionState.CONDITIONAL
    assert call.ref.candidates == (SymbolId("app.ledger.Account.commit"),)


def test_public_apis_across_supported_minor_versions_are_host_independent() -> None:
    for owner, member in (
        ("pathlib.Path", "walk"),
        ("pathlib.Path", "copy_into"),
        ("datetime.date", "strptime"),
        ("asyncio.Queue", "shutdown"),
        ("logging.Logger", "getChildren"),
        ("asyncio.AbstractEventLoop", "shutdown_default_executor"),
    ):
        assert supports_member(SymbolId(owner), member)
    assert supports_member(SymbolId("app.virtual.Path"), "commit")
