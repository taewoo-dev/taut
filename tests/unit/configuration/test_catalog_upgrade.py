"""Preserve explicit project effects when a driver gains built-in checks."""

import pytest

from taut.configuration.catalog import AccessPath, Effect
from taut.domain.ids import SymbolId
from taut.loading.effect_configuration import load_catalog
from taut.loading.errors import PolicyConfigError


@pytest.mark.parametrize(
    "symbol,declared,expected",
    [
        ("psycopg.Connection.commit", ["tx.commit"], {"io.blocking", "tx.commit"}),
        ("psycopg.Connection.execute", ["external.call"], {"io.blocking", "external.call"}),
        ("psycopg.connection.Connection.rollback", [], {"io.blocking", "tx.rollback"}),
        ("psycopg.AsyncConnection.commit", ["external.call"], {"tx.commit", "external.call"}),
        ("psycopg.Cursor.executemany", [], {"io.blocking"}),
    ],
)
def test_direct_driver_policy_can_only_add_effects(
    symbol: str, declared: list[str], expected: set[str]
) -> None:
    item = {"symbol": symbol, "effects": declared}
    entry = load_catalog({"effects": [item, item]}).entries[SymbolId(symbol)]
    assert entry.access_path is AccessPath.DIRECT
    assert entry.effects == frozenset(Effect(value) for value in expected)


@pytest.mark.parametrize(
    "symbol,access,effects",
    [
        ("httpx.Response.json", "direct", ["io.blocking"]),
        ("httpx.Response.read", "direct", []),
        ("sqlalchemy.ext.asyncio.AsyncSession.commit", "direct", ["io.blocking"]),
        ("psycopg.Connection.commit", "approved_wrapper", ["tx.commit"]),
        ("psycopg.Connection.execute", "approved_wrapper", []),
    ],
)
def test_new_driver_defaults_do_not_enable_approved_or_legacy_overrides(
    symbol: str, access: str, effects: list[str]
) -> None:
    with pytest.raises(PolicyConfigError):
        load_catalog({"effects": [{"symbol": symbol, "access": access, "effects": effects}]})


def test_driver_declarations_cannot_conflict_even_if_union_would_match() -> None:
    with pytest.raises(PolicyConfigError):
        load_catalog(
            {
                "effects": [
                    {
                        "symbols": ["psycopg.Connection.commit", "app.commit"],
                        "effects": ["tx.commit"],
                    },
                    {"symbol": "psycopg.Connection.commit", "effects": ["io.blocking"]},
                ]
            }
        )
