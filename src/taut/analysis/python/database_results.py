"""Static database return contracts. Query builders and executed results are distinct."""

from __future__ import annotations

from taut.domain.ids import SymbolId

_SELECT = "sqlalchemy.Select"
_INSERT = "sqlalchemy.Insert"
_UPDATE = "sqlalchemy.Update"
_DELETE = "sqlalchemy.Delete"
_RESULT = "sqlalchemy.engine.Result"
_SCALARS = "sqlalchemy.engine.ScalarResult"
_MAPPINGS = "sqlalchemy.engine.MappingResult"
_BUILDERS = {"select": _SELECT, "insert": _INSERT, "update": _UPDATE, "delete": _DELETE}
_DIALECTS = ("sqlalchemy.dialects.postgresql", "sqlalchemy.dialects.sqlite")
_SHARED = frozenset(["add_cte", "execution_options", "options", "prefix_with"])
_FILTERS = frozenset({"where", "filter", "filter_by"})
_WRITES = _SHARED | {"returning", "return_defaults", "with_dialect_options", "with_hint"}
_QUERY = (
    _SHARED
    | _FILTERS
    | frozenset(
        [
            "add_columns",
            "correlate",
            "correlate_except",
            "distinct",
            "fetch",
            "group_by",
            "having",
            "join",
            "join_from",
            "limit",
            "offset",
            "order_by",
            "outerjoin",
            "outerjoin_from",
            "reduce_columns",
            "select_from",
            "set_label_style",
            "slice",
            "suffix_with",
            "with_for_update",
            "with_hint",
            "with_only_columns",
            "with_statement_hint",
        ]
    )
)
_CREATIONS = _WRITES | {"from_select", "inline", "values"}
_SELF = {
    _SELECT: _QUERY,
    _UPDATE: _WRITES | _FILTERS | {"inline", "ordered_values", "values"},
    _DELETE: _WRITES | _FILTERS,
    _INSERT: _CREATIONS,
    **{
        f"{prefix}.Insert": _CREATIONS | {"on_conflict_do_nothing", "on_conflict_do_update"}
        for prefix in _DIALECTS
    },
}
_READS = frozenset(
    [
        "all",
        "close",
        "fetchall",
        "fetchmany",
        "first",
        "one",
        "one_or_none",
        "partitions",
        "unique",
        "yield_per",
    ]
)
_RESULT_METHODS = _READS | {"columns", "fetchone", "keys"}
_COMPILE = frozenset(["compile", "compare", "get_children", "cte", "get_execution_options"])
_METHODS = {
    **{owner: methods | _COMPILE for owner, methods in _SELF.items()},
    _RESULT: _RESULT_METHODS
    | {
        "freeze",
        "mappings",
        "merge",
        "scalar",
        "scalar_one",
        "scalar_one_or_none",
        "scalars",
        "tuples",
    },
    _SCALARS: _READS,
    _MAPPINGS: _RESULT_METHODS,
}
_METHODS[_SELECT] |= frozenset(
    [
        "alias",
        "except_",
        "except_all",
        "exists",
        "from_statement",
        "get_final_froms",
        "intersect",
        "intersect_all",
        "label",
        "lateral",
        "scalar_subquery",
        "subquery",
        "union",
        "union_all",
    ]
)
_CURSOR_METHODS = frozenset(
    [
        "close",
        "copy",
        "execute",
        "executemany",
        "fetchall",
        "fetchmany",
        "fetchone",
        "nextset",
        "scroll",
        "setinputsizes",
        "setoutputsize",
        "stream",
    ]
)
for _name in ("psycopg.Cursor", "psycopg.AsyncCursor"):
    _METHODS[_name] = _CURSOR_METHODS

_SYNC = {
    **{
        f"{prefix}.{method}": owner
        for method, owner in _BUILDERS.items()
        for prefix in ("sqlalchemy", "sqlalchemy.sql")
    },
    **{f"{prefix}.insert": f"{prefix}.Insert" for prefix in _DIALECTS},
    **{f"{owner}.{method}": owner for owner, methods in _SELF.items() for method in methods},
    **{
        f"{owner}.{method}": owner
        for owner in (_RESULT, _SCALARS, _MAPPINGS)
        for method in ("unique", "yield_per")
    },
    f"{_RESULT}.scalars": _SCALARS,
    f"{_RESULT}.mappings": _MAPPINGS,
    f"{_RESULT}.tuples": _RESULT,
    f"{_RESULT}.columns": _RESULT,
    "sqlalchemy.orm.Session.execute": _RESULT,
    "sqlalchemy.orm.Session.scalars": _SCALARS,
    # Both kinds of connection construct cursors synchronously. The cursor
    # itself determines whether execution and context entry are asynchronous.
    "psycopg.Connection.cursor": "psycopg.Cursor",
    "psycopg.connection.Connection.cursor": "psycopg.Cursor",
    "psycopg.AsyncConnection.cursor": "psycopg.AsyncCursor",
    "psycopg.connection_async.AsyncConnection.cursor": "psycopg.AsyncCursor",
    "psycopg.Connection.execute": "psycopg.Cursor",
    "psycopg.connection.Connection.execute": "psycopg.Cursor",
    "psycopg.Cursor.execute": "psycopg.Cursor",
}
_ASYNC = {
    "sqlalchemy.ext.asyncio.AsyncSession.execute": _RESULT,
    "sqlalchemy.ext.asyncio.AsyncSession.scalars": _SCALARS,
    "psycopg.AsyncConnection.execute": "psycopg.AsyncCursor",
    "psycopg.connection_async.AsyncConnection.execute": "psycopg.AsyncCursor",
    "psycopg.AsyncCursor.execute": "psycopg.AsyncCursor",
}


def database_result(symbol: SymbolId, *, awaited: bool) -> SymbolId | None:
    target = (_ASYNC if awaited else _SYNC).get(symbol.value)
    return SymbolId(target) if target else None


def database_methods(owner: SymbolId) -> frozenset[str] | None:
    return _METHODS.get(owner.value)
