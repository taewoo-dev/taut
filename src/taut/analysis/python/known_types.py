"""Exact library value contracts; never use a callee's name as its return type."""

from taut.analysis.python.database_results import database_methods, database_result
from taut.analysis.python.library_results import LIBRARY_METHODS, library_field, library_result
from taut.domain.ids import SymbolId

# Fixed common Python 3.12+ namespace. The host process can install custom
# builtins, so never derive these identities by introspecting a running app.
BUILTIN_CALLABLES = frozenset(
    [
        "__build_class__",
        "__import__",
        "abs",
        "aiter",
        "all",
        "any",
        "anext",
        "ascii",
        "bin",
        "bool",
        "breakpoint",
        "bytearray",
        "bytes",
        "callable",
        "chr",
        "classmethod",
        "compile",
        "complex",
        "delattr",
        "dict",
        "dir",
        "divmod",
        "enumerate",
        "eval",
        "exec",
        "filter",
        "float",
        "format",
        "frozenset",
        "getattr",
        "globals",
        "hasattr",
        "hash",
        "hex",
        "id",
        "input",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "len",
        "list",
        "locals",
        "map",
        "max",
        "memoryview",
        "min",
        "next",
        "object",
        "oct",
        "open",
        "ord",
        "pow",
        "print",
        "property",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "setattr",
        "slice",
        "sorted",
        "staticmethod",
        "str",
        "sum",
        "super",
        "tuple",
        "type",
        "vars",
        "zip",
        "BaseException",
        "BaseExceptionGroup",
        "Exception",
        "ExceptionGroup",
        "GeneratorExit",
        "KeyboardInterrupt",
        "SystemExit",
        "ArithmeticError",
        "AssertionError",
        "AttributeError",
        "BufferError",
        "EOFError",
        "ImportError",
        "LookupError",
        "MemoryError",
        "NameError",
        "OSError",
        "ReferenceError",
        "RuntimeError",
        "StopAsyncIteration",
        "StopIteration",
        "SyntaxError",
        "SystemError",
        "TypeError",
        "ValueError",
        "Warning",
        "FloatingPointError",
        "OverflowError",
        "ZeroDivisionError",
        "ModuleNotFoundError",
        "IndexError",
        "KeyError",
        "BlockingIOError",
        "ChildProcessError",
        "ConnectionError",
        "FileExistsError",
        "FileNotFoundError",
        "InterruptedError",
        "IsADirectoryError",
        "NotADirectoryError",
        "PermissionError",
        "ProcessLookupError",
        "TimeoutError",
        "BrokenPipeError",
        "ConnectionAbortedError",
        "ConnectionRefusedError",
        "ConnectionResetError",
        "NotImplementedError",
        "RecursionError",
        "IndentationError",
        "TabError",
        "UnboundLocalError",
        "UnicodeError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "UnicodeTranslateError",
        "BytesWarning",
        "DeprecationWarning",
        "EncodingWarning",
        "FutureWarning",
        "ImportWarning",
        "PendingDeprecationWarning",
        "ResourceWarning",
        "RuntimeWarning",
        "SyntaxWarning",
        "UnicodeWarning",
        "UserWarning",
    ]
)


_CONSTRUCTORS = frozenset(
    {
        "pathlib.Path",
        "pathlib.PosixPath",
        "pathlib.WindowsPath",
        "requests.Session",
        "requests.sessions.Session",
        "httpx.Client",
        "httpx.AsyncClient",
        "httpx.Response",
        "httpx.Cookies",
        "subprocess.Popen",
        "subprocess.CompletedProcess",
        "sqlalchemy.orm.Session",
        "sqlalchemy.ext.asyncio.AsyncSession",
        "fastapi.FastAPI",
        "fastapi.APIRouter",
        "starlette.applications.Starlette",
        "starlette.routing.Router",
        "pydantic.TypeAdapter",
        "builtins.dict",
        "builtins.list",
        "builtins.tuple",
        "builtins.set",
        "builtins.frozenset",
        "builtins.str",
        "builtins.bytes",
    }
)


_GENERIC_TYPES = {
    f"typing.{name}": SymbolId(f"builtins.{name.lower()}")
    for name in ("Dict", "List", "Set", "FrozenSet", "Tuple")
}


def collection_type(wrapper: SymbolId) -> SymbolId:
    """Normalize concrete typing aliases without treating a Mapping as a dict."""
    return _GENERIC_TYPES.get(wrapper.value, wrapper)


_TEXT_TRANSFORMS = frozenset(
    [
        "capitalize",
        "center",
        "expandtabs",
        "join",
        "ljust",
        "lower",
        "lstrip",
        "removeprefix",
        "removesuffix",
        "replace",
        "rjust",
        "rstrip",
        "strip",
        "swapcase",
        "title",
        "translate",
        "upper",
        "zfill",
    ]
)
_TEXT_METHODS = _TEXT_TRANSFORMS.union(
    [
        "count",
        "endswith",
        "find",
        "index",
        "isalnum",
        "isalpha",
        "isascii",
        "isdigit",
        "islower",
        "isspace",
        "istitle",
        "isupper",
        "maketrans",
        "partition",
        "rfind",
        "rindex",
        "rpartition",
        "rsplit",
        "split",
        "splitlines",
        "startswith",
    ]
)
_SET_METHODS = frozenset(
    [
        "copy",
        "difference",
        "intersection",
        "isdisjoint",
        "issubset",
        "issuperset",
        "symmetric_difference",
        "union",
    ]
)
_COLLECTION_MEMBERS = {
    "builtins.dict": frozenset(
        [
            "clear",
            "copy",
            "fromkeys",
            "get",
            "items",
            "keys",
            "pop",
            "popitem",
            "setdefault",
            "update",
            "values",
        ]
    ),
    "builtins.list": frozenset(
        [
            "append",
            "clear",
            "copy",
            "count",
            "extend",
            "index",
            "insert",
            "pop",
            "remove",
            "reverse",
            "sort",
        ]
    ),
    "builtins.tuple": frozenset({"count", "index"}),
    "builtins.str": _TEXT_METHODS.union(
        [
            "casefold",
            "encode",
            "format",
            "format_map",
            "isdecimal",
            "isidentifier",
            "isnumeric",
            "isprintable",
        ]
    ),
    "builtins.bytes": _TEXT_METHODS.union({"decode", "fromhex", "hex"}),
    "builtins.frozenset": _SET_METHODS,
    "builtins.set": _SET_METHODS.union(
        [
            "add",
            "clear",
            "difference_update",
            "discard",
            "intersection_update",
            "pop",
            "remove",
            "symmetric_difference_update",
            "update",
        ]
    ),
}


SELF_TYPES = frozenset({"typing.Self", "typing_extensions.Self"})
OPAQUE_TYPES = frozenset({"typing.Any", "typing_extensions.Any", "builtins.object"})


def supports_member(owner: SymbolId, name: str) -> bool:
    """Do not manufacture public methods such as builtins.list.commit."""
    if owner.value in OPAQUE_TYPES or owner.value in SELF_TYPES:
        return False
    methods = _COLLECTION_MEMBERS.get(owner.value) or LIBRARY_METHODS.get(owner.value)
    methods = methods or database_methods(owner)
    return methods is None or name in methods or name.startswith("__")


def constructed_type(symbol: SymbolId | None) -> SymbolId | None:
    return symbol if symbol is not None and symbol.value in _CONSTRUCTORS else None


_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "request", "send")
_RETURN_TYPES = {
    **{
        f"builtins.{kind}.{name}": f"builtins.{kind}"
        for kind in ("str", "bytes")
        for name in _TEXT_TRANSFORMS
    },
    **{
        f"builtins.{kind}.{name}": "builtins.list"
        for kind in ("str", "bytes")
        for name in ("split", "rsplit", "splitlines")
    },
    "builtins.str.encode": "builtins.bytes",
    "builtins.bytes.decode": "builtins.str",
    "builtins.bytes.hex": "builtins.str",
    "builtins.str.casefold": "builtins.str",
    "builtins.str.format": "builtins.str",
    "builtins.str.format_map": "builtins.str",
    "builtins.dict.copy": "builtins.dict",
    "builtins.dict.fromkeys": "builtins.dict",
    "builtins.list.copy": "builtins.list",
    "builtins.sorted": "builtins.list",
    "builtins.repr": "builtins.str",
    **{f"httpx.Client.{method}": "httpx.Response" for method in _HTTP_METHODS},
    **{f"requests.{method}": "requests.Response" for method in _HTTP_METHODS if method != "send"},
    **{f"requests.Session.{method}": "requests.Response" for method in _HTTP_METHODS},
    **{f"requests.sessions.Session.{method}": "requests.Response" for method in _HTTP_METHODS},
    "subprocess.run": "subprocess.CompletedProcess",
    "tortoise.connections.get": "tortoise.backends.base.client.BaseDBAsyncClient",
    "tortoise.Tortoise.get_connection": "tortoise.backends.base.client.BaseDBAsyncClient",
}
_AWAITED_RETURN_TYPES = {
    f"httpx.AsyncClient.{method}": "httpx.Response" for method in _HTTP_METHODS
}
_MEMBER_TYPES = {
    "httpx.Client.cookies": "httpx.Cookies",
    "httpx.AsyncClient.cookies": "httpx.Cookies",
    "httpx.Response.cookies": "httpx.Cookies",
    "requests.Response.cookies": "requests.cookies.RequestsCookieJar",
    "subprocess.Popen.stdin": "io.IOBase",
    "subprocess.Popen.stdout": "io.IOBase",
    "subprocess.Popen.stderr": "io.IOBase",
}
# Whether a known manager returns itself from __aenter__ (True) or __enter__ (False).
_SELF_CONTEXT_MANAGERS = {
    "httpx.Client": False,
    "httpx.AsyncClient": True,
    "requests.Session": False,
    "requests.sessions.Session": False,
    "subprocess.Popen": False,
    "sqlalchemy.orm.Session": False,
    "sqlalchemy.ext.asyncio.AsyncSession": True,
    "psycopg.Connection": False,
    "psycopg.connection.Connection": False,
    "psycopg.AsyncConnection": True,
    "psycopg.connection_async.AsyncConnection": True,
    "psycopg.Cursor": False,
    "psycopg.AsyncCursor": True,
}


def returned_type(symbol: SymbolId, *, awaited: bool = False) -> SymbolId | None:
    if not awaited and (constructor := constructed_type(symbol)) is not None:
        return constructor
    values = _AWAITED_RETURN_TYPES if awaited else _RETURN_TYPES
    value = values.get(symbol.value)
    if value is not None:
        return SymbolId(value)
    return library_result(symbol, awaited=awaited) or database_result(symbol, awaited=awaited)


def member_type(owner: SymbolId, name: str) -> SymbolId | None:
    value = _MEMBER_TYPES.get(f"{owner.value}.{name}")
    return SymbolId(value) if value is not None else library_field(owner, name)


def context_item_type(symbol: SymbolId, *, asynchronous: bool) -> SymbolId | None:
    return symbol if _SELF_CONTEXT_MANAGERS.get(symbol.value) is asynchronous else None
