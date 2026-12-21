from __future__ import annotations

from taut.analysis.framework.pytest_facts import PytestFixtureFact
from taut.analysis.framework.pytest_metadata import (
    literal_strings,
    mock_parameters,
    module_marks,
)
from taut.domain.facts import CallArgument, CallFact, FunctionFact, ResolutionState
from taut.domain.ids import SymbolId
from taut.policy.context import PolicyContext

# Built-in fixtures carry no project fixture role. Third-party fixtures remain unknown.
BUILTIN_FIXTURES = frozenset(
    {
        "request",
        "pytestconfig",
        "cache",
        "capfd",
        "capfdbinary",
        "capsys",
        "capsysbinary",
        "caplog",
        "capteesys",
        "monkeypatch",
        "tmp_path",
        "tmp_path_factory",
        "tmpdir",
        "tmpdir_factory",
        "recwarn",
        "record_property",
        "record_testsuite_property",
        "record_xml_attribute",
        "doctest_namespace",
        "subtests",
    }
)


def _usefixtures(arguments: tuple[CallArgument, ...], names: set[str], gaps: set[str]) -> None:
    for argument in arguments:
        value = argument.value
        if value.literal_kind == "str" and value.literal_value:
            names.add(value.literal_value.strip("'\""))
        else:
            gaps.add("dynamic usefixtures")


def _apply_parametrization(
    arguments: tuple[CallArgument, ...], names: set[str], gaps: set[str]
) -> None:
    """Direct parameters supply values. Only indirect parameters request fixtures."""
    first = next(
        (arg for arg in arguments if arg.name == "argnames"),
        arguments[0] if arguments else None,
    )
    values = literal_strings(first.value) if first is not None else None
    if values is None:
        gaps.add("dynamic parametrization")
        return
    parameters = {name.strip() for value in values for name in value.split(",")}
    indirect = next((arg.value for arg in arguments if arg.name == "indirect"), None)
    if indirect is None or indirect.literal_value == "False":
        names.difference_update(parameters)
    elif indirect.literal_value == "True":
        names.update(parameters)
    else:
        injected = literal_strings(indirect)
        if injected is None or not set(injected) <= parameters:
            gaps.add("dynamic indirect parametrization")
        else:
            names.difference_update(parameters - set(injected))
            names.update(injected)


class FixtureGraph:
    """Resolve local fixture visibility from the requesting test, never by global name."""

    def __init__(self, context: PolicyContext) -> None:
        self.context = context

    def resolve(
        self,
        name: str,
        test: FunctionFact,
        stack: tuple[SymbolId, ...] = (),
        *,
        http: bool = False,
    ) -> PytestFixtureFact | None:
        for scope in self.context.fixture_index.visible(test):
            nearest = [
                fixture for fixture in scope.by_name.get(name, ()) if fixture.symbol not in stack
            ]
            if http:
                if name in scope.uncertain_exports:
                    return None
                nearest.extend(scope.exported.get(name, ()))
            if not nearest:
                continue
            if len(nearest) != 1:
                return None
            fixture = nearest[0]
            if fixture.confidence is not ResolutionState.RESOLVED or fixture.dynamic_options:
                return None
            return fixture
        return None

    def requests(
        self, function: FunctionFact, *, parameters_only: bool = False
    ) -> tuple[set[str], set[str]]:
        """Return explicit fixture requests and unsupported/dynamic request evidence."""
        names = {
            parameter.name
            for parameter in function.parameters
            if parameter.name not in {"self", "cls"}
            and not parameter.has_default
            and parameter.kind not in {"var_positional", "var_keyword"}
        }
        gaps: set[str] = set()
        owners = {function.symbol_id, function.context.lexical_owner}
        module = self.context.model.module(function.module_id)
        positional = [
            parameter.name
            for parameter in function.parameters
            if parameter.name not in {"self", "cls"}
            and parameter.kind in {"positional_only", "positional_or_keyword"}
        ]
        names.difference_update(positional[: mock_parameters(module, function.symbol_id)])
        for decorator in module.decorators:
            if decorator.decorated_symbol not in owners:
                continue
            written = decorator.ref.written_name
            if not parameters_only and written.endswith(".usefixtures"):
                _usefixtures(decorator.arguments, names, gaps)
            if written.endswith(".parametrize"):
                _apply_parametrization(decorator.arguments, names, gaps)
        if parameters_only:
            return names, gaps
        for call in module.calls:
            if call.enclosing_symbol == function.symbol_id and call.ref.written_name.endswith(
                ".getfixturevalue"
            ):
                if call.arguments and call.arguments[0].value.literal_kind == "str":
                    names.add((call.arguments[0].value.literal_value or "").strip("'\""))
                else:
                    gaps.add("dynamic getfixturevalue")
        return names, gaps

    def closure(
        self,
        test: FunctionFact,
    ) -> tuple[tuple[tuple[PytestFixtureFact, tuple[str, ...]], ...], tuple[str, ...]]:
        found: dict[SymbolId, tuple[PytestFixtureFact, tuple[str, ...]]] = {}
        names, gaps = self.requests(test)
        for scope in self.context.fixture_index.visible(test):
            names.update(scope.autouse)
            gaps.update(scope.gaps)
        module = self.context.model.module(test.module_id)
        for owner in {None, test.context.lexical_owner}:
            marks = module_marks(module, owner)
            names.update(marks.fixtures)
            gaps.update(marks.gaps)
        if any(cls.symbol_id == test.context.lexical_owner and cls.bases for cls in module.classes):
            gaps.add("inherited test class")

        def visit(name: str, path: tuple[str, ...], stack: tuple[SymbolId, ...]) -> None:
            fixture = self.resolve(name, test, stack)
            if fixture is None:
                shadowed = any(
                    name in scope.by_name for scope in self.context.fixture_index.visible(test)
                )
                if name not in BUILTIN_FIXTURES or shadowed:
                    gaps.add(f"unresolved fixture: {' -> '.join((*path, name))}")
                return
            chain = (*path, fixture.name)
            if fixture.symbol in found:
                return
            found[fixture.symbol] = fixture, chain
            dependencies, unknown = self.requests(fixture.function)
            gaps.update(unknown)
            for dependency in sorted(dependencies):
                visit(dependency, chain, (*stack, fixture.symbol))

        for name in sorted(names):
            visit(name, (), ())
        return tuple(found.values()), tuple(sorted(gaps))

    def approved_http(self, name: str, function: FunctionFact) -> bool:
        """Require a fixture request or a single proven argument forwarding step."""
        index = self.context.fixture_index
        if function.name.startswith("test_"):
            return self._approved_request(name, function)
        if not index.unchanged_parameter(function, name):
            return False
        # Bound methods implicitly inject a receiver. Support only undecorated
        # module helpers or static methods with an explicit parameter list.
        if function.context.lexical_owner is not None:
            if tuple(d.written_name for d in function.decorators) != ("staticmethod",):
                return False
        elif function.decorators:
            return False
        callers = self.context.indexes.calls_by_symbol.get(function.symbol_id, ())
        if not callers or function.symbol_id in index.escaped_helpers:
            return False
        return all(self._forwards_fixture(call, function, name) for call in callers)

    def _forwards_fixture(self, call: CallFact, function: FunctionFact, name: str) -> bool:
        if call.enclosing_symbol is None or call.has_keyword_unpack:
            return False
        caller = self.context.fixture_index.functions.get(call.enclosing_symbol)
        if caller is None or not caller.name.startswith("test_"):
            return False
        if any(argument.value.kind == "Starred" for argument in call.arguments):
            return False
        position = next(i for i, p in enumerate(function.parameters) if p.name == name)
        kind = function.parameters[position].kind
        values = [
            arg.value
            for arg in call.arguments
            if (arg.name == name and kind in {"keyword_only", "positional_or_keyword"})
            or (
                arg.name is None
                and arg.position == position
                and kind in {"positional_only", "positional_or_keyword"}
            )
        ]
        if len(values) != 1 or values[0].kind != "Name":
            return False
        source = values[0]
        return (
            len(source.symbols) == 1
            and source.symbols[0].value == f"{caller.symbol_id}.{source.written}"
            and self._approved_request(source.written, caller)
        )

    def _approved_request(self, name: str, test: FunctionFact) -> bool:
        if self.context.classification.get(test.module_id).zone.value != "test":
            return False
        if test.symbol_id in self.context.indexes.calls_by_symbol:
            # Calling a test manually bypasses pytest's fixture injection.
            return False
        if not self.context.fixture_index.unchanged_parameter(test, name):
            return False
        module = self.context.model.module(test.module_id)
        if any(module_marks(module, owner).gaps for owner in {None, test.context.lexical_owner}):
            return False
        requested, gaps = self.requests(test, parameters_only=True)
        if name not in requested or gaps:
            return False
        fixture = self.resolve(name, test, http=True)
        if fixture is None:
            return False
        policy = self.context.policy.code
        return (
            self.context.classification.get(fixture.module_id).role
            in policy.test_http_fixture_roles
            or fixture.symbol in policy.test_http_fixture_symbols
        )
