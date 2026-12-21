# Test layer policies

Taut can check the boundaries of a test suite without running its tests. Test layer
names are project roles, not a fixed taxonomy. `unit` and `integration` usually
express isolation or scope; `api` describes an interface and may be isolated or
integrated. Define what each role is allowed to depend on in your repository.

The [runnable policy example](../examples/test-layers/pyproject.toml) distinguishes:

| Role | Allowed production dependencies | Allowed fixture roles |
| --- | --- | --- |
| Unit | Domain logic | Unit-local fixtures |
| Integration | Domain and persistence | Integration and DB fixtures |
| API | Test client interface | API-client and DB fixtures |

The example uses in-memory stand-ins. Passing it demonstrates policy enforcement,
not a real database connection, HTTP server, or integration-test assertion quality.

## Dependency and call boundaries

Assign paths to roles with `tool.taut.roles`, classify test paths with
`tool.taut.zones.test`, and define allowed imports with `tool.taut.allow`.
Opt in to the existing architecture rules for tests explicitly:

```toml
[tool.taut.rule_zones]
ARCH001 = ["prod", "test"]
ARCH002 = ["prod", "test"]
BOUNDARY001 = ["prod", "test"]
```

These lists replace each rule's default zones: keep `prod` if production should
remain checked. Existing configurations retain their previous scopes.

`ARCH001` checks direct role-to-role import edges. `BOUNDARY001` checks configured
forbidden imports and calls for a role. Neither proves that a transitive runtime
call chain cannot access a database or network. Do not describe imports as executed
I/O. Shared helpers also need appropriate roles and boundary policies.

## Fixture boundaries (`TEST003`)

Fixture injection does not require a Python import. A unit test can accidentally
request a DB fixture even when its own imports are clean. Configure allowed fixture
roles separately:

```toml
[tool.taut.code_conventions.test_fixture_allowed_roles]
unit = ["unit", "shared_fixture"]
integration = ["integration", "shared_fixture", "db_fixture"]
api = ["api_fixture", "db_fixture"]
```

The keys and values must be declared roles. An omitted key does not enable fixture
boundary checks for that role. An empty array forbids project fixtures for that
role. Pytest's built-in fixtures are exempt from project role restrictions.

For each supported `test_*` function, Taut follows requested fixtures and their
fixture dependencies from the test's visibility scope. If `api_client` depends on
`db`, both roles must be allowed. Findings identify the requesting test and the
fixture chain. Known violations remain failures even when another dependency is
unknown; the unknown dependency is retained as coverage information.

Supported resolution includes same-module and same-class fixtures, ancestor
`conftest.py` files, literal fixture aliases (`name=`), literal `autouse`, and
`pytest_asyncio.fixture`. Literal `pytest_plugins` strings/lists/tuples register
local modules, recursively including their declared plugins. Plugin fixtures have
lower priority than local/conftest fixtures; ambiguous plugin names remain unknown.
Declarations in the analyzed test modules are treated as registered for the analyzed
suite, not as a prediction of arbitrary partial collection order.

Direct fixture parameters, literal function/class `usefixtures`, module/class
`pytestmark = pytest.mark.usefixtures(...)`, and literal `request.getfixturevalue`
are followed. Ordinary static markers do not create fixture uncertainty. String,
list, and tuple parameter names are supported, including literal `indirect=True`
and lists of indirect names. Ordinary function-level `unittest.mock.patch` and
`patch.object` injections are excluded from fixture requests. `TEST002` uses the
same visibility resolver when recognizing approved HTTP fixtures. Approval applies
to the requested fixture itself (its role or exact symbol), not any of its dependencies.
Approve wrapper fixtures explicitly, including wrappers that return another fixture's
value. This avoids trusting a newly constructed client merely because its fixture also
requests an unrelated approved setup fixture.

For a module function or static method called directly by tests, Taut can
follow one hop from an approved client fixture to an unchanged parameter.
Every known caller must supply an approved client. Mixed callers, reassignment,
direct parametrization and ambiguous target names prevent this inference.

`TEST002` identifies a configured HTTP operation without a supported approval
path. An ordinary factory in an approved module does not automatically grant
approval to a field or tuple that later holds its result. Approving a fixture
also does not approve arbitrary objects reachable through its attributes.
Review the shared factory and fixture declarations before editing repeated
call sites. In-process transports can generate many such findings without
any external network traffic.

Unknown plugins, dynamic declarations/options, unresolved fixture requests,
inherited test classes, module/class parametrization, and imported fixture exports
remain incomplete. Known violations are retained alongside coverage gaps. Taut does
not execute plugins or pytest collection hooks and does not follow dynamic fixture
lookups hidden inside arbitrary helpers. Third-party plugin autoload and runtime
resource isolation are outside this static check. See pytest's
[plugin registration documentation](https://docs.pytest.org/en/stable/how-to/writing_plugins.html)
and [fixture visibility reference](https://docs.pytest.org/en/stable/reference/fixtures.html).

A shared fixture role is not proof of database isolation: a single `conftest.py`
may contain both harmless cleanup and database setup. Split their owning modules
before applying different role policies. Repeated findings identify affected tests
and dependency chains, not independent bugs. API tests may intentionally prepare a
database; choose that policy explicitly instead of treating API as a universally
isolated test tier.

## Scoped fixture files (`TEST001`)

Pytest supports nested `conftest.py` files. Taut's placement policy is a repository
choice, not a universal testing rule. Explicitly list the directories allowed to
own a fixture file:

```toml
[tool.taut.code_conventions]
test_root_paths = ["tests", "tests/unit", "tests/integration", "tests/api"]
```

This setting uses exact parent paths. The existing `tests` root remains allowed.
Listing an owner directory does not exempt its fixture dependencies from `TEST003`.

## Markers and execution checks

Marker registration and unknown marker rejection remain pytest responsibilities
(`--strict-markers`). This release does not validate path/marker agreement or force
unit/integration/api markers to be mutually exclusive. Choose markers that reflect
your repository's classification instead of imposing three universal labels.

Static rules do not guarantee network isolation, DB cleanup, assertion quality,
coverage, or the absence of flaky tests. Keep pytest and runtime isolation checks
alongside Taut. Network-blocking plugins require attention to fixture execution
order and do not replace process-level isolation.

## Sources

- [pytest fixture visibility, overrides and autouse](https://docs.pytest.org/en/stable/reference/fixtures.html)
- [pytest marker registration](https://docs.pytest.org/en/stable/how-to/mark.html)
- [Import Linter dependency contracts](https://import-linter.readthedocs.io/en/stable/contract_types/forbidden/)
- [pytest-socket and fixture-order limitations](https://github.com/miketheman/pytest-socket)
