"""Graph algorithms shared by the module and function analyses."""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping

from taut.domain.ids import ModuleId, SymbolId


def components_in_dependency_order[Node: (ModuleId, SymbolId)](
    graph: Mapping[Node, Collection[Node]],
) -> Iterator[tuple[Node, ...]]:
    """Iterative Tarjan traversal. A component is emitted after all its dependencies.

    The graph must include every target as a key. Members are sorted for deterministic
    diagnostics. Independent components may be visited in either order.
    """
    indexes: dict[Node, int] = {}
    low: dict[Node, int] = {}
    active: set[Node] = set()
    stack: list[Node] = []
    frames: list[tuple[Node, Iterator[Node]]] = []

    def enter(node: Node) -> None:
        indexes[node] = low[node] = len(indexes)
        active.add(node)
        stack.append(node)
        frames.append((node, iter(graph[node])))

    def finish_component(root: Node) -> tuple[Node, ...]:
        members: list[Node] = []
        while True:
            member = stack.pop()
            active.remove(member)
            members.append(member)
            if member == root:
                return tuple(sorted(members))

    for start in graph:
        if start in indexes:
            continue
        enter(start)
        while frames:
            node, children = frames[-1]
            for target in children:
                if target not in indexes:
                    enter(target)
                    break
                if target in active:
                    low[node] = min(low[node], indexes[target])
            else:
                frames.pop()
                if frames:
                    parent = frames[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == indexes[node]:
                    yield finish_component(node)
