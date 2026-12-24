from __future__ import annotations

import itertools
import random
import time

import pytest

from attack_paths.engine import Bounds, find_paths
from attack_paths.graph import Assurance, Edge, EdgeType, Evidence, Graph, Node, NodeType

V, C, T = Assurance.VALIDATED, Assurance.CONDITIONAL, Assurance.THEORETICAL


def graph(edges: list[tuple[str, str, Assurance]], start: NodeType = NodeType.EXTERNAL_ACCOUNT) -> Graph:
    g = Graph()
    for name in {n for a, b, _ in edges for n in (a, b)}:
        g.add_node(Node(name, start if name == "s" else NodeType.ROLE, name))
    for source, target, assurance in edges:
        g.add_edge(edge(source, target, assurance))
    return g


def edge(source: str, target: str, assurance: Assurance = V, **extra: object) -> Edge:
    options: dict[str, object] = {
        "conditions": ("c",) if assurance is C else (),
        "prerequisites": ("p",) if assurance is T else (),
    }
    options.update(extra)
    kind = options.pop("type", EdgeType.CAN_ASSUME)
    return Edge(source, target, kind, assurance, "", (Evidence("e"),), **options)  # type: ignore[arg-type]


def routes(g: Graph, **bounds: int) -> list[tuple[str, Assurance]]:
    result = find_paths(g, ["s"], ["t"], Bounds(**bounds))
    return [("".join(p.nodes), p.assurance) for p in result.paths]


def test_assurance_is_the_weakest_step() -> None:
    assert routes(graph([("s", "a", V), ("a", "b", C), ("b", "t", V)])) == [("sabt", C)]
    assert routes(graph([("s", "a", T), ("a", "b", C), ("b", "t", V)])) == [("sabt", T)]


def test_detour_with_equal_or_lower_assurance_is_dominated() -> None:
    assert routes(graph([("s", "a", V), ("a", "t", V), ("a", "b", V), ("b", "t", V)])) == [("sat", V)]
    assert routes(graph([("s", "a", V), ("a", "t", V), ("a", "b", C), ("b", "t", V)])) == [("sat", V)]


def test_stronger_detour_is_kept_next_to_the_weaker_shortcut() -> None:
    assert routes(graph([("s", "a", V), ("a", "t", C), ("a", "b", V), ("b", "t", V)])) == [
        ("sabt", V),
        ("sat", C),
    ]


def test_independent_routes_are_all_reported() -> None:
    assert routes(graph([("s", "a", V), ("a", "t", V), ("s", "b", V), ("b", "t", V)])) in (
        [("sat", V), ("sbt", V)],
        [("sbt", V), ("sat", V)],
    )


def test_cycles_terminate() -> None:
    assert routes(graph([("s", "a", V), ("a", "b", V), ("b", "a", V), ("b", "t", V)])) == [("sabt", V)]


def test_informational_edges_are_not_walked() -> None:
    g = graph([("s", "a", V), ("t", "a", V)])
    g.add_edge(edge("a", "t", type=EdgeType.CAN_PASS_ROLE_TO, traversable=False))
    assert routes(g) == []


def test_parallel_edges_form_one_step_with_alternatives() -> None:
    g = graph([("s", "t", C)])
    g.add_edge(edge("s", "t", V, technique="other"))
    result = find_paths(g, ["s"], ["t"])
    assert len(result.paths) == 1
    step = result.paths[0].steps[0]
    assert step.edge.assurance is V and len(step.alternatives) == 1


def test_step_limit_is_reported() -> None:
    g = graph([("s", "a", V), ("a", "b", V), ("b", "t", V)])
    result = find_paths(g, ["s"], ["t"], Bounds(max_steps=2))
    assert result.paths == [] and result.limits_hit == {"max_steps"} and not result.complete


def test_pair_limit_is_reported() -> None:
    g = graph([(a, b, V) for i in range(6) for a, b in (("s", f"m{i}"), (f"m{i}", "t"))])
    result = find_paths(g, ["s"], ["t"], Bounds(paths_per_pair=2))
    assert len(result.paths) == 2 and result.truncated == [("s", "t")] and not result.complete


@pytest.mark.parametrize("kwargs", [{"evidence": ()}, {"assurance": C}, {"assurance": T}])
def test_edges_must_state_their_basis(kwargs: dict[str, object]) -> None:
    base = {"evidence": (Evidence("e"),), "assurance": V, **kwargs}
    with pytest.raises(ValueError):
        Edge("a", "b", EdgeType.CAN_ASSUME, summary="", **base)  # type: ignore[arg-type]


def brute_force(g: Graph, max_steps: int) -> dict[tuple[str, ...], Assurance]:
    found: dict[tuple[str, ...], Assurance] = {}

    def walk(nodes: tuple[str, ...], assurance: Assurance) -> None:
        if nodes[-1] == "t":
            found[nodes] = assurance
        if len(nodes) <= max_steps:
            for e in g.outgoing(nodes[-1]):
                if e.target not in nodes:
                    walk((*nodes, e.target), min(assurance, e.assurance))

    walk(("s",), V)
    return found


@pytest.mark.parametrize("seed", range(40))
def test_matches_exhaustive_search_on_random_graphs(seed: int) -> None:
    """With generous limits the engine returns exactly the non-dominated simple paths."""
    rng = random.Random(seed)
    names = ["s", "t", *"abcdef"]
    edges = [
        (a, b, rng.choice([V, V, C, T])) for a, b in itertools.permutations(names, 2) if rng.random() < 0.28
    ]
    g = graph([("s", "a", V), ("f", "t", V), *edges])
    everything = brute_force(g, 7)
    expected = {
        nodes: level
        for nodes, level in everything.items()
        if not any(
            other != nodes
            and set(other) <= set(nodes)
            and (everything[other], -len(other)) >= (level, -len(nodes))
            and (set(other) < set(nodes) or everything[other] > level)
            for other in everything
        )
    }
    result = find_paths(
        g, ["s"], ["t"], Bounds(max_steps=7, paths_per_pair=10_000, arrivals_per_node=100_000)
    )
    actual = {p.nodes: p.assurance for p in result.paths}
    # Two orders over the same nodes with equal assurance are interchangeable; one is kept.
    assert {(frozenset(n), a) for n, a in actual.items()} == {(frozenset(n), a) for n, a in expected.items()}


@pytest.mark.performance
def test_dense_graph_stays_bounded() -> None:
    """A layered graph with 40^8 paths must finish quickly and admit that it was cut off."""
    layers = [["s"], *[[f"n{i}_{j}" for j in range(40)] for i in range(8)], ["t"]]
    g = graph([(a, b, V) for left, right in itertools.pairwise(layers) for a in left for b in right])
    started = time.perf_counter()
    result = find_paths(g, ["s"], ["t"], Bounds(max_steps=12))
    assert time.perf_counter() - started < 10
    assert result.paths and not result.complete
