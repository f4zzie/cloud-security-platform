"""Bounded search for attack paths.

For every start the search expands partial paths best first: strongest weakest-link
assurance, then fewest steps. Both can only get worse along a path, so the first K arrivals
at a node are its K best paths, and each node is expanded at most K times. That bounds the
work to O(K x edges) per start however many paths exist. Results that were cut off are
reported, never hidden.
"""

from __future__ import annotations

import bisect
import hashlib
import heapq
import itertools
from collections.abc import Iterable
from dataclasses import dataclass, field

from attack_paths.graph import Assurance, Edge, EdgeType, Graph, Node, NodeType

DIRECT_GRANTS = frozenset({EdgeType.HAS_ADMIN, EdgeType.CAN_READ, EdgeType.CAN_WRITE})
IDENTITY_STARTS = frozenset({NodeType.USER, NodeType.IDENTITY_PROVIDER})
_PREFERENCE = {t: i for i, t in enumerate(EdgeType)}


@dataclass(frozen=True)
class Bounds:
    max_steps: int = 10
    paths_per_pair: int = 4
    arrivals_per_node: int = 12


@dataclass(frozen=True)
class Step:
    """One hop: the strongest edge between two nodes and the parallel alternatives."""

    edge: Edge
    alternatives: tuple[Edge, ...] = ()


@dataclass(frozen=True)
class Path:
    start: str
    target: str
    steps: tuple[Step, ...]

    @property
    def assurance(self) -> Assurance:
        return min(s.edge.assurance for s in self.steps)

    @property
    def nodes(self) -> tuple[str, ...]:
        return (self.start, *(s.edge.target for s in self.steps))

    @property
    def key(self) -> str:
        """Stable identity across scans: the sequence of nodes."""
        return hashlib.sha256("\x1f".join(self.nodes).encode()).hexdigest()[:16]

    @property
    def pair(self) -> tuple[str, str]:
        return self.start, self.target


@dataclass
class SearchResult:
    paths: list[Path] = field(default_factory=list)
    implied: list[Path] = field(default_factory=list)  # targets that anyone can use directly anyway
    truncated: list[tuple[str, str]] = field(default_factory=list)  # pairs with more paths than kept
    limits_hit: set[str] = field(default_factory=set)  # names of bounds that cut the search

    # Count queue work separately from actual traversal. These never control the search.
    popped: int = 0
    expansions: int = 0

    @property
    def complete(self) -> bool:
        return not self.truncated and not self.limits_hit


def _hops(graph: Graph) -> dict[str, list[Step]]:
    """Collapse parallel edges, strongest first."""
    out: dict[str, list[Step]] = {}
    for source in graph.nodes:
        groups: dict[str, list[Edge]] = {}
        for edge in graph.outgoing(source):
            if edge.traversable:
                groups.setdefault(edge.target, []).append(edge)
        steps = []
        for edges in groups.values():
            edges.sort(key=lambda e: (-e.assurance, _PREFERENCE[e.type], e.technique))
            steps.append(Step(edges[0], tuple(edges[1:])))
        if steps:
            out[source] = steps
    return out


def _useful_nodes(hops: dict[str, list[Step]], targets: Iterable[str]) -> set[str]:
    """Nodes from which some target can be reached."""
    incoming: dict[str, list[str]] = {}
    for source, steps in hops.items():
        for step in steps:
            incoming.setdefault(step.edge.target, []).append(source)
    seen = set(targets)
    queue = list(seen)
    while queue:
        for source in incoming.get(queue.pop(), []):
            if source not in seen:
                seen.add(source)
                queue.append(source)
    return seen


def find_paths(
    graph: Graph, starts: Iterable[str], targets: Iterable[str], bounds: Bounds | None = None
) -> SearchResult:
    bounds = bounds or Bounds()
    wanted = {t for t in targets if t in graph.nodes}
    hops = _hops(graph)
    useful = _useful_nodes(hops, wanted)
    result = SearchResult()
    for start in starts:
        if start in useful and start in graph.nodes:
            _search(graph.nodes[start], graph, hops, useful, wanted, bounds, result)
    _separate_implied(result, graph)
    result.paths.sort(key=lambda p: (-p.assurance, len(p.steps), p.key))
    return result


def _separate_implied(result: SearchResult, graph: Graph) -> None:
    """Set aside paths that say nothing beyond what an internet path already says.

    * If anyone can use a target directly, longer ways to it from anywhere are implied.
    * If anyone can walk a path, naming a narrower group that also can is implied.

    They are kept, because closing the public access leaves them in place and the effect of
    that fix must not be overstated.
    """
    public: dict[str, Assurance] = {}
    from_internet: dict[tuple[str, ...], Assurance] = {}
    for path in result.paths:
        if graph.nodes[path.start].type is NodeType.INTERNET:
            from_internet[path.nodes[1:]] = path.assurance
            if len(path.steps) == 1:
                public[path.target] = path.assurance
    shown: list[Path] = []
    for path in result.paths:
        start = graph.nodes[path.start].type
        limits = []
        if path.target in public and not (start is NodeType.INTERNET and len(path.steps) == 1):
            limits.append(public[path.target])
        if (
            start in (NodeType.IDENTITY_PROVIDER, NodeType.EXTERNAL_ACCOUNT)
            and path.nodes[1:] in from_internet
        ):
            limits.append(from_internet[path.nodes[1:]])
        hidden = bool(limits) and path.assurance <= max(limits)
        (result.implied if hidden else shown).append(path)
    result.paths = shown


def _search(
    start: Node,
    graph: Graph,
    hops: dict[str, list[Step]],
    useful: set[str],
    targets: set[str],
    bounds: Bounds,
    result: SearchResult,
) -> None:
    counter = itertools.count()
    arrivals: dict[str, int] = {}
    kept: dict[str, list[Path]] = {}
    queued: dict[str, list[tuple[int, int]]] = {}  # per node, the best K arrivals so far, in order
    heap: list[tuple[int, int, int, str, tuple[Step, ...]]] = [
        (-Assurance.VALIDATED, 0, next(counter), start.id, ())
    ]
    while heap:
        negative, length, _, node, steps = heapq.heappop(heap)
        result.popped += 1
        arrivals[node] = arrivals.get(node, 0) + 1
        if node in targets and steps and _reportable(start, steps):
            path = Path(start.id, node, steps)
            paths = kept.setdefault(node, [])
            if not any(_dominates(other, path) for other in paths):
                if len(paths) < bounds.paths_per_pair:
                    paths.append(path)
                elif path.pair not in result.truncated:
                    result.truncated.append(path.pair)
        if node not in hops:
            continue
        if arrivals[node] > bounds.arrivals_per_node:
            result.limits_hit.add("arrivals_per_node")
            continue
        if length >= bounds.max_steps:
            result.limits_hit.add("max_steps")
            continue
        result.expansions += 1
        visited = {start.id, *(s.edge.target for s in steps)}
        for step in hops.get(node, []):
            following = step.edge.target
            if following in visited or following not in useful:
                continue
            weakest = -min(-negative, int(step.edge.assurance))
            if following not in targets:
                # Whatever has K arrivals ahead of it would be dropped when its turn comes. Dropping it
                # now gives the same result with a queue that is shorter by orders of magnitude.
                ahead = queued.setdefault(following, [])
                if len(ahead) == bounds.arrivals_per_node:
                    if (weakest, length + 1) >= ahead[-1]:
                        result.limits_hit.add("arrivals_per_node")
                        continue
                    ahead.pop()
                bisect.insort(ahead, (weakest, length + 1))
            heapq.heappush(heap, (weakest, length + 1, next(counter), following, (*steps, step)))
    for paths in kept.values():
        result.paths.extend(paths)


def _reportable(start: Node, steps: tuple[Step, ...]) -> bool:
    """A single direct grant to a named identity is access by design, not an attack path."""
    return not (start.type in IDENTITY_STARTS and len(steps) == 1 and steps[0].edge.type in DIRECT_GRANTS)


def _dominates(better: Path, worse: Path) -> bool:
    """``better`` is at least as assured and visits a subset of the nodes of ``worse``."""
    return better.assurance >= worse.assurance and set(better.nodes) <= set(worse.nodes)
