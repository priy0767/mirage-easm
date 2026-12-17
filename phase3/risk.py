"""Stage 5 — deterministic cascade engine. No model is involved.

A node fails if its own event fires, or any dependency edge is real and its target failed.
Edges sharing a redundancy key must all fail. Exact enumeration when at most `exact_limit`
variables are uncertain, else seeded Monte Carlo with common random numbers, so a mitigation
is compared against the baseline on identical draws (no sampling noise in its sign).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping, Optional

import networkx as nx
import numpy as np


@dataclass(frozen=True)
class Edge:
    id: str
    src: str
    dst: str
    p: float
    modes: frozenset
    redundancy: Optional[str] = None


class Cascade:
    def __init__(self, edges, seeds: Mapping[str, Mapping[str, float]], journeys: Mapping[str, float], *,
                 exact_limit=12, samples=50_000, seed=7) -> None:
        self.edges, self.seeds, self.journeys = list(edges), seeds, dict(journeys)
        self.exact_limit, self.samples, self.seed = exact_limit, samples, seed
        self._draws: dict[str, np.ndarray] = {}

    def graph(self, mode: str) -> nx.MultiDiGraph:
        g = nx.MultiDiGraph()
        g.add_nodes_from(self.journeys)
        g.add_edges_from((e.src, e.dst, e.id, {"edge": e}) for e in self.edges if mode in e.modes)
        keep = set(self.journeys)
        for journey in self.journeys:
            keep |= nx.descendants(g, journey)
        return g.subgraph(keep)

    def _variables(self, graph, mode, edge_scale, seed_scale) -> dict[str, float]:
        out = {}
        for _, _, data in graph.edges(data=True):
            e = data["edge"]
            out["e:" + e.id] = e.p * edge_scale.get(e.id, 1.0)
        for node in graph.nodes:
            p = self.seeds.get(node, {}).get(mode, 0.0) * seed_scale.get(node, 1.0)
            if p > 0:
                out["s:" + node] = p
        return out

    def method(self, mode: str) -> str:
        variables = self._variables(self.graph(mode), mode, {}, {})
        return "exact" if sum(0 < p < 1 for p in variables.values()) <= self.exact_limit else "monte_carlo"

    def _draw(self, key: str) -> np.ndarray:
        if key not in self._draws:
            digest = hashlib.sha256(f"{self.seed}:{key}".encode()).digest()
            self._draws[key] = np.random.default_rng(int.from_bytes(digest[:8], "big")).random(self.samples)
        return self._draws[key]

    def journey_probabilities(self, mode, *, edge_scale=None, seed_scale=None, method=None) -> dict[str, float]:
        graph = self.graph(mode)
        variables = self._variables(graph, mode, edge_scale or {}, seed_scale or {})
        method = method or self.method(mode)
        uncertain = sorted(k for k, p in variables.items() if 0 < p < 1)
        if method == "exact":
            n = 1 << len(uncertain)
            index = np.arange(n)
            states, weights = {}, np.ones(n)
            for bit, key in enumerate(uncertain):
                states[key] = ((index >> bit) & 1).astype(bool)
                weights = weights * np.where(states[key], variables[key], 1 - variables[key])
        else:
            n, weights = self.samples, np.full(self.samples, 1.0 / self.samples)
            states = {k: self._draw(k) < variables[k] for k in uncertain}

        def on(key):
            if key in states:
                return states[key]
            return np.full(n, variables.get(key, 0.0) >= 1)

        failed = {node: on("s:" + node).copy() for node in graph.nodes}
        order = list(nx.dfs_postorder_nodes(graph))       # dependencies first: converges in one or two sweeps
        changed = True
        while changed:                                    # least fixed point, so cycles are safe
            changed = False
            for node in order:
                value, groups = failed[node].copy(), {}
                for _, dst, data in graph.out_edges(node, data=True):
                    e = data["edge"]
                    active = on("e:" + e.id)
                    if e.redundancy is None:
                        value |= active & failed[dst]
                    else:
                        groups.setdefault(e.redundancy, []).append((active, failed[dst]))
                for members in groups.values():
                    any_real = np.logical_or.reduce([a for a, _ in members])
                    all_down = np.logical_and.reduce([~a | f for a, f in members])
                    value |= any_real & all_down
                if not np.array_equal(value, failed[node]):
                    failed[node], changed = value, True
        return {j: float(weights[failed[j]].sum()) if j in failed else 0.0 for j in self.journeys}

    def single_point(self, mode: str, node: str) -> list[str]:
        """Journeys that can fail if `node` ALONE fails (every dependency assumed real, no other events)."""
        graph, failed = self.graph(mode), {node}
        changed = node in graph
        while changed:
            changed = False
            for n in graph.nodes:
                if n in failed:
                    continue
                groups: dict = {}
                hit = False
                for _, dst, data in graph.out_edges(n, data=True):
                    e = data["edge"]
                    if e.p <= 0:
                        continue
                    if e.redundancy is None:
                        hit |= dst in failed
                    else:
                        groups.setdefault(e.redundancy, []).append(dst in failed)
                if hit or any(all(g) for g in groups.values()):
                    failed.add(n)
                    changed = True
        return sorted(j for j in self.journeys if j in failed)

    def loss(self, probabilities) -> float:
        return sum(self.journeys[j] * p for j, p in probabilities.items())

    def leverage(self, mode, *, edge_scale=None, seed_scale=None, baseline=None):
        """Leverage(u) = L(G) - L(G | u mitigated). Returns (baseline, mitigated, affected_journeys)."""
        method = self.method(mode)
        base = baseline or self.journey_probabilities(mode, method=method)
        after = self.journey_probabilities(mode, edge_scale=edge_scale, seed_scale=seed_scale, method=method)
        return self.loss(base), self.loss(after), [j for j in base if base[j] - after[j] > 1e-12]
