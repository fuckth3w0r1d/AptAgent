from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

END = "__end__"


@dataclass(slots=True)
class NodeTrace:
    node: str
    elapsed_seconds: float
    status: str = "ok"
    note: str = ""


@dataclass(slots=True)
class GraphRunResult[S]:
    state: S
    traces: list[NodeTrace] = field(default_factory=list)
    aborted_to_fallback: bool = False


class StateGraph[S]:
    def __init__(self) -> None:
        self._nodes: dict[str, Callable[[S], S | None]] = {}
        self._edges: dict[str, str] = {}
        self._cond_edges: dict[str, Callable[[S], str]] = {}
        self._entry: str = ""
        self._fallback: str = ""

    def add_node(self, name: str, fn: Callable[[S], S | None]) -> StateGraph[S]:
        self._nodes[name] = fn
        return self

    def add_edge(self, src: str, dst: str) -> StateGraph[S]:
        self._edges[src] = dst
        return self

    def add_conditional_edges(self, src: str, router: Callable[[S], str]) -> StateGraph[S]:
        self._cond_edges[src] = router
        return self

    def set_entry_point(self, name: str) -> StateGraph[S]:
        self._entry = name
        return self

    def set_fallback_node(self, name: str) -> StateGraph[S]:
        self._fallback = name
        return self

    def run(
        self,
        state: S,
        *,
        max_steps: int = 24,
        should_abort: Callable[[S, str], bool] | None = None,
        outcomes: dict[str, str] | None = None,
    ) -> GraphRunResult[S]:
        if not self._entry or self._entry not in self._nodes:
            raise ValueError(f"Invalid StateGraph entry point: {self._entry!r}")

        traces: list[NodeTrace] = []
        current = self._entry
        aborted = False
        steps = 0

        while current and current != END and steps < max_steps:
            steps += 1
            if (
                should_abort is not None
                and current != self._fallback
                and should_abort(state, current)
            ):
                aborted = True
                if outcomes is not None:
                    traces.append(NodeTrace(node=current, elapsed_seconds=0.0, status=outcomes.get(current, "unsupported")))
                if self._fallback and self._fallback in self._nodes:
                    current = self._fallback
                else:
                    break

            node_fn = self._nodes.get(current)
            if node_fn is None:
                raise KeyError(f"Unknown StateGraph node: {current!r}")

            t0 = time.monotonic()
            try:
                updated = node_fn(state)
                if updated is not None:
                    state = updated
                status = outcomes.get(current, "ok") if outcomes is not None else "ok"
                traces.append(NodeTrace(node=current, elapsed_seconds=round(time.monotonic() - t0, 3), status=status))
            except Exception as err:
                status = "timed_out" if isinstance(err, TimeoutError) else "error"
                if outcomes is not None:
                    outcomes[current] = status
                traces.append(
                    NodeTrace(
                        node=current,
                        elapsed_seconds=round(time.monotonic() - t0, 3),
                        status=status,
                        note=f"{type(err).__name__}: {err}",
                    )
                )
                if self._fallback and current != self._fallback and self._fallback in self._nodes:
                    aborted = True
                    current = self._fallback
                    continue
                raise

            if current in self._cond_edges:
                current = self._cond_edges[current](state)
            else:
                current = self._edges.get(current, END)

        return GraphRunResult(state=state, traces=traces, aborted_to_fallback=aborted)
