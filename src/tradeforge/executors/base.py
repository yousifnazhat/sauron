"""Executor adapter protocol — the load-bearing interface.

Executors never receive open-ended goals. They receive one bounded,
corpus-derived plan item with method-note instructions. Conception stays
in the corpus; execution goes to the fleet.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass
class PlanItem:
    id: str
    title: str
    surface: str
    stage: str
    method_ref: str
    instructions: str
    gate_context: dict = field(default_factory=dict)
    kind: str = "method"


@dataclass
class ItemResult:
    item_id: str
    executor: str
    findings: list[dict] = field(default_factory=list)  # {title, description, evidence_path}
    tested_clean: bool = False
    evidence_paths: list[str] = field(default_factory=list)
    raw_ref: str = ""
    error: str = ""


@runtime_checkable
class Executor(Protocol):
    name: str

    def available(self) -> bool:
        """Is this executor installed and configured on this box?"""
        ...

    def dispatch(self, item: PlanItem) -> ItemResult:
        """Run ONE bounded plan item. Not an open-ended loop."""
        ...
