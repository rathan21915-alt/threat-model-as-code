from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

VALID_TYPES = {"external_entity", "process", "datastore"}


class ModelError(ValueError):
    pass


@dataclass
class Element:
    id: str
    name: str
    type: str
    boundary: str = "internal"
    properties: dict = field(default_factory=dict)


@dataclass
class Flow:
    id: str
    source: str
    target: str
    protocol: str = "unknown"
    data: list[str] = field(default_factory=list)
    authenticated: bool = False
    encrypted: bool = False


@dataclass
class SystemModel:
    name: str
    elements: dict[str, Element]
    flows: list[Flow]

    def crosses_boundary(self, flow: Flow) -> bool:
        return self.elements[flow.source].boundary != self.elements[flow.target].boundary


def load(path: str | Path) -> SystemModel:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ModelError(f"Cannot read model {path}: {exc}") from exc
    if not isinstance(raw, dict) or "elements" not in raw:
        raise ModelError("Model must define 'elements'")
    elements: dict[str, Element] = {}
    for e in raw["elements"]:
        if e.get("type") not in VALID_TYPES:
            raise ModelError(f"Element {e.get('id')} has invalid type {e.get('type')!r}")
        if e["id"] in elements:
            raise ModelError(f"Duplicate element id {e['id']}")
        elements[e["id"]] = Element(**e)
    flows = []
    for f in raw.get("flows", []):
        for end in (f.get("source"), f.get("target")):
            if end not in elements:
                raise ModelError(f"Flow {f.get('id')} references unknown element {end!r}")
        flows.append(Flow(**f))
    return SystemModel(raw.get("name", "Unnamed system"), elements, flows)
