from __future__ import annotations

from collections import Counter

from .model import SystemModel
from .stride import Threat

SHAPES = {"external_entity": ('["', '"]'), "process": ('(("', '"))'), "datastore": ('[("', '")]')}


def mermaid(m: SystemModel) -> str:
    lines = ["flowchart LR"]
    by_boundary: dict[str, list] = {}
    for e in m.elements.values():
        by_boundary.setdefault(e.boundary, []).append(e)
    for boundary, elems in by_boundary.items():
        lines.append(f'  subgraph {boundary.replace(" ", "_")}["{boundary}"]')
        for e in elems:
            o, c = SHAPES[e.type]
            lines.append(f"    {e.id}{o}{e.name}{c}")
        lines.append("  end")
    for f in m.flows:
        lock = "TLS" if f.encrypted else "plaintext"
        lines.append(f'  {f.source} -->|"{f.protocol} ({lock})"| {f.target}')
    return "\n".join(lines)


def markdown(m: SystemModel, threats: list[Threat]) -> str:
    sev = Counter(t.severity for t in threats)
    out = [f"# Threat Model: {m.name}", "",
           (f"**{len(threats)} threats** - high: {sev.get('high', 0)}, medium: {sev.get('medium', 0)}, "
            f"low: {sev.get('low', 0)}"), "", "## Data flow diagram", "", "```mermaid", mermaid(m), "```", "",
           "## Threats (STRIDE)", "", "| ID | Category | Target | Threat | Severity | Mitigation |",
           "|---|---|---|---|---|---|"]
    order = {"high": 0, "medium": 1, "low": 2}
    for t in sorted(threats, key=lambda t: (order[t.severity], t.id)):
        out.append(f"| {t.id} | {t.category} | {t.target} | {t.title} | {t.severity} | {t.mitigation} |")
    out += ["", "## Rationale", ""] + [f"- **{t.id}**: {t.rationale}" for t in threats]
    return "\n".join(out) + "\n"
