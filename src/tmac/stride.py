"""Rule-based STRIDE threat generation.

Rules are deliberately transparent so reviewers can see *why* a threat was raised.
"""
from __future__ import annotations

from dataclasses import dataclass

from .model import SystemModel

SENSITIVE = {"pii", "credentials", "payment", "phi", "secrets", "session_token"}


@dataclass
class Threat:
    id: str
    category: str
    target: str
    title: str
    rationale: str
    mitigation: str
    severity: str


def analyze(m: SystemModel) -> list[Threat]:
    threats: list[Threat] = []

    def add(cat, target, title, why, fix, sev):
        threats.append(Threat(f"T{len(threats) + 1:03d}", cat, target, title, why, fix, sev))

    for f in m.flows:
        src, dst = m.elements[f.source], m.elements[f.target]
        label = f"{src.name} -> {dst.name}"
        sensitive = SENSITIVE.intersection(d.lower() for d in f.data)
        crosses = m.crosses_boundary(f)
        if crosses and not f.authenticated:
            add("Spoofing", label, "Unauthenticated flow crosses a trust boundary",
                f"Flow {f.id} crosses {src.boundary} -> {dst.boundary} without authentication.",
                "Require strong authentication (OIDC/OAuth 2.0, mTLS for service-to-service).", "high")
        if not f.encrypted and (crosses or sensitive):
            add("Information Disclosure", label, "Data in transit not encrypted",
                f"Flow {f.id} carries {sorted(sensitive) or f.data} over {f.protocol} without encryption.",
                "Enforce TLS 1.2+ and HSTS; disable plaintext listeners.",
                "high" if sensitive else "medium")
        if crosses and dst.type == "process":
            add("Tampering", label, "Untrusted input reaches a process",
                f"{dst.name} receives data from the {src.boundary} zone.",
                "Server-side input validation, parameterized queries, output encoding, request size limits.",
                "high")
            add("Denial of Service", label, "Exposed endpoint can be flooded",
                f"{dst.name} accepts traffic across a trust boundary.",
                "Rate limiting, WAF rules, autoscaling limits and timeouts.", "medium")

    for e in m.elements.values():
        if e.type == "process":
            if not e.properties.get("audit_logging"):
                add("Repudiation", e.name, "Security-relevant actions not audit logged",
                    f"{e.name} does not declare audit_logging.",
                    "Log authN/authZ events and sensitive actions to a tamper-evident store (SIEM).", "medium")
            if e.properties.get("admin_functions") and not e.properties.get("rbac"):
                add("Elevation of Privilege", e.name, "Admin functions without role-based access control",
                    f"{e.name} exposes admin functions with no RBAC declared.",
                    "Enforce RBAC/least privilege server-side; deny by default.", "high")
        if e.type == "datastore":
            if e.properties.get("stores") and SENSITIVE.intersection(e.properties["stores"]) \
                    and not e.properties.get("encrypted_at_rest"):
                add("Information Disclosure", e.name, "Sensitive data stored unencrypted",
                    f"{e.name} stores {e.properties['stores']} without encryption at rest.",
                    "Enable encryption at rest with KMS/Key Vault managed keys; restrict key access.", "high")
            if not e.properties.get("backups"):
                add("Denial of Service", e.name, "No backup / recovery declared",
                    f"{e.name} has no backups property.", "Automated, tested, immutable backups.", "low")
    return threats
