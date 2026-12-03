# threat-model-as-code

Describe a system in YAML and get a **STRIDE threat model**: a data-flow diagram (Mermaid), ranked threats, the rule that raised each one, and a recommended mitigation. Runs in CI so the threat model is reviewed with every design change, not once a year.

> **Portfolio project.** Independently written; the example system is fictional and contains no employer or client architecture. Developed with AI-assisted coding.

## Business problem

Threat modeling workshops produce a diagram and a spreadsheet that go stale the moment the architecture changes. Storing the model next to the code lets engineers update it in the same pull request, and lets AppSec gate merges on unmitigated high-severity design risks.

## How it works

```mermaid
flowchart LR
  Y[system.yaml<br/>elements, trust boundaries, flows] --> L[Loader + validation]
  L --> R[STRIDE rule engine]
  R --> M[Markdown report<br/>DFD + threats + rationale]
  R --> G[CI gate --fail-on-high]
```

| STRIDE category | Example rule |
|---|---|
| Spoofing | Flow crosses a trust boundary without authentication |
| Tampering | Untrusted input reaches a process across a boundary |
| Repudiation | Process has no audit logging |
| Information Disclosure | Sensitive data (PII, payment, credentials) unencrypted in transit or at rest |
| Denial of Service | Internet-exposed endpoint; datastore without backups |
| Elevation of Privilege | Admin functions without RBAC |

## Quick start

```bash
pip install -e ".[dev]"
pytest -q
tmac examples/bookstore-checkout.yaml -o threat-model.md
tmac examples/bookstore-checkout.yaml --fail-on-high   # exit 1 if high-severity threats exist
```

## Sample output

Full report: [`examples/bookstore-checkout-threat-model.md`](examples/bookstore-checkout-threat-model.md)

| ID | Category | Target | Threat | Severity |
|---|---|---|---|---|
| T003 | Spoofing | Payment Provider Webhook -> Orders API | Unauthenticated flow crosses a trust boundary | high |
| T004 | Information Disclosure | Payment Provider Webhook -> Orders API | Data in transit not encrypted | high |
| T011 | Elevation of Privilege | Orders API | Admin functions without role-based access control | high |

## Model format

```yaml
elements:
  - {id: api, name: Orders API, type: process, boundary: app_tier,
     properties: {admin_functions: true, rbac: false, audit_logging: true}}
  - {id: db, name: Orders DB, type: datastore, boundary: data_tier,
     properties: {stores: [pii], encrypted_at_rest: true, backups: true}}
flows:
  - {id: F1, source: api, target: db, protocol: TCP, data: [pii], authenticated: true, encrypted: true}
```

Element types: `external_entity`, `process`, `datastore`. Sensitive data labels: `pii`, `phi`, `payment`, `credentials`, `secrets`, `session_token`.

## Security considerations

- YAML is parsed with `yaml.safe_load` (no arbitrary object construction).
- Models are validated: unknown element types, duplicate IDs and dangling flow references fail with exit code 2.

## Limitations and next steps

- Rules are intentionally simple and transparent; they support, not replace, a human-led review.
- Next: OWASP ASVS control mapping, LINDDUN privacy threats, LLM/AI component rules (prompt injection, data leakage per OWASP LLM Top 10), and threat status tracking (mitigated/accepted).

## License

MIT
