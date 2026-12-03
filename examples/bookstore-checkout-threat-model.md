# Threat Model: Bookstore Checkout

**12 threats** - high: 8, medium: 4, low: 0

## Data flow diagram

```mermaid
flowchart LR
  subgraph internet["internet"]
    customer["Customer Browser"]
    psp["Payment Provider Webhook"]
  end
  subgraph dmz["dmz"]
    web(("Storefront Web App"))
  end
  subgraph app_tier["app_tier"]
    api(("Orders API"))
  end
  subgraph data_tier["data_tier"]
    db[("Orders DB")]
  end
  customer -->|"HTTPS (TLS)"| web
  psp -->|"HTTP (plaintext)"| api
  web -->|"HTTPS (TLS)"| api
  api -->|"TCP (plaintext)"| db
```

## Threats (STRIDE)

| ID | Category | Target | Threat | Severity | Mitigation |
|---|---|---|---|---|---|
| T001 | Tampering | Customer Browser -> Storefront Web App | Untrusted input reaches a process | high | Server-side input validation, parameterized queries, output encoding, request size limits. |
| T003 | Spoofing | Payment Provider Webhook -> Orders API | Unauthenticated flow crosses a trust boundary | high | Require strong authentication (OIDC/OAuth 2.0, mTLS for service-to-service). |
| T004 | Information Disclosure | Payment Provider Webhook -> Orders API | Data in transit not encrypted | high | Enforce TLS 1.2+ and HSTS; disable plaintext listeners. |
| T005 | Tampering | Payment Provider Webhook -> Orders API | Untrusted input reaches a process | high | Server-side input validation, parameterized queries, output encoding, request size limits. |
| T007 | Tampering | Storefront Web App -> Orders API | Untrusted input reaches a process | high | Server-side input validation, parameterized queries, output encoding, request size limits. |
| T009 | Information Disclosure | Orders API -> Orders DB | Data in transit not encrypted | high | Enforce TLS 1.2+ and HSTS; disable plaintext listeners. |
| T011 | Elevation of Privilege | Orders API | Admin functions without role-based access control | high | Enforce RBAC/least privilege server-side; deny by default. |
| T012 | Information Disclosure | Orders DB | Sensitive data stored unencrypted | high | Enable encryption at rest with KMS/Key Vault managed keys; restrict key access. |
| T002 | Denial of Service | Customer Browser -> Storefront Web App | Exposed endpoint can be flooded | medium | Rate limiting, WAF rules, autoscaling limits and timeouts. |
| T006 | Denial of Service | Payment Provider Webhook -> Orders API | Exposed endpoint can be flooded | medium | Rate limiting, WAF rules, autoscaling limits and timeouts. |
| T008 | Denial of Service | Storefront Web App -> Orders API | Exposed endpoint can be flooded | medium | Rate limiting, WAF rules, autoscaling limits and timeouts. |
| T010 | Repudiation | Orders API | Security-relevant actions not audit logged | medium | Log authN/authZ events and sensitive actions to a tamper-evident store (SIEM). |

## Rationale

- **T001**: Storefront Web App receives data from the internet zone.
- **T002**: Storefront Web App accepts traffic across a trust boundary.
- **T003**: Flow F2 crosses internet -> app_tier without authentication.
- **T004**: Flow F2 carries ['payment'] over HTTP without encryption.
- **T005**: Orders API receives data from the internet zone.
- **T006**: Orders API accepts traffic across a trust boundary.
- **T007**: Orders API receives data from the dmz zone.
- **T008**: Orders API accepts traffic across a trust boundary.
- **T009**: Flow F4 carries ['pii'] over TCP without encryption.
- **T010**: Orders API does not declare audit_logging.
- **T011**: Orders API exposes admin functions with no RBAC declared.
- **T012**: Orders DB stores ['pii'] without encryption at rest.
