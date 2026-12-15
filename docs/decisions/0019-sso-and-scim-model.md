# ADR-0019: SSO and SCIM model

- **Status:** Accepted (built in Phase 6)
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §4.4

## Context

Enterprises need IdP integration without giving an IdP any key material.

## Decision

OIDC/SAML sign the person into the control-plane account only and never hold or derive keys. The IdP subject is bound to the identity key by a signed challenge at first login; the authority stores only a keyed hash of the subject. `/scim/v2` creates a PendingMembership (no keys, no access) for Contributor and Observer only; a Branch Lead or higher completes it with a signed Add MembershipEvent after the person registered a device and KeyPackages. Deprovisioning proposes device revocation and a Remove. IdP groups map to Teams and to ranks up to Maintainer; Branch Lead and above never come from the IdP.

## Consequences

SCIM cannot escalate privilege beyond Maintainer by construction.
