# SCB v0.1 JSON Schemas

Machine-readable JSON Schema (Draft 2020-12) definitions for the SCB v0.1 data
model ([`spec/sandbox-credential-binding-v0.1.md`](../../spec/sandbox-credential-binding-v0.1.md) §4):

- [`profile.schema.json`](./profile.schema.json) — Credential Profile (§4.2).
- [`authoring-grant.schema.json`](./authoring-grant.schema.json) — Authoring Grant submitted to a host runtime (§4.4).
- [`resolved-grant.schema.json`](./resolved-grant.schema.json) — Self-contained Resolved Proxy Grant admitted by an egress proxy (§4.4).

## Structural vs. semantic checks

The JSON Schemas enforce field names, types, `x-` extension rules, ABNF syntax
patterns (`identifier`, `profile-id`, `host-pattern`, `http-method`, `path-glob`,
`placeholder-prefix`, `files[].mode` integer bounds), and grant-mode placeholder
presence.

Cross-field and security invariants that JSON Schema alone cannot express are
enforced by the admission conformance suite in
[`conformance/v0.1/admission/cases.json`](../../conformance/v0.1/admission/cases.json)
and implemented in [`packages/scb-core/`](../../packages/scb-core/):

- Unique `credentials[].id` within a profile, duplicate placement rejection, and
  non-overlapping `(host, port)` endpoints per authorized credential within a
  single profile (§4.2.3).
- Referential integrity of `endpoints[].credentials` and `bindings` keys against
  `profile.credentials` (including `required: true` enforcement).
- Forbidden framing and hop-by-hop headers (`host`, `authorization`, `:pseudo`, etc.).
- Prefix enforcement (`placeholder_prefix`, default `"scb_ph_v1_"`), body length
  bounds (`22..128`), and non-equality / non-substring checks between
  `placeholder` and `secret.value`.
- Secret character restrictions (no control bytes or non-ASCII in header-based
  placements; no `:` in `authorization_basic_username`; no NUL bytes).
- Guest file path safety (no `..` segments, `\`, or control bytes) and query
  parameter safety (no `&`, `=`, `?`, `#`, whitespace, or control bytes).
- `mode: "inject"` single-placement and placement-kind restriction (§6.1 Step 5).
- Batch-level `scb_grant_conflict` checks (duplicate `grant_id`, duplicate
  `placeholder`, colliding `env[]` names, and colliding `files[].path`).
