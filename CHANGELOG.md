# Changelog

## Unreleased

- **Machine-readable conformance test vectors** in `test-vectors/windi-basic-0.2.json` (closes #2): exact requests signed with public test keys and a fixed clock, with the expected status, tier, refusal type and audit fields. `npm run vectors` regenerates the file; a test checks that it is up to date and that the reference gateway passes every case.
- SPEC section 10: new test cases 11 and 12 (Content-Digest); open question on test vectors removed.
- `signRequest` accepts an optional fixed `nonce`, for reproducible test vectors only.

## 0.2.0 - 2026-12-03

Everything below changed since v0.1.0. The specification text is now version 0.2 (draft).

### Breaking changes (update your code)

- `gateway.handle(request)` now returns a promise: use `await gateway.handle(request)`. Handlers may be async (database, remote API); before, an async handler returned an empty `{}` without any error.
- The `Gateway` requires `allowedAuthorities`: the host names it serves. Requests for any other host are refused with `421` before the signature is examined (prevents cross-site replay, SPEC 4.1).
- A policy is refused at start-up if a tier that may use a capability has no rate limit. Before, that tier was unlimited (in the demo, partners on `site-search`). SPEC section 6.
- Signatures must cover `@authority`, `@method` and `@path` by default (SPEC 4.1). Pass `requiredSignedComponents` to choose another set.

### New

- **Content-Digest support** (RFC 9530): request bodies can be bound to the signature by signing `content-digest`. Contributed by DYNOSuprovo (PR #5, closes #1). The digest is checked against the exact bytes received (`GatewayRequest.rawBody`, filled in by `createGatewayServer`), so pretty-printed JSON is accepted.
- Continuous integration (type check, tests, build on Node 20 and 22), issue templates, and a private "Report a vulnerability" link.

### Security fixes

All are covered by tests.

- **Input validation**: unknown-field detection used the `in` operator, so inherited names such as `constructor`, `toString` and `__proto__` slipped through to handlers. Now uses own-property checks (`Object.hasOwn`), also for required fields and handler lookup.
- **Cross-site replay**: the gateway trusted the request's `Host` as the signed `@authority`, so a signature made for site A could be replayed on site B (fixed by `allowedAuthorities`, above).
- **Rate-limit bypass**: the limit key included the operator-signed subject id, so an operator could multiply its quota by rotating subject ids. Limits are now per operator (SPEC 4.3).
- **Rate limiter**: the clean-up could erase a running 1-hour window once 10,000 keys were stored, resetting that quota early. Each window now keeps its own length.

### Documentation

- Reverse-proxy limitation for anonymous rate limiting.
- Public contact address is now gwokmt2q@duck.com (`SECURITY.md`, `CODE_OF_CONDUCT.md`).

## 0.1.0 - 2026-09-30

First experimental draft of the specification and reference implementation.
