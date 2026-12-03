# Changelog

## Unreleased

- **Content-Digest support** (RFC 9530): request bodies can be bound to the signature by signing `content-digest`. Contributed by DYNOSuprovo (PR #5, closes #1).
- The digest is checked against the exact bytes received (`GatewayRequest.rawBody`, filled in by `createGatewayServer`), so pretty-printed JSON is accepted. Covered by a test that goes through the HTTP server.

## Review fixes (after v0.1.0)

Security-relevant fixes found during a code review. All are covered by new tests (8, 9, 9b, 10).

- **Input validation**: unknown-field detection used the `in` operator, so inherited names such as `constructor`, `toString` and `__proto__` slipped through to handlers. Now uses own-property checks (`Object.hasOwn`), also for required fields and handler lookup.
- **Cross-site replay**: the gateway trusted the request's `Host` as the signed `@authority`, so a signature made for site A could be replayed on site B. The `Gateway` now requires `allowedAuthorities` and refuses other hosts with `421` before looking at the signature. **Breaking:** new required config field.
- **Rate-limit bypass**: the limit key included the operator-signed subject id, so an operator could multiply its quota by rotating subject ids. Limits are now per operator (SPEC 4.3).
- Documentation: reverse-proxy limitation for anonymous rate limiting.
