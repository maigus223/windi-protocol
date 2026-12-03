// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MAIGUS

import assert from "node:assert/strict";
import { test } from "node:test";
import type { AddressInfo } from "node:net";
import {
  signRequest,
  validatePolicy,
  computeContentDigest,
  verifyContentDigest,
  verifyWebBotAuth,
  Gateway,
  createGatewayServer,
  type GatewayRequest,
  type Policy,
} from "../src/index.js";
import { buildDemo, demoPolicy, demoHandlers } from "../examples/demo-site.js";
import { RateLimiter } from "../src/ratelimit.js";

const AUTHORITY = "site.test";
let clock = 1_800_000_000_000;
const now = () => clock;

function setup() {
  clock += 10_000; // fresh window for each test
  return buildDemo(now);
}

function req(capability: string, body: unknown, headers: Record<string, string> = {}, path?: string): GatewayRequest {
  return { method: "POST", path: path ?? `/windi/invoke/${capability}`, authority: AUTHORITY, headers, body, remoteAddress: "203.0.113.9" };
}

function signed(key: Parameters<typeof signRequest>[0]["privateKey"], keyid: string, capability: string, extra: Partial<Parameters<typeof signRequest>[0]> = {}) {
  return signRequest({ authority: AUTHORITY, path: `/windi/invoke/${capability}`, privateKey: key, keyid, created: Math.floor(now() / 1000), ...extra });
}

// Spec section 10 test cases -------------------------------------------------

test("1. unsigned request to a verified capability is refused with a structured refusal", async () => {
  const { gateway } = setup();
  const res = await gateway.handle(req("article-full", {}));
  assert.equal(res.status, 403);
  assert.equal(res.headers["content-type"], "application/problem+json");
  const b = res.body as Record<string, unknown>;
  assert.equal(b["your_tier"], "anonymous");
  assert.equal(b["required_tier"], "verified");
  assert.deepEqual(b["available_capabilities"], ["public-articles", "site-search"]);
});

test("2. valid signature, operator on verified list, read capability", async () => {
  const { gateway, audit, keys } = setup();
  const res = await gateway.handle(req("article-full", {}, signed(keys.verifiedKey, "verified-key-1", "article-full")));
  assert.equal(res.status, 200);
  const e = audit.entries.at(-1)!;
  assert.equal(e.tier, "verified");
  assert.equal(e.operator_id, "verified-ai");
  assert.equal(e.capability_id, "article-full");
  assert.equal(e.domain, "news");
  assert.equal(e.outcome, "allowed");
});

test("3. valid signature, operator not on any list, is anonymous", async () => {
  const { gateway, audit, keys } = setup();
  const res = await gateway.handle(req("catalog-query", {}, signed(keys.strangerKey, "stranger-key-1", "catalog-query")));
  assert.equal(res.status, 403);
  assert.equal(audit.entries.at(-1)!.tier, "anonymous");
  assert.equal(audit.entries.at(-1)!.operator_id, "stranger-ai"); // signature was valid, so the operator is known
});

test("4. forged User-Agent and Signature-Agent without a signature stay anonymous", async () => {
  const { gateway, audit } = setup();
  const res = await gateway.handle(req("article-full", {}, { "user-agent": "verified-ai/1.0", "signature-agent": "https://verified-ai.example" }));
  assert.equal(res.status, 403);
  assert.equal(audit.entries.at(-1)!.tier, "anonymous");
  assert.equal(audit.entries.at(-1)!.operator_id, null);
});

test("5. mutating capability requested by verified tier is refused", async () => {
  const { gateway, keys } = setup();
  const res = await gateway.handle(req("request-callback", { topic: "x" }, signed(keys.verifiedKey, "verified-key-1", "request-callback")));
  assert.equal(res.status, 403);
  assert.equal((res.body as Record<string, unknown>)["required_tier"], "partner");
});

test("5b. partner may use the mutating capability", async () => {
  const { gateway, keys } = setup();
  const res = await gateway.handle(req("request-callback", { topic: "x" }, signed(keys.partnerKey, "partner-key-1", "request-callback")));
  assert.equal(res.status, 200);
});

test("6. unknown input field is rejected and nothing executes", async () => {
  const { gateway, audit } = setup();
  const res = await gateway.handle(req("site-search", { q: "hello", admin: true }));
  assert.equal(res.status, 400);
  assert.equal(audit.entries.at(-1)!.reason, "invalid-input");
});

test("7. rate limit exceeded returns 429 with retry_after", async () => {
  const { gateway } = setup();
  const limit = demoPolicy.capabilities.find((c) => c.id === "public-articles")!.rate_limit.anonymous!.max;
  for (let i = 0; i < limit; i++) assert.equal((await gateway.handle(req("public-articles", {}))).status, 200);
  const res = await gateway.handle(req("public-articles", {}));
  assert.equal(res.status, 429);
  assert.ok(Number((res.body as Record<string, unknown>)["retry_after"]) >= 1);
  assert.ok(res.headers["retry-after"]);
});

// Additional security tests ---------------------------------------------------

test("tampered path: signature for one endpoint cannot be replayed on another", async () => {
  const { gateway, keys } = setup();
  const headers = signed(keys.verifiedKey, "verified-key-1", "public-articles");
  const res = await gateway.handle(req("article-full", {}, headers)); // signed for public-articles
  assert.equal(res.status, 403);
});

test("identical signature is rejected as replay", async () => {
  const { gateway, audit, keys } = setup();
  const headers = signed(keys.verifiedKey, "verified-key-1", "article-full");
  assert.equal((await gateway.handle(req("article-full", {}, headers))).status, 200);
  assert.equal((await gateway.handle(req("article-full", {}, headers))).status, 403);
  assert.equal(audit.entries.at(-1)!.tier, "anonymous");
});

test("expired signature is treated as anonymous", async () => {
  const { gateway, keys } = setup();
  const headers = signed(keys.verifiedKey, "verified-key-1", "article-full", { created: Math.floor(now() / 1000) - 3600, ttlSeconds: 60 });
  assert.equal((await gateway.handle(req("article-full", {}, headers))).status, 403);
});

test("signature missing the required @path component is rejected", async () => {
  const { gateway, keys } = setup();
  const headers = signed(keys.verifiedKey, "verified-key-1", "article-full", { bindRequest: false });
  assert.equal((await gateway.handle(req("article-full", {}, headers))).status, 403);
});

test("signature made with an unknown key is anonymous", async () => {
  const { gateway } = setup();
  const { generateKeyPairSync } = await import("node:crypto");
  const rogue = generateKeyPairSync("ed25519").privateKey;
  const headers = signed(rogue, "verified-key-1", "article-full"); // claims a real keyid, wrong private key
  assert.equal((await gateway.handle(req("article-full", {}, headers))).status, 403);
});

test("subject id is used only when covered by the signature", async () => {
  const { gateway, audit, keys } = setup();
  const good = signed(keys.verifiedKey, "verified-key-1", "article-full", { subjectId: "user-abc" });
  await gateway.handle(req("article-full", {}, good));
  assert.equal(audit.entries.at(-1)!.subject_id, "user-abc");

  const unsignedSubject = { ...signed(keys.verifiedKey, "verified-key-1", "article-full"), "ai-subject-id": "someone-else" };
  await gateway.handle(req("article-full", {}, unsignedSubject));
  assert.equal(audit.entries.at(-1)!.subject_id, null);
});

test("audit log never records request-supplied strings", async () => {
  const { gateway, audit } = setup();
  await gateway.handle(req("x", {}, {}, "/windi/invoke/evil\nINJECTED-LINE"));
  await gateway.handle(req("no-such-capability", {}));
  for (const e of audit.entries) {
    assert.equal(e.capability_id, null);
    assert.ok(!JSON.stringify(e).includes("INJECTED"));
    assert.ok(!JSON.stringify(e).includes("203.0.113.9")); // raw IP is hashed
  }
});

test("policy: a mutating capability may not allow the anonymous tier", async () => {
  const bad: Policy = { ...demoPolicy, capabilities: [{ ...demoPolicy.capabilities[0]!, id: "bad", mutating: true, kind: "action" }] };
  assert.throws(() => validatePolicy(bad), /MUST NOT allow the anonymous tier/);
});

test("public policy document exposes capabilities but no rate limits or handlers", async () => {
  const { gateway } = setup();
  const res = await gateway.handle({ method: "GET", path: "/.well-known/windi-policy.json", authority: AUTHORITY, headers: {} });
  assert.equal(res.status, 200);
  const text = JSON.stringify(res.body);
  assert.ok(text.includes("request-callback"));
  assert.ok(!text.includes("rate_limit"));
});

// Regression tests for the review fixes -----------------------------------------

test("8. inherited property names are not accepted as input fields", async () => {
  const { gateway, audit } = setup();
  const body = JSON.parse('{"q":"hi","constructor":1,"toString":2,"__proto__":3}');
  const res = await gateway.handle(req("site-search", body));
  assert.equal(res.status, 400);
  assert.equal(audit.entries.at(-1)!.reason, "invalid-input");
});

test("9. a signature made for another host is refused, and does not burn the replay cache", async () => {
  const { gateway, audit, keys } = setup();
  const other = signRequest({ authority: "site-a.test", path: "/windi/invoke/article-full", privateKey: keys.verifiedKey, keyid: "verified-key-1", created: Math.floor(now() / 1000) });
  const res = await gateway.handle({ method: "POST", path: "/windi/invoke/article-full", authority: "site-a.test", headers: other, body: {}, remoteAddress: "203.0.113.9" });
  assert.equal(res.status, 421);
  assert.equal(audit.entries.at(-1)!.reason, "wrong-authority");
  assert.equal(audit.entries.at(-1)!.tier, "anonymous");
  // The same signature, if it was really meant for this site, still works once.
  const mine = signed(keys.verifiedKey, "verified-key-1", "article-full");
  assert.equal((await gateway.handle(req("article-full", {}, mine))).status, 200);
});

test("9b. host comparison is case-insensitive", async () => {
  const { gateway, keys } = setup();
  const h = signed(keys.verifiedKey, "verified-key-1", "article-full");
  const res = await gateway.handle({ ...req("article-full", {}, h), authority: "SITE.test" });
  assert.equal(res.status, 200);
});

test("10. rotating signed subject ids does not multiply an operator's quota", async () => {
  const { gateway, keys } = setup();
  const max = demoPolicy.capabilities.find((c) => c.id === "article-full")!.rate_limit.verified!.max;
  let allowed = 0;
  for (let i = 0; i < max + 20; i++) {
    const h = signed(keys.verifiedKey, "verified-key-1", "article-full", { subjectId: `user-${i}` });
    if ((await gateway.handle(req("article-full", {}, h))).status === 200) allowed++;
  }
  assert.equal(allowed, max);
});

// Content-Digest tests --------------------------------------------------------

test("content-digest: valid signature with Content-Digest covering body allows request", async () => {
  const { gateway, audit, keys } = setup();
  const body = { topic: "urgent-billing" };
  const headers = signed(keys.partnerKey, "partner-key-1", "request-callback", { body });
  assert.ok(headers["content-digest"]);
  assert.ok(headers["signature-input"]!.includes('"content-digest"'));

  const res = await gateway.handle(req("request-callback", body, headers));
  assert.equal(res.status, 200);
  assert.equal(audit.entries.at(-1)!.tier, "partner");
  assert.equal(audit.entries.at(-1)!.outcome, "allowed");
});

test("content-digest: tampered body with valid signature is rejected (content-digest mismatch)", async () => {
  const { gateway, audit, keys, operators } = setup();
  const originalBody = { topic: "legitimate-topic" };
  const headers = signed(keys.partnerKey, "partner-key-1", "request-callback", { body: originalBody });

  const tamperedBody = { topic: "malicious-injected-topic" };
  const tamperedReq = req("request-callback", tamperedBody, headers);

  // Gateway drops caller to anonymous tier and refuses access
  const res = await gateway.handle(tamperedReq);
  assert.equal(res.status, 403);
  assert.equal(audit.entries.at(-1)!.tier, "anonymous");

  // Direct verification result explicitly reports content-digest-mismatch
  const verifyResult = verifyWebBotAuth(tamperedReq, operators, { now: Math.floor(now() / 1000) });
  assert.equal(verifyResult.valid, false);
  assert.equal(verifyResult.reason, "content-digest-mismatch");
});

test("content-digest: tampered body AND tampered Content-Digest header is rejected as bad signature", async () => {
  const { gateway, audit, keys, operators } = setup();
  const originalBody = { topic: "legitimate-topic" };
  const headers = signed(keys.partnerKey, "partner-key-1", "request-callback", { body: originalBody });

  // Attacker tampers with body AND recomputes Content-Digest to match the tampered body
  const tamperedBody = { topic: "malicious-injected-topic" };
  const tamperedHeaders = {
    ...headers,
    "content-digest": computeContentDigest(tamperedBody),
  };
  const tamperedReq = req("request-callback", tamperedBody, tamperedHeaders);

  const res = await gateway.handle(tamperedReq);
  assert.equal(res.status, 403);
  assert.equal(audit.entries.at(-1)!.tier, "anonymous");

  // Signature verification fails because content-digest component was signed with the private key
  const verifyResult = verifyWebBotAuth(tamperedReq, operators, { now: Math.floor(now() / 1000) });
  assert.equal(verifyResult.valid, false);
  assert.equal(verifyResult.reason, "bad-signature");
});

test("content-digest: gateway requiring content-digest rejects signatures missing the component", async () => {
  const { keys, operators, audit } = setup();
  const strictGateway = new Gateway({
    policy: demoPolicy,
    operators,
    lists: { verified: ["verified-ai"], partner: ["partner-ai"] },
    handlers: demoHandlers,
    audit,
    ipSalt: "test-salt",
    allowedAuthorities: [AUTHORITY],
    requiredSignedComponents: ["@authority", "@method", "@path", "content-digest"],
    now,
  });

  // Signed without body -> no content-digest component
  const headersWithoutDigest = signed(keys.partnerKey, "partner-key-1", "request-callback", { signBody: false });
  const res = await strictGateway.handle(req("request-callback", { topic: "hello" }, headersWithoutDigest));
  assert.equal(res.status, 403);

  // Signed with body -> has content-digest component
  const headersWithDigest = signed(keys.partnerKey, "partner-key-1", "request-callback", { body: { topic: "hello" } });
  const resAllowed = await strictGateway.handle(req("request-callback", { topic: "hello" }, headersWithDigest));
  assert.equal(resAllowed.status, 200);
});

test("content-digest: unit digest computation matches RFC 9530 standard vector and supports sha-512", async () => {
  // Empty content standard RFC 9530 sha-256 test vector
  const emptyDigest = computeContentDigest("");
  assert.equal(emptyDigest, "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:");
  assert.ok(verifyContentDigest(emptyDigest, ""));
  assert.ok(verifyContentDigest(emptyDigest, Buffer.alloc(0)));

  // String payload
  const strDigest = computeContentDigest("hello world");
  assert.ok(verifyContentDigest(strDigest, "hello world"));
  assert.ok(!verifyContentDigest(strDigest, "hello world modified"));

  // Object payload
  const obj = { a: 1, b: "test" };
  const objDigest = computeContentDigest(obj);
  assert.ok(verifyContentDigest(objDigest, obj));
  assert.ok(!verifyContentDigest(objDigest, { a: 1, b: "different" }));

  // SHA-512 algorithm
  const sha512Digest = computeContentDigest("test-payload", "sha-512");
  assert.ok(sha512Digest.startsWith("sha-512=:"));
  assert.ok(verifyContentDigest(sha512Digest, "test-payload"));
});


test("content-digest: checked over the exact bytes received by the HTTP server (pretty-printed JSON)", async () => {
  const allowed: string[] = [];
  const { gateway, keys } = buildDemo(undefined, allowed);
  const server = createGatewayServer(gateway);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const authority = `127.0.0.1:${(server.address() as AddressInfo).port}`;
    allowed.push(authority);
    const path = "/windi/invoke/request-callback";
    const url = `http://${authority}${path}`;
    // Pretty-printed JSON: spaces and newlines that JSON.stringify of the parsed body would not reproduce.
    const raw = JSON.stringify({ topic: "hello" }, null, 2) + "\n";
    const sign = () => signRequest({ authority, path, privateKey: keys.partnerKey, keyid: "partner-key-1", body: raw });

    const ok = await fetch(url, { method: "POST", headers: { "content-type": "application/json", ...sign() }, body: raw });
    assert.equal(ok.status, 200);

    // Same JSON value, different bytes: the digest no longer matches, so the caller is anonymous.
    const reformatted = JSON.stringify({ topic: "hello" });
    const bad = await fetch(url, { method: "POST", headers: { "content-type": "application/json", ...sign() }, body: reformatted });
    assert.equal(bad.status, 403);
    assert.equal(((await bad.json()) as Record<string, unknown>)["your_tier"], "anonymous");
  } finally {
    server.close();
  }
});

// Rate limiter ----------------------------------------------------------------

test("rate limiter: clean-up of short windows never resets a longer window", async () => {
  const limiter = new RateLimiter();
  const hourly = { max: 1, windowSeconds: 3600 };
  const perMinute = { max: 5, windowSeconds: 60 };
  assert.equal(limiter.hit("action|op:partner-ai", hourly, 0), null);
  assert.notEqual(limiter.hit("action|op:partner-ai", hourly, 0), null);
  // Fill the limiter past its clean-up threshold with per-minute keys, 61 seconds later.
  for (let i = 0; i < 10_001; i++) limiter.hit(`read|ip:${i}`, perMinute, 61_000);
  // The hourly window is still running, so the caller must still be refused.
  assert.notEqual(limiter.hit("action|op:partner-ai", hourly, 61_000), null);
});

test("policy: every tier allowed to use a capability must have a rate limit", async () => {
  const cap = demoPolicy.capabilities.find((c) => c.id === "article-full")!;
  const noPartnerLimit: Policy = { ...demoPolicy, capabilities: [{ ...cap, rate_limit: { verified: { max: 30, windowSeconds: 60 } } }] };
  assert.throws(() => validatePolicy(noPartnerLimit), /article-full.*partner/);
  const noLimitAtAll: Policy = { ...demoPolicy, capabilities: [{ ...cap, rate_limit: {} }] };
  assert.throws(() => validatePolicy(noLimitAtAll), /article-full.*verified/);
});

test("demo: partners are rate-limited on site-search too", async () => {
  const { gateway, keys } = setup();
  const max = demoPolicy.capabilities.find((c) => c.id === "site-search")!.rate_limit.partner?.max;
  assert.ok(max, "site-search must declare a partner limit");
  let allowed = 0;
  for (let i = 0; i < max + 5; i++) {
    const h = signed(keys.partnerKey, "partner-key-1", "site-search");
    if ((await gateway.handle(req("site-search", { q: "x" }, h))).status === 200) allowed++;
  }
  assert.equal(allowed, max);
});

test("by default a signature must cover @authority, @method and @path", async () => {
  const { keys, operators, audit } = setup();
  const defaultGateway = new Gateway({
    policy: demoPolicy,
    operators,
    lists: { verified: ["verified-ai"], partner: ["partner-ai"] },
    handlers: demoHandlers,
    audit,
    ipSalt: "test-salt",
    allowedAuthorities: [AUTHORITY],
    now, // no requiredSignedComponents: the default applies
  });
  // Signed over @authority only: could be replayed on any endpoint of the site, so not trusted.
  const loose = signRequest({ authority: AUTHORITY, path: "/windi/invoke/article-full", privateKey: keys.verifiedKey, keyid: "verified-key-1", created: Math.floor(now() / 1000), bindRequest: false });
  assert.equal((await defaultGateway.handle(req("article-full", {}, loose))).status, 403);
  // Bound to method and path: accepted.
  assert.equal((await defaultGateway.handle(req("article-full", {}, signed(keys.verifiedKey, "verified-key-1", "article-full")))).status, 200);
});

// Asynchronous handlers -------------------------------------------------------

test("async handlers: the gateway waits for the result", async () => {
  const { operators, audit } = setup();
  const handlers = { ...demoHandlers, "public-articles": async () => [{ title: "From the database" }] };
  const g = new Gateway({ policy: demoPolicy, operators, lists: { verified: [], partner: [] }, handlers, audit, ipSalt: "s", allowedAuthorities: [AUTHORITY], now });
  const res = await g.handle(req("public-articles", {}));
  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { capability: "public-articles", result: [{ title: "From the database" }] });
  assert.ok(audit.entries.at(-1)!.bytes_returned > 20);
});

test("async handlers: a rejected promise becomes a 500 and is logged", async () => {
  const { operators, audit } = setup();
  const handlers = { ...demoHandlers, "public-articles": async () => { throw new Error("database down: secret detail"); } };
  const g = new Gateway({ policy: demoPolicy, operators, lists: { verified: [], partner: [] }, handlers, audit, ipSalt: "s", allowedAuthorities: [AUTHORITY], now });
  const res = await g.handle(req("public-articles", {}));
  assert.equal(res.status, 500);
  assert.ok(!JSON.stringify(res.body).includes("secret detail"));
  assert.equal(audit.entries.at(-1)!.reason, "handler-error");
});
