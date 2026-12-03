// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MAIGUS

/**
 * Builds the machine-readable conformance test vectors (SPEC section 10).
 *
 *   npm run vectors      writes test-vectors/windi-basic-0.2.json
 *
 * Everything is deterministic: fixed test keys (derived from public seeds), a fixed clock and
 * fixed nonces, so the same file comes out every time. test/vectors.test.ts checks that the
 * committed file is up to date and that the reference gateway passes every case.
 *
 * The expected results below are written by hand from the specification. They are NOT recorded
 * from the gateway's output, so the vectors really test the implementation.
 */

import { createHash, createPrivateKey, type KeyObject } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { signRequest } from "../src/sign.js";
import { DEFAULT_SIGNED_COMPONENTS } from "../src/signature.js";
import type { OperatorDirectory, Policy, TierLists } from "../src/types.js";
import { demoPolicy } from "../examples/demo-site.js";

export const VECTORS_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "../test-vectors/windi-basic-0.2.json");

const NOW = 1_800_000_000; // seconds since epoch, the gateway's clock for every case
const AUTHORITY = "site.test";
const REMOTE_ADDRESS = "192.0.2.10"; // documentation range (RFC 5737)

// ---------------------------------------------------------------- test keys

interface TestKey {
  operator: string;
  keyid: string;
  seed_source: string;
  private_jwk: { kty: "OKP"; crv: "Ed25519"; d: string; x: string };
}

/** Ed25519 key from a 32-byte seed = SHA-256 of a public string. Anyone can rebuild it. */
function testKey(operator: string, keyid: string): { key: KeyObject; info: TestKey } {
  const seedSource = `windi test vector key ${keyid}`;
  const seed = createHash("sha256").update(seedSource).digest();
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const jwk = key.export({ format: "jwk" }) as { kty: "OKP"; crv: "Ed25519"; d: string; x: string };
  return { key, info: { operator, keyid, seed_source: seedSource, private_jwk: { kty: "OKP", crv: "Ed25519", d: jwk.d, x: jwk.x } } };
}

const VERIFIED = testKey("verified-ai", "verified-key-1");
const PARTNER = testKey("partner-ai", "partner-key-1");
const STRANGER = testKey("stranger-ai", "stranger-key-1");
const KEYS = [VERIFIED, PARTNER, STRANGER];

// ---------------------------------------------------------------- vector types

export interface VectorRequest {
  method: string;
  path: string;
  authority: string;
  headers: Record<string, string>;
  /** Raw body, to send byte for byte. Absent: no body. */
  body?: string;
  remote_address: string;
}

export interface VectorExpect {
  status: number;
  /** Tier written in the audit entry. */
  tier: "anonymous" | "verified" | "partner";
  /** Fields that the response body must contain with these exact values. */
  body_includes?: Record<string, unknown>;
  /** Last segment of the problem "type" URI (refusals only). */
  problem?: string;
  /** Response headers that must be present with these values (lower-case names). */
  headers_include?: Record<string, string>;
  /** Fields that the audit entry for this request must contain with these exact values. */
  audit: Record<string, unknown>;
}

export interface VectorCase {
  id: string;
  spec_case: number | null;
  description: string;
  steps: { request: VectorRequest; expect: VectorExpect }[];
}

export interface VectorFile {
  name: string;
  spec_version: string;
  warning: string;
  how_to_run: string[];
  now: number;
  gateway: {
    allowed_authorities: string[];
    required_signed_components: string[];
    policy: Policy;
    operators: OperatorDirectory;
    lists: TierLists;
  };
  test_keys: TestKey[];
  cases: VectorCase[];
}

// ---------------------------------------------------------------- helpers

const invokePath = (cap: string) => `/windi/invoke/${cap}`;

function request(cap: string, opts: { body?: string; headers?: Record<string, string>; authority?: string } = {}): VectorRequest {
  return {
    method: "POST",
    path: invokePath(cap),
    authority: opts.authority ?? AUTHORITY,
    headers: { "content-type": "application/json", ...(opts.headers ?? {}) },
    ...(opts.body !== undefined ? { body: opts.body } : {}),
    remote_address: REMOTE_ADDRESS,
  };
}

function signed(
  k: { key: KeyObject; info: TestKey },
  cap: string,
  nonce: string,
  opts: { signedBody?: string; subjectId?: string; authority?: string } = {},
): Record<string, string> {
  return signRequest({
    authority: opts.authority ?? AUTHORITY,
    method: "POST",
    path: invokePath(cap),
    privateKey: k.key,
    keyid: k.info.keyid,
    created: NOW,
    ttlSeconds: 300,
    nonce,
    ...(opts.signedBody !== undefined ? { body: opts.signedBody } : {}),
    ...(opts.subjectId !== undefined ? { subjectId: opts.subjectId } : {}),
  });
}

const PUBLIC = ["public-articles", "site-search"];
const VERIFIED_CAPS = ["public-articles", "site-search", "article-full", "catalog-query"];

const audit = (fields: Record<string, unknown>) => ({ subject_id: null, ...fields });

// ---------------------------------------------------------------- cases

function buildCases(): VectorCase[] {
  const cases: VectorCase[] = [];

  cases.push({
    id: "1",
    spec_case: 1,
    description: "Unsigned request to a verified capability: structured refusal listing what is available.",
    steps: [{
      request: request("article-full", { body: "{}" }),
      expect: {
        status: 403, tier: "anonymous", problem: "tier-too-low",
        body_includes: { your_tier: "anonymous", required_tier: "verified", available_capabilities: PUBLIC },
        audit: audit({ tier: "anonymous", operator_id: null, capability_id: "article-full", domain: "news", outcome: "denied", reason: "tier-too-low", bytes_returned: 0 }),
      },
    }],
  });

  cases.push({
    id: "2",
    spec_case: 2,
    description: "Valid signature, operator on the verified list, read capability.",
    steps: [{
      request: request("article-full", { body: "{}", headers: signed(VERIFIED, "article-full", "vector-2") }),
      expect: {
        status: 200, tier: "verified",
        body_includes: { capability: "article-full" },
        audit: audit({ tier: "verified", operator_id: "verified-ai", capability_id: "article-full", domain: "news", outcome: "allowed" }),
      },
    }],
  });

  cases.push({
    id: "3",
    spec_case: 3,
    description: "Valid signature from an operator on no list: tier anonymous (the operator is still logged).",
    steps: [{
      request: request("catalog-query", { body: "{}", headers: signed(STRANGER, "catalog-query", "vector-3") }),
      expect: {
        status: 403, tier: "anonymous", problem: "tier-too-low",
        body_includes: { your_tier: "anonymous", required_tier: "verified", available_capabilities: PUBLIC },
        audit: audit({ tier: "anonymous", operator_id: "stranger-ai", capability_id: "catalog-query", domain: "catalog", outcome: "denied", reason: "tier-too-low" }),
      },
    }],
  });

  cases.push({
    id: "4",
    spec_case: 4,
    description: "User-Agent and Signature-Agent claim a known operator, but there is no signature: tier anonymous.",
    steps: [{
      request: request("article-full", { body: "{}", headers: { "user-agent": "verified-ai/1.0", "signature-agent": "https://verified-ai.example" } }),
      expect: {
        status: 403, tier: "anonymous", problem: "tier-too-low",
        body_includes: { your_tier: "anonymous" },
        audit: audit({ tier: "anonymous", operator_id: null, capability_id: "article-full", outcome: "denied", reason: "tier-too-low" }),
      },
    }],
  });

  const topic = '{"topic":"hello"}';
  cases.push({
    id: "5",
    spec_case: 5,
    description: "Mutating capability (min_tier partner) requested by the verified tier.",
    steps: [{
      request: request("request-callback", { body: topic, headers: signed(VERIFIED, "request-callback", "vector-5", { signedBody: topic }) }),
      expect: {
        status: 403, tier: "verified", problem: "tier-too-low",
        body_includes: { your_tier: "verified", required_tier: "partner", available_capabilities: VERIFIED_CAPS },
        audit: audit({ tier: "verified", operator_id: "verified-ai", capability_id: "request-callback", domain: "support", outcome: "denied", reason: "tier-too-low" }),
      },
    }],
  });

  cases.push({
    id: "6",
    spec_case: 6,
    description: "Input with an unknown field: 400, the capability is not executed.",
    steps: [{
      request: request("site-search", { body: '{"q":"hello","admin":true}' }),
      expect: {
        status: 400, tier: "anonymous", problem: "invalid-input",
        audit: audit({ tier: "anonymous", capability_id: "site-search", outcome: "denied", reason: "invalid-input", bytes_returned: 0 }),
      },
    }],
  });

  const okAnon = (cap: string, domain: string): VectorExpect => ({
    status: 200, tier: "anonymous", audit: audit({ tier: "anonymous", operator_id: null, capability_id: cap, domain, outcome: "allowed" }),
  });
  cases.push({
    id: "7",
    spec_case: 7,
    description: "Rate limit exceeded: anonymous limit on public-articles is 5 per 60 s; the 6th request gets 429 with retry_after.",
    steps: [
      ...Array.from({ length: 5 }, () => ({ request: request("public-articles", { body: "{}" }), expect: okAnon("public-articles", "news") })),
      {
        request: request("public-articles", { body: "{}" }),
        expect: {
          status: 429, tier: "anonymous", problem: "rate-limited",
          body_includes: { your_tier: "anonymous", retry_after: 60 },
          headers_include: { "retry-after": "60" },
          audit: audit({ tier: "anonymous", capability_id: "public-articles", outcome: "rate_limited", reason: "rate-limit" }),
        },
      },
    ],
  });

  cases.push({
    id: "8",
    spec_case: 8,
    description: "Input whose field names are inherited JavaScript properties: 400, nothing executed.",
    steps: [{
      request: request("site-search", { body: '{"q":"hi","constructor":1,"toString":2,"__proto__":3}' }),
      expect: {
        status: 400, tier: "anonymous", problem: "invalid-input",
        audit: audit({ tier: "anonymous", capability_id: "site-search", outcome: "denied", reason: "invalid-input" }),
      },
    }],
  });

  cases.push({
    id: "9",
    spec_case: 9,
    description: "Valid signature made for another host (site-a.test), sent with that host: refused with 421 before the signature is examined.",
    steps: [{
      request: request("article-full", { body: "{}", authority: "site-a.test", headers: signed(VERIFIED, "article-full", "vector-9", { authority: "site-a.test" }) }),
      expect: {
        status: 421, tier: "anonymous", problem: "wrong-authority",
        audit: audit({ tier: "anonymous", operator_id: null, capability_id: null, domain: null, outcome: "denied", reason: "wrong-authority" }),
      },
    }],
  });

  const max = demoPolicy.capabilities.find((c) => c.id === "article-full")!.rate_limit.verified!.max; // 30
  cases.push({
    id: "10",
    spec_case: 10,
    description: `Same operator rotating signed subject ids: only ${max} requests in total are allowed (limit per operator).`,
    steps: Array.from({ length: max + 5 }, (_, i) => ({
      request: request("article-full", { body: "{}", headers: signed(VERIFIED, "article-full", `vector-10-${i}`, { subjectId: `subject-${i}` }) }),
      expect: i < max
        ? { status: 200, tier: "verified" as const, audit: audit({ tier: "verified", operator_id: "verified-ai", subject_id: `subject-${i}`, outcome: "allowed" }) }
        : { status: 429, tier: "verified" as const, problem: "rate-limited", audit: audit({ tier: "verified", operator_id: "verified-ai", subject_id: `subject-${i}`, outcome: "rate_limited" }) },
    })),
  });

  cases.push({
    id: "11",
    spec_case: 11,
    description: "Body changed after signing (content-digest covered): the signature is not valid, tier anonymous.",
    steps: [{
      request: request("request-callback", { body: '{"topic":"HELLO"}', headers: signed(PARTNER, "request-callback", "vector-11", { signedBody: topic }) }),
      expect: {
        status: 403, tier: "anonymous", problem: "tier-too-low",
        body_includes: { your_tier: "anonymous", required_tier: "partner" },
        audit: audit({ tier: "anonymous", operator_id: null, capability_id: "request-callback", outcome: "denied", reason: "tier-too-low" }),
      },
    }],
  });

  const pretty = '{\n  "topic": "hello"\n}\n';
  cases.push({
    id: "12",
    spec_case: 12,
    description: "The digest covers the exact bytes: pretty-printed JSON sent as signed is accepted; the same JSON re-encoded is not.",
    steps: [
      {
        request: request("request-callback", { body: pretty, headers: signed(PARTNER, "request-callback", "vector-12-a", { signedBody: pretty }) }),
        expect: { status: 200, tier: "partner", audit: audit({ tier: "partner", operator_id: "partner-ai", capability_id: "request-callback", outcome: "allowed" }) },
      },
      {
        request: request("request-callback", { body: topic, headers: signed(PARTNER, "request-callback", "vector-12-b", { signedBody: pretty }) }),
        expect: {
          status: 403, tier: "anonymous", problem: "tier-too-low",
          audit: audit({ tier: "anonymous", operator_id: null, capability_id: "request-callback", outcome: "denied", reason: "tier-too-low" }),
        },
      },
    ],
  });

  return cases;
}

export function buildVectors(): VectorFile {
  const operators: OperatorDirectory = { operators: {} };
  for (const { info } of KEYS) {
    operators.operators[info.operator] = { keys: { [info.keyid]: { jwk: { kty: "OKP", crv: "Ed25519", x: info.private_jwk.x } } } };
  }
  return {
    name: "Windi-Basic conformance test vectors",
    spec_version: "0.2",
    warning: "The private keys below are PUBLIC TEST KEYS, derived from the published seed_source strings. Never use them to protect anything.",
    how_to_run: [
      "Configure a gateway with the 'gateway' section and a clock fixed at 'now' (seconds since epoch).",
      "Start every case from a fresh gateway: empty rate limiter and replay cache.",
      "Send the steps of a case in order. Send 'body' byte for byte; no 'body' means no request body.",
      "Any handler result is fine for allowed requests; only the status, tier, problem type, listed body fields, listed headers and listed audit fields are checked.",
    ],
    now: NOW,
    gateway: {
      allowed_authorities: [AUTHORITY],
      required_signed_components: [...DEFAULT_SIGNED_COMPONENTS],
      policy: demoPolicy,
      operators,
      lists: { verified: ["verified-ai"], partner: ["partner-ai"] },
    },
    test_keys: KEYS.map((k) => k.info),
    cases: buildCases(),
  };
}

export function serializeVectors(v: VectorFile): string {
  return JSON.stringify(v, null, 2) + "\n";
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  mkdirSync(dirname(VECTORS_PATH), { recursive: true });
  writeFileSync(VECTORS_PATH, serializeVectors(buildVectors()), "utf8");
  console.log(`wrote ${VECTORS_PATH}`);
}
