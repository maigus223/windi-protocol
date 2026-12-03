// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MAIGUS

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Gateway, MemoryAudit, type Handlers } from "../src/index.js";
import { buildVectors, serializeVectors, VECTORS_PATH, type VectorFile } from "../scripts/generate-vectors.js";

const committed = readFileSync(VECTORS_PATH, "utf8");
const vectors = JSON.parse(committed) as VectorFile;

test("vectors: the committed file is up to date (run `npm run vectors` after changing it)", () => {
  assert.equal(committed, serializeVectors(buildVectors()));
});

/** A fresh gateway configured only from the vector file, as another implementation would be. */
function freshGateway() {
  const audit = new MemoryAudit();
  const handlers: Handlers = {};
  for (const c of vectors.gateway.policy.capabilities) handlers[c.id] = () => ({ ok: true });
  const gateway = new Gateway({
    policy: vectors.gateway.policy,
    operators: vectors.gateway.operators,
    lists: vectors.gateway.lists,
    handlers,
    audit,
    ipSalt: "vectors",
    allowedAuthorities: vectors.gateway.allowed_authorities,
    requiredSignedComponents: vectors.gateway.required_signed_components,
    now: () => vectors.now * 1000,
  });
  return { gateway, audit };
}

for (const c of vectors.cases) {
  test(`vector ${c.id}: ${c.description}`, async () => {
    const { gateway, audit } = freshGateway();
    for (const [i, { request, expect }] of c.steps.entries()) {
      const where = `case ${c.id}, step ${i + 1}`;
      const raw = request.body === undefined ? undefined : Buffer.from(request.body, "utf8");
      const res = await gateway.handle({
        method: request.method,
        path: request.path,
        authority: request.authority,
        headers: request.headers,
        ...(raw ? { body: JSON.parse(raw.toString("utf8")) as unknown, rawBody: raw } : {}),
        remoteAddress: request.remote_address,
      });
      assert.equal(res.status, expect.status, `${where}: status`);
      const body = res.body as Record<string, unknown>;
      if (expect.problem) assert.ok(String(body["type"]).endsWith(`/${expect.problem}`), `${where}: problem type`);
      for (const [k, v] of Object.entries(expect.body_includes ?? {})) assert.deepEqual(body[k], v, `${where}: body.${k}`);
      for (const [k, v] of Object.entries(expect.headers_include ?? {})) assert.equal(res.headers[k], v, `${where}: header ${k}`);
      const entry = audit.entries.at(-1) as unknown as Record<string, unknown> | undefined;
      assert.ok(entry, `${where}: an audit entry is written`);
      assert.equal(audit.entries.length, i + 1, `${where}: exactly one audit entry per request`);
      assert.equal(entry["tier"], expect.tier, `${where}: tier`);
      for (const [k, v] of Object.entries(expect.audit)) assert.deepEqual(entry[k], v, `${where}: audit.${k}`);
    }
  });
}
