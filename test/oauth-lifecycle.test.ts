import assert from "node:assert/strict";
import test from "node:test";
import { EventEmitter } from "node:events";
import type { Pool } from "pg";
import type { Request, Response } from "express";
import { getConfig } from "../src/config.js";
import { McpOAuthServer } from "../src/mcp-oauth.js";
import { initializeOnDemand, StorageUnavailable, transaction } from "../src/storage.js";
import { authorization, fixture, opaque, refresh, registration } from "./fixtures.js";

test("invalid client, redirect, PKCE, resource, scope or cancellation never burn the grant", async () => {
  const cfg = fixture();
  const oauth = new McpOAuthServer(cfg);
  const reg = await registration(oauth);
  const code = await authorization(oauth, cfg, reg);
  for (const change of [{ client_id: opaque() }, { redirect_uri: cfg.baseUrl }, { code_verifier: opaque() }]) {
    await assert.rejects(oauth.token({ ...code, ...change }), { oauthCode: "invalid_grant" });
  }
  const pair = await oauth.token(code);
  await assert.rejects(oauth.token(code), { oauthCode: "invalid_grant" });
  const req = refresh(code.client_id, pair);
  await assert.rejects(oauth.token({ ...req, client_id: opaque() }), { oauthCode: "invalid_grant" });
  await assert.rejects(oauth.token({ ...req, scope: "health.write" }), { oauthCode: "invalid_scope" });
  await assert.rejects(oauth.token({ ...req, resource: cfg.baseUrl }), { oauthCode: "invalid_target" });
  await assert.rejects(oauth.token(req, AbortSignal.abort()), { status: 503 });
  const results = await Promise.allSettled([oauth.token(req), oauth.token(req)]);
  assert.equal(results.filter(r => r.status === "fulfilled").length, 1);
  const won = results.find(r => r.status === "fulfilled");
  assert.ok(won && won.status === "fulfilled");
  assert.equal(won.value.scope, "health.read");
  assert.equal(won.value.resource, oauth.resource);
  assert.equal(await oauth.isAccessTokenValid(String(won.value.access_token)), true);
  await assert.rejects(oauth.token(req), { oauthCode: "invalid_grant" });
});

test("simulated morning/evening rotation covers seven days, with no extension of expired credentials", async t => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const cfg = fixture();
  const oauth = new McpOAuthServer(cfg);
  const code = await authorization(oauth, cfg, await registration(oauth));
  let pair = await oauth.token(code);
  assert.equal(pair.expires_in, 3600);
  for (let i = 0; i < 14; i++) {
    now += (i % 2 === 0 ? 13 : 11) * 3_600_000;
    assert.equal(await oauth.isAccessTokenValid(String(pair.access_token)), false);
    const prev = refresh(code.client_id, pair);
    pair = await oauth.token(prev);
    assert.equal(await oauth.isAccessTokenValid(String(pair.access_token)), true);
    assert.ok(pair.refresh_token !== prev.refresh_token);
  }
  now += 30 * 86_400_000;
  await assert.rejects(oauth.token(refresh(code.client_id, pair)), { oauthCode: "invalid_grant" });
});

test("a transient cold-start error is not cached, including concurrent callers", async () => {
  let n = 0;
  const ensure = initializeOnDemand(async () => {
    if (++n === 1) throw new Error(opaque());
  });
  const first = await Promise.allSettled([ensure(), ensure()]);
  assert.ok(first.every(r => r.status === "rejected" && r.reason instanceof StorageUnavailable));
  await Promise.all([ensure(), ensure()]);
  await ensure();
  assert.equal(n, 2);
});

test("losing a checked-out connection aborts the transaction and discards that client", async () => {
  const statements: string[] = [];
  let discarded = false;
  const db = Object.assign(new EventEmitter(), {
    async query(sql: string) { statements.push(sql); },
    release(destroy: boolean) { discarded = destroy; }
  });
  const pool = { connect: async () => db } as unknown as Pool;
  await assert.rejects(transaction(pool, async () => {
    db.emit("error", new Error("synthetic disconnect"));
  }), StorageUnavailable);
  assert.deepEqual(statements, ["BEGIN"]);
  assert.equal(discarded, true);
  assert.equal(db.listenerCount("error"), 0);
});

test("MCP distinguishes missing / invalid bearer, outage and valid token without logging secrets", async t => {
  const cfg = fixture();
  const oauth = new McpOAuthServer(cfg);
  const logs: string[] = [];
  t.mock.method(console, "info", (v: string) => logs.push(v));
  const middleware = oauth.requireMcpToken();
  async function run(header?: string) {
    const headers: Record<string, string> = {};
    let status = 0;
    const res = { locals: {}, setHeader: (k: string, v: string) => { headers[k] = v; },
      status: (s: number) => { status = s; return res; }, json() {} };
    await middleware({ header: () => header } as unknown as Request, res as unknown as Response, () => { status = 200; });
    return { status, headers };
  }
  const empty = await run();
  assert.equal(empty.status, 401);
  assert.doesNotMatch(empty.headers["WWW-Authenticate"], /invalid_token/);
  const unknown = opaque();
  const invalid = await run("Bearer " + unknown);
  assert.equal(invalid.status, 401);
  assert.match(invalid.headers["WWW-Authenticate"], /resource_metadata=.*error="invalid_token"/);
  assert.equal((await run(cfg.serviceToken)).status, 401);
  assert.equal((await run("Bearer " + cfg.serviceToken)).status, 200);
  const code = await authorization(oauth, cfg, await registration(oauth));
  const pair = await oauth.token(code);
  assert.equal((await run("Bearer " + pair.access_token)).status, 200);
  const check = oauth as unknown as { checkAccess(token: string): Promise<string> };
  t.mock.method(check, "checkAccess", async () => { throw new Error(cfg.googleClientSecret); });
  const outage = await run("Bearer " + pair.access_token);
  assert.equal(outage.status, 503);
  assert.equal(outage.headers["WWW-Authenticate"], undefined);
  assert.equal(outage.headers["Retry-After"], "3");
  for (const secret of [unknown, cfg.serviceToken, cfg.googleClientSecret, code.code, pair.access_token, pair.refresh_token]) {
    assert.ok(!logs.join("").includes(String(secret)));
  }
});

test("Render with or without a custom domain refuses ephemeral OAuth storage", () => {
  const original = process.env;
  try {
    process.env = { TOKEN_ENCRYPTION_KEY: fixture().encryptionKey.toString("hex"), PUBLIC_URL: "https://example.onrender.com" };
    assert.throws(getConfig, /DATABASE_URL/);
    process.env.PUBLIC_URL = "https://custom.example.test";
    process.env.RENDER = "true";
    assert.throws(getConfig, /DATABASE_URL/);
  } finally { process.env = original; }
});
