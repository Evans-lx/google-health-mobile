import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { Pool } from "pg";
import { EncryptedTokenStore } from "../src/crypto-store.js";
import { McpOAuthServer } from "../src/mcp-oauth.js";
import { StorageUnavailable } from "../src/storage.js";
import { authorization, fixture, opaque, refresh, registration } from "./fixtures.js";

// Never use the service's DATABASE_URL for tests. All DDL is scoped to a random
// schema on a disposable local database, including synthetic write failures.
const endpoint = process.env.TEST_DATABASE_URL;
test("PostgreSQL: two OAuth layers survive recreation, errors, cancellation and concurrent rotation",
  { skip: !endpoint && "requires a disposable local TEST_DATABASE_URL" }, async t => {
    const url = new URL(endpoint!);
    assert.ok(["localhost", "127.0.0.1", "[::1]"].includes(url.hostname));
    assert.match(url.pathname, /^\/google_health_test[a-z0-9_]*$/);
    assert.ok(["postgresql:", "postgres:"].includes(url.protocol));
    for (const [key, value] of url.searchParams) assert.ok(key === "host" && value.startsWith("/"));
    const schema = "test_gh_" + randomBytes(8).toString("hex");
    const admin = new Pool({ connectionString: url.href, max: 1 });
    await admin.query("CREATE SCHEMA " + schema);
    url.searchParams.set("options", "-c search_path=" + schema);
    const db = new Pool({connectionString: url.href, max: 2});
    const cfg = fixture(url.href);
    const instances = new Set<{ close(): Promise<void> }>();
    function track<T extends { close(): Promise<void> }>(instance: T): T {
      instances.add(instance);
      return instance;
    }
    async function stop(instance: { close(): Promise<void> }) {
      await instance.close();
      instances.delete(instance);
    }
    const start = () => track(new McpOAuthServer(cfg));
    const google = () => track(new EncryptedTokenStore(cfg.tokenFile, cfg.encryptionKey, cfg.databaseUrl));
    t.after(async () => {
      await Promise.all(Array.from(instances, i => i.close()));
      await db.end();
      try { await admin.query("DROP SCHEMA " + schema + " CASCADE"); } finally { await admin.end(); }
    });
    assert.ok((await db.query("SELECT current_schema() AS s")).rows[0].s === schema);

    const a = start();
    const reg = await registration(a);
    await stop(a);
    const b = start();
    const code = await authorization(b, cfg, reg);
    await stop(b);
    const c = start();
    await assert.rejects(c.token({...code, code_verifier: opaque()}), {oauthCode: "invalid_grant"});
    const blockWrite = async () => {
      await db.query("ALTER TABLE mcp_oauth_tokens ADD CONSTRAINT fail_synthetic_write CHECK (token_type <> 'refresh') NOT VALID");
    };
    const allowWrite = async () => {
      await db.query("ALTER TABLE mcp_oauth_tokens DROP CONSTRAINT fail_synthetic_write");
    };
    await blockWrite();
    await assert.rejects(c.token(code), StorageUnavailable);
    await allowWrite();
    const pair = await c.token(code);
    await assert.rejects(c.token(code), {oauthCode: "invalid_grant"});
    const req = refresh(code.client_id, pair);
    const prior = { access_token: opaque(), refresh_token: opaque(), expires_at: 1 };
    const store = google();
    await store.write(prior);
    const [tokens, googleRow] = await Promise.all([
      db.query("SELECT token_hash FROM mcp_oauth_tokens"),
      db.query("SELECT envelope::text FROM oauth_tokens")
    ]);
    assert.equal(tokens.rowCount, 2);
    assert.ok(tokens.rows.every(r => /^[a-f0-9]{64}$/.test(r.token_hash)));
    assert.ok(!googleRow.rows[0].envelope.includes(prior.refresh_token));
    assert.ok(!googleRow.rows[0].envelope.includes(prior.access_token));
    await stop(store);
    await stop(c);

    const left = start(), right = start();
    assert.equal(await left.isAccessTokenValid(String(pair.access_token)), true);
    assert.equal(await right.isAccessTokenValid(String(pair.access_token)), true);
    const g1 = google(), g2 = google();
    assert.ok((await g1.read())?.refresh_token === prior.refresh_token);
    const next = {access_token: opaque(), refresh_token: opaque(), expires_at: 100};
    let exchanges = 0;
    const exchange = async () => { exchanges++; return next; };
    const updated = await Promise.all([g1.refreshIfCurrent(prior, exchange), g2.refreshIfCurrent(prior, exchange)]);
    assert.equal(exchanges, 1);
    assert.ok(updated.every(r => r.refresh_token === next.refresh_token));
    await assert.rejects(g2.refreshIfCurrent(next, async () => { throw new Error("synthetic"); }), /synthetic/);
    assert.ok((await g1.read())?.refresh_token === next.refresh_token);

    await db.query("UPDATE mcp_oauth_tokens SET expires_at = now() - interval '13 hours' WHERE token_type='access'");
    assert.equal(await left.isAccessTokenValid(String(pair.access_token)), false);
    await assert.rejects(left.token({...req, client_id: opaque()}), {oauthCode: "invalid_grant"});
    await blockWrite();
    await assert.rejects(left.token(req), StorageUnavailable);
    await allowWrite();
    assert.equal((await db.query("SELECT 1 FROM mcp_oauth_tokens WHERE token_type='refresh'")).rowCount, 1);

    const lock = await db.connect();
    const controller = new AbortController();
    let pending: ReturnType<typeof left.token>;
    try {
      await lock.query("BEGIN");
      await lock.query("SELECT 1 FROM mcp_oauth_tokens WHERE token_type='refresh' FOR UPDATE");
      pending = left.token(req, controller.signal);
      await lock.query("SELECT pg_sleep(0.05)");
      controller.abort();
      await lock.query("ROLLBACK");
    } finally { lock.release(true); }
    await assert.rejects(pending, {status: 503});
    const results = await Promise.allSettled([left.token(req), right.token(req)]);
    assert.equal(results.filter(r => r.status === "fulfilled").length, 1);
    const ok = results.find(r => r.status === "fulfilled");
    assert.ok(ok && ok.status === "fulfilled");
    assert.ok(ok.value.refresh_token !== req.refresh_token);
    const again = start();
    assert.equal(await again.isAccessTokenValid(String(ok.value.access_token)), true);
    await assert.rejects(again.token(req), {oauthCode: "invalid_grant"});
    const nextPair = await again.token(refresh(code.client_id, ok.value));
    const other = track(new McpOAuthServer({...cfg, baseUrl: "https://other.example.test"}));
    assert.equal(await other.isAccessTokenValid(String(nextPair.access_token)), false);
    await assert.rejects(other.token(refresh(code.client_id, nextPair)), {oauthCode:"invalid_grant"});
    assert.equal(await again.isAccessTokenValid(String(nextPair.access_token)), true);
    await db.query("UPDATE mcp_oauth_tokens SET expires_at = now() - interval '1 second' WHERE token_type='refresh'");
    await assert.rejects(again.token(refresh(code.client_id, nextPair)), {oauthCode: "invalid_grant"});
  });
