import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { fixture, opaque } from "./fixtures.js";

test("HTTP: discovery, DCR, PKCE, token rotation and MCP status expose only safe metadata", async t => {
  const cfg = fixture();
  const env = process.env;
  process.env = {
    NODE_ENV: "test", PUBLIC_URL: cfg.baseUrl, GOOGLE_CLIENT_ID: cfg.googleClientId,
    GOOGLE_CLIENT_SECRET: cfg.googleClientSecret, SERVICE_TOKEN: cfg.serviceToken,
    SETUP_TOKEN: cfg.setupToken, TOKEN_ENCRYPTION_KEY: cfg.encryptionKey.toString("hex")
  };
  const {createApp} = await import("../src/server.js");
  const {app, client, oauth} = createApp();
  process.env = env;
  const upstream = opaque();
  client.store.read = async () => ({access_token: upstream, refresh_token: opaque(), expires_at: 1});
  const events: string[] = [];
  t.mock.method(console, "info", (line: string) => events.push(line));
  const listener = app.listen(0, "127.0.0.1");
  await once(listener, "listening");
  t.after(async () => {
    await new Promise<void>(resolve => listener.close(() => resolve()));
    await oauth.close();
    await client.store.close();
  });
  const address = listener.address();
  assert.ok(address && typeof address === "object");
  const base = "http://127.0.0.1:" + address.port;
  const post = (path: string, payload: object, bearer?: string) =>
    fetch(base + path, { method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        ...(bearer ? { Authorization: "Bearer " + bearer } : {}) }, body: JSON.stringify(payload) });
  const health = await (await fetch(base + "/health")).json() as {started_at: string};
  assert.ok(Number.isFinite(Date.parse(health.started_at)));
  const meta = await (await fetch(base + "/.well-known/oauth-authorization-server")).json() as Record<string, unknown>;
  assert.deepEqual(meta.scopes_supported, ["health.read"]);
  assert.deepEqual(meta.token_endpoint_auth_methods_supported, ["none"]);
  const redirect_uri = "https://client.example.test/callback";
  const reg = await post("/oauth/register", {redirect_uris: [redirect_uri], token_endpoint_auth_method: "none"});
  assert.equal(reg.status, 201);
  const {client_id} = await reg.json() as {client_id: string};
  const verifier = opaque();
  const grant = await post("/oauth/authorize", {response_type:"code", client_id, redirect_uri,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method:"S256",
    resource: oauth.resource, scope:"health.read", personal_key:cfg.setupToken, state:opaque()});
  assert.equal(grant.status, 303);
  const code = new URL(grant.headers.get("Location")!).searchParams.get("code")!;
  const tokenRequest = (fields: Record<string,string>) => fetch(base+"/oauth/token", {
    method:"POST", body:new URLSearchParams(fields), redirect:"manual"
  });
  const exchange = await tokenRequest({grant_type:"authorization_code", client_id, code,
    code_verifier:verifier, redirect_uri, resource:oauth.resource});
  assert.equal(exchange.status, 200);
  assert.equal(exchange.headers.get("Cache-Control"), "no-store");
  const pair = await exchange.json() as Record<string,string>;
  const refresh = {grant_type:"refresh_token", client_id, refresh_token:pair.refresh_token};
  const response = await tokenRequest(refresh);
  assert.equal(response.status, 200);
  const rotated = await response.json() as Record<string,string>;
  assert.equal(rotated.scope, "health.read");
  assert.ok(rotated.refresh_token !== pair.refresh_token);
  assert.equal((await tokenRequest(refresh)).status, 400);
  const status = (bearer?: string) => post("/mcp", {jsonrpc:"2.0", id:1, method:"tools/call",
    params:{name:"google_health_status",arguments:{}}}, bearer);
  assert.equal((await status()).status, 401);
  const bad = await status(opaque());
  assert.equal(bad.status, 401);
  assert.match(bad.headers.get("www-authenticate") ?? "", /error="invalid_token"/);
  const ok = await status(rotated.access_token);
  assert.equal(ok.status, 200);
  const result = await ok.json() as {result:{structuredContent:{
    connected: boolean; expires_at: string; mcp: { auth_method:string; storage:string; expires_at:string; server_started_at:string }
  }}};
  const content = result.result.structuredContent;
  assert.equal(content.connected, true);
  assert.equal(content.expires_at, new Date(1000).toISOString());
  assert.equal(content.mcp.auth_method, "oauth");
  assert.equal(content.mcp.storage, "local");
  assert.equal(content.mcp.server_started_at, health.started_at);
  assert.ok(Date.parse(content.mcp.expires_at) > Date.now());
  const legacy = await (await status(cfg.serviceToken)).json() as typeof result;
  assert.equal(legacy.result.structuredContent.mcp.auth_method, "service_token");
  assert.equal(legacy.result.structuredContent.mcp.expires_at, null);
  const output = JSON.stringify([result, legacy, events]);
  for (const secret of [verifier, code, upstream, cfg.serviceToken, cfg.setupToken, cfg.googleClientSecret,
      pair.access_token, pair.refresh_token, rotated.access_token, rotated.refresh_token, client_id]) {
    assert.ok(!output.includes(secret));
  }
});
