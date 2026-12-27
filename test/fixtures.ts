import { createHash, randomBytes } from "node:crypto";
import type { Config } from "../src/config.js";
import type { McpOAuthServer } from "../src/mcp-oauth.js";

export const opaque = () => randomBytes(32).toString("base64url");

export function fixture(databaseUrl?: string): Config {
  const baseUrl = "https://health.example.test";
  return {
    databaseUrl, baseUrl, port: 0, googleClientId: opaque(), googleClientSecret: opaque(),
    serviceToken: opaque(), setupToken: opaque(), encryptionKey: randomBytes(32),
    tokenFile: "/unused/in-database-tests", redirectUri: baseUrl + "/oauth/google/callback", scopes: []
  };
}

export async function registration(oauth: McpOAuthServer) {
  const redirect_uri = "https://client.example.test/oauth/callback";
  const registered = await oauth.registerClient({ redirect_uris: [redirect_uri], token_endpoint_auth_method: "none" });
  const verifier = opaque();
  const query = {
    response_type: "code", client_id: String(registered.client_id), redirect_uri,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256", state: opaque(), scope: "health.read", resource: oauth.resource
  };
  return { query, verifier };
}

export async function authorization(oauth: McpOAuthServer, cfg: Config, reg: Awaited<ReturnType<typeof registration>>) {
  const request = await oauth.validateAuthorizationRequest(reg.query);
  const location = new URL(await oauth.approveAuthorization(request, cfg.setupToken));
  return {
    grant_type: "authorization_code", client_id: reg.query.client_id, redirect_uri: reg.query.redirect_uri,
    code: location.searchParams.get("code"), code_verifier: reg.verifier, resource: oauth.resource
  };
}

export function refresh(client_id: string, pair: Record<string, unknown>) {
  return { grant_type: "refresh_token", client_id, refresh_token: String(pair.refresh_token) };
}
