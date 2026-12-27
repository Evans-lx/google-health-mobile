import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import type { Pool, PoolClient } from "pg";
import { createPool, initializeOnDemand, StorageUnavailable, transaction } from "./storage.js";
import type { Config } from "./config.js";
import { authEvent, constantTimeEqual } from "./auth.js";

const SCOPE = "health.read";
const ACCESS_TOKEN_SECONDS = 60 * 60;
const REFRESH_TOKEN_SECONDS = 30 * 24 * 60 * 60;
const CODE_SECONDS = 5 * 60;

type ClientRecord = { clientId: string; redirectUris: string[]; clientName?: string };
type CodeRecord = {
  codeHash: string; clientId: string; redirectUri: string; codeChallenge: string;
  resource: string; scope: string; expiresAt: number;
};
type TokenRecord = { tokenHash: string; clientId: string; scope: string; resource: string; expiresAt: number };
type Grant = Pick<TokenRecord, "clientId" | "scope" | "resource" | "expiresAt">;
type AccessResult = "valid" | "missing" | "malformed" | "expired" | "unknown" | "binding_mismatch";
type AccessCheck = { outcome: AccessResult | "legacy"; expiresAt?: number };
export type McpConnection = {
  auth_method: "oauth" | "service_token";
  expires_at: string | null;
  storage: "postgres" | "local";
};

export class McpOAuthServer {
  readonly issuer: string;
  readonly resource: string;
  private readonly pool?: Pool;
  private readonly ensureTables = initializeOnDemand(async () => {
    if (this.pool) await initializeTables(this.pool);
  });
  private readonly clients = new Map<string, ClientRecord>();
  private readonly codes = new Map<string, CodeRecord>();
  private readonly accessTokens = new Map<string, TokenRecord>();
  private readonly refreshTokens = new Map<string, TokenRecord>();

  constructor(private readonly config: Config) {
    this.issuer = config.baseUrl;
    this.resource = `${config.baseUrl}/mcp`;
    if (config.databaseUrl) this.pool = createPool(config.databaseUrl);
  }

  async close() { await this.pool?.end(); }
  async prepare() { await this.ensureTables(); }

  protectedResourceMetadata() {
    return {
      resource: this.resource,
      authorization_servers: [this.issuer],
      scopes_supported: [SCOPE],
      bearer_methods_supported: ["header"],
      resource_documentation: `${this.config.baseUrl}/privacy`,
      resource_policy_uri: `${this.config.baseUrl}/privacy`,
      resource_tos_uri: `${this.config.baseUrl}/terms`
    };
  }

  authorizationServerMetadata() {
    return {
      issuer: this.issuer,
      authorization_endpoint: `${this.config.baseUrl}/oauth/authorize`,
      token_endpoint: `${this.config.baseUrl}/oauth/token`,
      registration_endpoint: `${this.config.baseUrl}/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none"],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: [SCOPE],
      authorization_response_iss_parameter_supported: true,
      resource_indicators_supported: true
    };
  }

  async registerClient(body: unknown): Promise<Record<string, unknown>> {
    const input = object(body);
    const redirectUris = stringArray(input.redirect_uris);
    if (redirectUris.length < 1 || redirectUris.length > 10 || !redirectUris.every(validRedirectUri)) {
      throw oauthError("invalid_redirect_uri", "redirect_uris must contain 1-10 HTTPS or localhost URLs", 400);
    }
    if (input.token_endpoint_auth_method != null && input.token_endpoint_auth_method !== "none") {
      throw oauthError("invalid_client_metadata", "Only token_endpoint_auth_method=none is supported", 400);
    }
    const clientId = randomToken(24);
    const client: ClientRecord = {
      clientId,
      redirectUris,
      clientName: typeof input.client_name === "string" ? input.client_name.slice(0, 120) : undefined
    };
    await this.saveClient(client);
    return {
      client_id: clientId,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      client_name: client.clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none"
    };
  }

  async validateAuthorizationRequest(query: Record<string, unknown>): Promise<AuthorizationRequest> {
    const value: AuthorizationRequest = {
      responseType: stringValue(query.response_type),
      clientId: stringValue(query.client_id),
      redirectUri: stringValue(query.redirect_uri),
      codeChallenge: stringValue(query.code_challenge),
      codeChallengeMethod: stringValue(query.code_challenge_method),
      state: stringValue(query.state),
      scope: stringValue(query.scope) || SCOPE,
      resource: stringValue(query.resource) || this.resource
    };
    const client = await this.getClient(value.clientId);
    if (!client) throw oauthError("invalid_client", "Unknown OAuth client", 400);
    if (!client.redirectUris.includes(value.redirectUri)) throw oauthError("invalid_request", "redirect_uri is not registered", 400);
    if (value.responseType !== "code") throw oauthError("unsupported_response_type", "Only response_type=code is supported", 400);
    if (!value.codeChallenge || value.codeChallengeMethod !== "S256") throw oauthError("invalid_request", "PKCE S256 is required", 400);
    if (value.scope.split(/\s+/).some((scope) => scope !== SCOPE)) throw oauthError("invalid_scope", `Only ${SCOPE} is supported`, 400);
    if (value.resource !== this.resource) throw oauthError("invalid_target", "Invalid resource", 400);
    return value;
  }

  async approveAuthorization(request: AuthorizationRequest, personalKey: string): Promise<string> {
    if (!constantTimeEqual(personalKey, this.config.setupToken)) throw oauthError("access_denied", "Invalid personal connection key", 403);
    const code = randomToken(32);
    await this.saveCode({
      codeHash: hash(code), clientId: request.clientId, redirectUri: request.redirectUri,
      codeChallenge: request.codeChallenge, resource: request.resource, scope: request.scope,
      expiresAt: Date.now() + CODE_SECONDS * 1000
    });
    const redirect = new URL(request.redirectUri);
    redirect.searchParams.set("code", code);
    if (request.state) redirect.searchParams.set("state", request.state);
    redirect.searchParams.set("iss", this.issuer);
    return redirect.toString();
  }

  async token(body: unknown, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const input = object(body);
    const grantType = stringValue(input.grant_type);
    if (grantType === "authorization_code" || grantType === "refresh_token") {
      return this.exchange(input, grantType === "refresh_token" ? "refresh" : "code", signal);
    }
    throw oauthError("unsupported_grant_type", "Supported grants: authorization_code, refresh_token", 400);
  }

  async isAccessTokenValid(token: string): Promise<boolean> {
    return (await this.checkAccess(token)).outcome === "valid";
  }

  private async checkAccess(token: string): Promise<AccessCheck> {
    if (!token) return { outcome: "missing" };
    const tokenHash = hash(token);
    let record: Pick<Grant, "resource" | "scope" | "expiresAt"> | undefined;
    if (this.pool) {
      await this.ensureTables();
      const result = await this.pool.query<{ expires_at: Date; expired: boolean; resource: string; scope: string }>(
        "SELECT expires_at, expires_at <= now() AS expired, resource, scope FROM mcp_oauth_tokens WHERE token_hash=$1 AND token_type='access'",
        [tokenHash]);
      const row = result.rows[0];
      if (row?.expired) return { outcome: "expired" };
      if (row) record = { resource: row.resource, scope: row.scope, expiresAt: row.expires_at.getTime() };
    } else record = this.accessTokens.get(tokenHash);
    if (!record) return { outcome: "unknown" };
    if (!(record.expiresAt > Date.now())) return { outcome: "expired" };
    if (record.resource !== this.resource || record.scope !== SCOPE) return { outcome: "binding_mismatch" };
    return { outcome: "valid", expiresAt: record.expiresAt };
  }

  challenge(invalid = false): string {
    const metadata = `Bearer resource_metadata="${this.config.baseUrl}/.well-known/oauth-protected-resource", scope="${SCOPE}"`;
    return invalid ? metadata + ', error="invalid_token"' : metadata;
  }

  requireMcpToken() {
    return async (req: Request, res: Response, next: NextFunction) => {
      try {
        const header = req.header("authorization");
        const token = header?.match(/^Bearer +([^\s,]+)$/i)?.[1] ?? "";
        const validLegacyToken = token.length > 0 && constantTimeEqual(token, this.config.serviceToken);
        const check: AccessCheck = validLegacyToken ? { outcome: "legacy" }
          : header && !token ? { outcome: "malformed" } : await this.checkAccess(token);
        authEvent("bearer", check.outcome);
        if (check.outcome !== "legacy" && check.outcome !== "valid") {
          res.setHeader("WWW-Authenticate", this.challenge(Boolean(token)));
          res.setHeader("Cache-Control", "no-store");
          res.status(401).json({ error: token ? "invalid_token" : "unauthorized" });
          return;
        }
        res.locals.mcp = {
          auth_method: validLegacyToken ? "service_token" : "oauth",
          expires_at: check.expiresAt ? new Date(check.expiresAt).toISOString() : null,
          storage: this.pool ? "postgres" : "local"
        } satisfies McpConnection;
      } catch {
        authEvent("bearer", "unavailable");
        res.setHeader("Retry-After", "3");
        res.status(503).json({ error: "temporarily_unavailable" });
        return;
      }
      next();
    };
  }

  private async exchange(input: Record<string, unknown>, kind: "code" | "refresh", signal?: AbortSignal) {
    const raw = stringValue(kind === "code" ? input.code : input.refresh_token);
    const clientId = stringValue(input.client_id);
    const redirect = stringValue(input.redirect_uri);
    const verifier = stringValue(input.code_verifier);
    const checkAbort = () => {
      if (signal?.aborted) throw oauthError("temporarily_unavailable", "Request was cancelled", 503);
    };
    if (!raw || !clientId || (kind === "code" && (!redirect || !verifier))) {
      authEvent(kind, !clientId ? "missing_client_id" : "invalid_request");
      throw oauthError("invalid_request", kind === "refresh" ? "refresh_token and client_id are required"
        : "code, client_id, redirect_uri and code_verifier are required");
    }
    if (input.resource !== undefined && input.resource !== "" && input.resource !== this.resource) {
      authEvent(kind, "binding_mismatch");
      throw oauthError("invalid_target", "Invalid resource");
    }
    if (input.scope !== undefined && input.scope !== "" && input.scope !== SCOPE) {
      authEvent(kind, "binding_mismatch");
      throw oauthError("invalid_scope", "Invalid scope");
    }

    const key = hash(raw);
    const reject = (reason: "expired" | "unknown" | "client_mismatch" | "binding_mismatch" | "pkce_failed"): never => {
      authEvent(kind, reason);
      throw oauthError("invalid_grant", "Grant is invalid or expired");
    };

    const prepare = (record?: Grant & Partial<Pick<CodeRecord, "redirectUri" | "codeChallenge">>) => {
      checkAbort();
      if (!record) return reject("unknown");
      if (record.expiresAt <= Date.now()) return reject("expired");
      if (record.clientId !== clientId) return reject("client_mismatch");
      if (record.resource !== this.resource || record.scope !== SCOPE) return reject("binding_mismatch");
      if (kind === "code") {
        if (record.redirectUri !== redirect) return reject("binding_mismatch");
        const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
        if (!record.codeChallenge || !constantTimeEqual(challenge, record.codeChallenge)) return reject("pkce_failed");
      }
      return tokenPair(record);
    };

    if (!this.pool) {
      // No await between validation and replacement in the single-process dev store.
      const source = kind === "code" ? this.codes : this.refreshTokens;
      const pair = prepare(source.get(key));
      source.delete(key);
      this.accessTokens.set(pair.access.tokenHash, pair.access);
      this.refreshTokens.set(pair.refresh.tokenHash, pair.refresh);
      return pair.response;
    }

    try {
      checkAbort();
      await this.ensureTables();
      return await transaction(this.pool, async (db) => {
        checkAbort();
        // DELETE locks the row. Rolling back before commit restores the grant,
        // including on a failed binding check or a cancelled cold-start request.
        const grant = await consumeGrant(db, kind, key);
        const pair = prepare(grant);
        await insertPair(db, pair);
        checkAbort();
        return pair.response;
      });
    } catch (error) {
      if (isOAuthError(error)) throw error;
      authEvent(kind, "unavailable");
      throw new StorageUnavailable();
    }
  }

  private async saveClient(client: ClientRecord) {
    if (!this.pool) { this.clients.set(client.clientId, client); return; }
    await this.ensureTables();
    await this.pool.query("INSERT INTO mcp_oauth_clients (client_id, redirect_uris, client_name) VALUES ($1, $2::jsonb, $3)",
      [client.clientId, JSON.stringify(client.redirectUris), client.clientName ?? null]).catch(storageError);
  }

  private async getClient(clientId: string): Promise<ClientRecord | null> {
    if (!this.pool) return this.clients.get(clientId) ?? null;
    await this.ensureTables();
    const result = await this.pool.query<{ client_id: string; redirect_uris: string[]; client_name: string | null }>(
      "SELECT client_id, redirect_uris, client_name FROM mcp_oauth_clients WHERE client_id=$1", [clientId]).catch(storageError);
    const row = result.rows[0];
    return row ? { clientId: row.client_id, redirectUris: row.redirect_uris, clientName: row.client_name ?? undefined } : null;
  }

  private async saveCode(record: CodeRecord) {
    if (!this.pool) { this.codes.set(record.codeHash, record); return; }
    await this.ensureTables();
    await this.pool.query("INSERT INTO mcp_oauth_codes (code_hash, client_id, redirect_uri, code_challenge, resource, scope, expires_at) VALUES ($1,$2,$3,$4,$5,$6,to_timestamp($7))",
      [record.codeHash, record.clientId, record.redirectUri, record.codeChallenge, record.resource, record.scope, record.expiresAt / 1000]).catch(storageError);
  }
}

function storageError(): never { throw new StorageUnavailable(); }

async function consumeGrant(db: PoolClient, kind: "code" | "refresh", key: string) {
  const sql = kind === "code"
    ? "DELETE FROM mcp_oauth_codes WHERE code_hash=$1 RETURNING client_id, scope, resource, expires_at, redirect_uri, code_challenge"
    : "DELETE FROM mcp_oauth_tokens WHERE token_hash=$1 AND token_type='refresh' RETURNING client_id, scope, resource, expires_at";
  const { rows: [row] } = await db.query<{
    client_id: string; scope: string; resource: string; expires_at: Date;
    redirect_uri?: string; code_challenge?: string;
  }>(sql, [key]);
  if (!row) return undefined;
  return {
    clientId: row.client_id, scope: row.scope, resource: row.resource, expiresAt: row.expires_at.getTime(),
    redirectUri: row.redirect_uri, codeChallenge: row.code_challenge
  };
}

function tokenPair({ clientId, scope, resource }: Grant) {
  const accessToken = randomToken(32);
  const refreshToken = randomToken(40);
  const now = Date.now();
  const binding = { clientId, scope, resource };
  return {
    access: { ...binding, tokenHash: hash(accessToken), expiresAt: now + ACCESS_TOKEN_SECONDS * 1000 },
    refresh: { ...binding, tokenHash: hash(refreshToken), expiresAt: now + REFRESH_TOKEN_SECONDS * 1000 },
    response: { access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TOKEN_SECONDS, refresh_token: refreshToken, scope, resource }
  };
}

async function insertPair(db: PoolClient, { access, refresh }: ReturnType<typeof tokenPair>) {
  await db.query(`INSERT INTO mcp_oauth_tokens (token_hash, token_type, client_id, scope, resource, expires_at)
    VALUES ($1, 'access', $3, $4, $5, to_timestamp($6)), ($2, 'refresh', $3, $4, $5, to_timestamp($7))`,
    [access.tokenHash, refresh.tokenHash, access.clientId, access.scope, access.resource, access.expiresAt / 1000, refresh.expiresAt / 1000]);
}

type AuthorizationRequest = {
  responseType: string; clientId: string; redirectUri: string; codeChallenge: string;
  codeChallengeMethod: string; state: string; scope: string; resource: string;
};

type OAuthError = Error & { oauthCode: string; status: number };
export function oauthError(code: string, description: string, status = 400): OAuthError {
  return Object.assign(new Error(description), { oauthCode: code, status });
}
export function isOAuthError(error: unknown): error is OAuthError {
  return error instanceof Error && "oauthCode" in error && "status" in error;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw oauthError("invalid_request", "Expected a JSON object or form body", 400);
  return value as Record<string, unknown>;
}
function stringValue(value: unknown): string { return typeof value === "string" ? value : ""; }
function stringArray(value: unknown): string[] { return Array.isArray(value) && value.every((item) => typeof item === "string") ? value : []; }
function validRedirectUri(value: string): boolean {
  try { const url = new URL(value); return url.protocol === "https:" || (url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname)); }
  catch { return false; }
}
function randomToken(bytes: number): string { return crypto.randomBytes(bytes).toString("base64url"); }
function hash(value: string): string { return crypto.createHash("sha256").update(value).digest("hex"); }

async function initializeTables(pool: Pool): Promise<void> {
  await pool.query(`CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
    client_id text PRIMARY KEY, redirect_uris jsonb NOT NULL, client_name text, created_at timestamptz NOT NULL DEFAULT now()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS mcp_oauth_codes (
    code_hash text PRIMARY KEY, client_id text NOT NULL, redirect_uri text NOT NULL, code_challenge text NOT NULL,
    resource text NOT NULL, scope text NOT NULL, expires_at timestamptz NOT NULL
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS mcp_oauth_tokens (
    token_hash text PRIMARY KEY, token_type text NOT NULL CHECK (token_type IN ('access','refresh')),
    client_id text NOT NULL, scope text NOT NULL, resource text NOT NULL, expires_at timestamptz NOT NULL
  )`);
  await pool.query("DELETE FROM mcp_oauth_codes WHERE expires_at <= now()");
  // Distinguish yesterday's expired bearer from a token never issued here, even
  // after an overnight restart. Expired hashes are never accepted.
  await pool.query("DELETE FROM mcp_oauth_tokens WHERE expires_at <= now() - interval '1 day'");
}
