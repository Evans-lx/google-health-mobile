import { Pool, type PoolClient } from "pg";

// Neither the connection string nor database errors may reach the OAuth client or logs.
export class StorageUnavailable extends Error {
  constructor() { super("Authorization storage is temporarily unavailable"); }
}

export function createPool(connectionString: string) {
  const pool = new Pool({
    connectionString, max: 2, connectionTimeoutMillis: 10_000,
    idleTimeoutMillis: 10_000, allowExitOnIdle: true
  });
  // pg removes the affected idle connection. Never throw an unhandled 'error' on suspend.
  pool.on("error", () => console.warn('{"event":"storage","outcome":"idle_disconnect"}'));
  return pool;
}

export function initializeOnDemand(initialize: () => Promise<void>) {
  let pending: Promise<void> | undefined;
  return () => {
    pending ??= initialize().catch(() => {
      // A failed first attempt must not poison every later request on this instance.
      pending = undefined;
      throw new StorageUnavailable();
    });
    return pending;
  };
}

export async function transaction<T>(pool: Pool, fn: (db: PoolClient) => Promise<T>): Promise<T> {
  const db = await pool.connect().catch(() => { throw new StorageUnavailable(); });
  let discard = false;
  // While checked out (e.g. waiting for Google's token endpoint with a row
  // lock), the client is not covered by the pool's idle-error listener.
  const disconnected = () => { discard = true; };
  db.on("error", disconnected);
  try {
    await db.query("BEGIN");
    const result = await fn(db);
    if (discard) throw new StorageUnavailable();
    await db.query("COMMIT");
    return result;
  } catch (error) {
    if (!discard) {
      try { await db.query("ROLLBACK"); } catch { discard = true; }
    }
    // Never automatically retry a write whose commit outcome is unknown.
    throw error;
  } finally {
    db.off("error", disconnected);
    db.release(discard);
  }
}
