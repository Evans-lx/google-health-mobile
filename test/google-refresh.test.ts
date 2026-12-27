import assert from "node:assert/strict";
import test from "node:test";
import { GoogleHealthClient } from "../src/google-health.js";
import type { GoogleToken } from "../src/crypto-store.js";
import { fixture, opaque } from "./fixtures.js";

function memoryStore() {
  const client = new GoogleHealthClient(fixture());
  let stored: GoogleToken = { access_token: opaque(), refresh_token: opaque(),
    scope: "googlehealth.activity_and_fitness.readonly", expires_at: Math.floor(Date.now()/1000) + 3600 };
  client.store.read = async () => ({ ...stored });
  client.store.write = async next => { stored = next; };
  return { client, current: () => stored };
}
const day = (v: { year: number; month: number; day: number }) => Date.UTC(v.year, v.month - 1, v.day);
const DAY = 86_400_000;

test("dailyRollUp chunks a 90-day range, follows page tokens and never skips or duplicates dates", async t => {
  const { client } = memoryStore();
  const windows: number[] = [];
  t.mock.method(globalThis, "fetch", async (_url: string, req: RequestInit) => {
    const body = JSON.parse(String(req.body));
    const start = day(body.range.start.date), end = day(body.range.end.date);
    assert.equal((end - start) / DAY, body.pageSize);
    assert.ok(body.pageSize <= 14 && body.pageSize > 0);
    assert.equal(body.windowSizeDays, 1);
    if (!body.pageToken) windows.push(body.pageSize);
    const points = Array.from({length: body.pageSize}, (_, i) => end - (i + 1) * DAY);
    const token = String(start);
    if (!body.pageToken) return Response.json({ rollupDataPoints: points.slice(0, 2), nextPageToken: token });
    assert.equal(body.pageToken, token);
    return Response.json({ rollupDataPoints: points.slice(2) });
  });
  for (const type of ["total-calories", "heart-rate", "active-minutes"]) {
    windows.length = 0;
    const result = await client.query(type, "2025-10-01", "2025-12-29") as { rollupDataPoints: number[] };
    assert.deepEqual(windows, [14, 14, 14, 14, 14, 14, 6]);
    assert.deepEqual(result.rollupDataPoints, Array.from({length: 90}, (_,i) => Date.UTC(2025,11,29)-i*DAY));
    assert.equal(Object.hasOwn(result, "nextPageToken"), false);
  }
  await assert.rejects(client.query("total-calories", "2025-10-01", "2025-12-30"), /90 days/);
});

test("the 14-day boundary and an empty page are handled without fabricating observations", async t => {
  const { client } = memoryStore();
  const pages: number[] = [];
  t.mock.method(globalThis, "fetch", async (_: string, req: RequestInit) => {
    pages.push(JSON.parse(String(req.body)).pageSize);
    return Response.json({});
  });
  for (const end of ["14", "15"]) {
    assert.deepEqual(await client.query("total-calories", "2025-12-01", "2025-12-" + end), { rollupDataPoints: [] });
  }
  await client.query("steps", "2025-03-01", "2025-04-04");
  assert.deepEqual(pages, [14, 14, 1, 35]);
});

test("repeated page tokens or a failed later page fail the whole query without upstream payloads", async t => {
  const { client } = memoryStore();
  const marker = opaque();
  let count = 0;
  t.mock.method(globalThis, "fetch", async () => {
    count++;
    return count <= 3 ? Response.json({ nextPageToken: marker }) : Response.json({ message: marker }, { status: 403 });
  });
  await assert.rejects(client.query("total-calories", "2025-01-01", "2025-02-03"), /pagination/);
  await assert.rejects(client.query("total-calories", "2025-01-01", "2025-02-03"),
    (e: Error) => e.message.includes("403") && !e.message.includes(marker));
  assert.equal(count, 4);
});

test("summary uses a single Google refresh and retains an omitted scope and refresh token", async t => {
  const { client, current } = memoryStore();
  current().expires_at = 1;
  const prev = { ...current() };
  let refreshCount = 0, reads = 0;
  const access = opaque();
  t.mock.method(globalThis, "fetch", async (url: string, req: RequestInit) => {
    if (url.startsWith("https://oauth2.googleapis.com/")) {
      refreshCount++;
      assert.ok((req.body as URLSearchParams).get("refresh_token") === prev.refresh_token);
      return Response.json({ access_token: access, expires_in: 3600 });
    }
    reads++;
    assert.ok(new Headers(req.headers).get("Authorization") === "Bearer " + access);
    return Response.json({});
  });
  const summary = await client.summary("2025-12-01", "2025-12-02");
  assert.equal(refreshCount, 1);
  assert.equal(reads, 7);
  assert.ok(!JSON.stringify(summary).includes("unavailable"));
  assert.equal(current().scope, prev.scope);
  assert.ok(current().refresh_token === prev.refresh_token);
  assert.ok(current().access_token === access);
});

test("Google 401 is retried once, and a failed refresh can recover without overwriting credentials", async t => {
  const { client, current } = memoryStore();
  const initial = { ...current() };
  const access = opaque(), refresh = opaque(), marker = opaque();
  let refreshCount = 0, calls = 0;
  t.mock.method(globalThis, "fetch", async (url: string) => {
    if (url.startsWith("https://oauth2.googleapis.com/")) {
      if (++refreshCount === 1) return Response.json({ error: marker }, { status: 400 });
      return Response.json({ access_token: access, refresh_token: refresh, expires_in: 3600 });
    }
    calls++;
    return calls < 3 ? Response.json({error: marker}, { status: 401 }) : Response.json({rollupDataPoints:[1]});
  });
  const query = () => client.query("steps", "2025-12-01", "2025-12-01");
  await assert.rejects(query(), (e: Error) => e.message.includes("Google OAuth") && !e.message.includes(marker));
  assert.ok(current().refresh_token === initial.refresh_token);
  assert.deepEqual(await query(), {rollupDataPoints:[1]});
  assert.equal(calls, 3);
  assert.equal(refreshCount, 2);
  assert.ok(current().refresh_token === refresh);
  assert.ok(current().access_token === access);
});
