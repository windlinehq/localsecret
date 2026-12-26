import { expect, test } from "bun:test";
import { mkdtempDisposable, readdir, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { PluginContext, SecretMetadata } from "@windline/sdk";
import { createProvider } from "../src/provider";
import { Store } from "../src/store";

const call = { caller: "plugin:client:child" };
const context = {
  name: "windline-localsecret",
  permissions: { check: () => ({ allowed: true }) },
  async emit(_ref: string, _event: string, _data: unknown, run?: () => Promise<unknown>) {
    return { cancelled: false, result: await run?.() };
  },
} as unknown as PluginContext;

class Keychain {
  values = new Map<string, string>();
  failAt = Infinity;
  failDelete = false;
  truncate = false;
  async set({ name, value }: { name: string; value: string }) {
    if (this.values.size >= this.failAt) throw new Error("failed to store " + value);
    this.values.set(name, this.truncate ? value.slice(1) : value);
  }
  async get({ name }: { name: string }) { return this.values.get(name) ?? null; }
  async delete({ name }: { name: string }) {
    if (this.failDelete) throw new Error("locked");
    return this.values.delete(name);
  }
}

async function fixture() {
  const temp = await mkdtempDisposable(join(tmpdir(), "windline-localsecret-"));
  const keychain = new Keychain();
  const store = new Store(temp.path, keychain);
  return {
    dir: temp.path, store, keychain, provider: createProvider(context, store),
    async [Symbol.asyncDispose]() { await store.close(); await temp[Symbol.asyncDispose](); },
  };
}

test("setup probes an empty backend and refuses a stale or populated store", async () => {
  await using f = await fixture();
  const { store, keychain, provider } = f;
  await store.selectBackend("keychain", "sqlite");
  expect(await store.status()).toEqual({ backend: "keychain", count: 0, pending: 0 });
  expect(keychain.values.size).toBe(0);
  await expect(store.selectBackend("files", "sqlite")).rejects.toThrow("Storage changed");
  const item = await provider.put(call, { name: "test", value: "fixture-secret" });
  await expect(store.selectBackend("files", "keychain")).rejects.toThrow("Storage changed");
  expect(await store.status()).toEqual({ backend: "keychain", count: 1, pending: 0 });
  expect(await provider.get(call, { id: item.id })).toMatchObject({ value: "fixture-secret" });
});

for (const backend of ["sqlite", "files", "keychain"] as const) {
  test(`${backend} supports scoped CRUD, metadata filters and atomic rotation`, async () => {
    await using f = await fixture();
    await f.store.migrate(backend);
    const p = f.provider;
    const name = "api-key";
    const meta = await p.put(call, { name, value: "first", labels: { group: "red" } });
    expect(meta.scope).toEqual({ kind: "plugin", plugin: "client" });
    expect(meta).not.toHaveProperty("value");
    const id = meta.id;
    expect(await p.get(call, { name })).toEqual({ metadata: meta, value: "first" });
    expect(await p.list(call, { prefix: "api", labels: { group: "red" } })).toEqual([meta]);
    expect(await p.list(call, { labels: { group: "blue" } })).toEqual([]);
    await expect(p.put(call, { name, value: "", ifNotExists: true })).rejects.toThrow("SECRET_CONFLICT");
    const races = await Promise.allSettled(["winner", "other"].map(newValue =>
      p.rotate(call, { id, expectedVersion: 1, newValue })));
    const winner = races.findIndex(r => r.status === "fulfilled");
    expect(winner).toBeGreaterThanOrEqual(0);
    expect(races[1 - winner]).toMatchObject({ status: "rejected", reason: { code: "SECRET_CONFLICT" } });
    expect(await p.get(call, { id })).toMatchObject({ metadata: { version: 2 }, value: winner ? "other" : "winner" });
    await expect(p.get(call, { id, version: 1 })).rejects.toThrow("SECRET_NOT_FOUND");
    expect(await p.getMetadata(call, { id, version: 1 })).toBeNull();
    expect(await p.put(call, { name, value: "" })).toMatchObject({ id, version: 3 });
    expect((await p.get(call, { id })).value).toBe("");
    expect(await p.delete(call, { id })).toEqual({ deleted: true });
    expect(await p.delete(call, { name })).toEqual({ deleted: false });
    expect(await p.getMetadata(call, { id })).toBeNull();
    expect(f.keychain.values.size).toBe(0);
  });
}

test("all six migration directions preserve references, versions, binary data and expired secrets", async () => {
  await using f = await fixture();
  const { provider: p, store, keychain, dir } = f;
  const binary = { data: Buffer.alloc(65536, 255).toString("base64"), mimeType: "application/octet-stream" };
  const text = "token-\n\0-😀-private-value";
  const original = await p.put(call, { name: "same", value: "", labels: { feature: "xyz" }, description: "test" });
  const a = await p.rotate(call, { id: original.id, newValue: text });
  const b = await p.put(call, { name: "same", scope: { kind: "user", userId: "a@b" }, value: binary });
  const c = await p.put(call, { name: "same", scope: { kind: "plugin_user", plugin: "a.b", userId: "a@b" },
    expiresAt: "2000-01-01T00:00:00Z", value: "expired" });
  for (const target of ["files", "keychain", "sqlite", "keychain", "files", "sqlite"] as const) {
    expect(await store.migrate(target)).toBe(3);
    expect(await store.migrate(target)).toBe(0);
    expect(await store.status()).toEqual({ backend: target, count: 3, pending: 0 });
    const reopened = new Store(dir, keychain);
    try {
      const reader = createProvider(context, reopened);
      for (const metadata of [a, b, c]) expect(await reader.getMetadata(call, { id: metadata.id })).toEqual(metadata);
      expect((await reader.get(call, { id: a.id })).value).toBe(text);
      expect((await reader.get(call, { id: b.id })).value).toEqual(binary);
      await expect(reader.get(call, { id: c.id })).rejects.toThrow("SECRET_EXPIRED");
    } finally { await reopened.close(); }
    expect(keychain.values.size).toBe(target === "keychain" ? 3 : 0);
    const files = await readdir(join(dir, "values"));
    expect(files.length).toBe(target === "files" ? 3 : 0);
    for (const file of files) expect((await stat(join(dir, "values", file))).mode & 0o777).toBe(0o600);
    const db = await readFile(join(dir, "secrets.sqlite"));
    expect(db.includes("private-value")).toBe(target === "sqlite");
  }
});

test("partial or silently truncated copies roll back without exposing values or switching stores", async () => {
  await using f = await fixture();
  const { provider: p, store, keychain } = f;
  const entries: SecretMetadata[] = [];
  for (const name of ["a", "b", "c"]) entries.push(await p.put(call, { name, value: "sensitive" }));
  keychain.failAt = 1;
  await expect(store.migrate("keychain")).rejects.toMatchObject({ message: "SECRET_BACKEND_UNAVAILABLE" });
  expect(keychain.values.size).toBe(0);
  expect(await store.status()).toEqual({ backend: "sqlite", count: 3, pending: 0 });
  keychain.failAt = Infinity;
  keychain.truncate = true;
  await expect(store.migrate("keychain")).rejects.toThrow("SECRET_BACKEND_UNAVAILABLE");
  keychain.truncate = false;
  for (const { id } of entries) expect((await p.get(call, { id })).value).toBe("sensitive");
  expect(await store.migrate("keychain")).toBe(3);
  keychain.failDelete = true;
  expect(await store.migrate("files")).toBe(3);
  expect((await store.status()).pending).toBe(3);
  keychain.failDelete = false;
  expect(await store.migrate("files")).toBe(0);
  expect(keychain.values.size).toBe(0);
  expect((await store.status()).pending).toBe(0);
});

test("missing file blocks migration and reads, while metadata stays available", async () => {
  await using f = await fixture();
  await f.store.migrate("files");
  const meta = await f.provider.put(call, { name: "missing", value: "x" });
  const dir = join(f.dir, "values");
  await rm(join(dir, (await readdir(dir))[0]));
  await expect(f.store.migrate("sqlite")).rejects.toThrow("SECRET_BACKEND_UNAVAILABLE");
  expect((await f.store.status()).backend).toBe("files");
  expect(await f.provider.getMetadata(call, { id: meta.id })).toEqual(meta);
  await expect(f.provider.get(call, { id: meta.id })).rejects.toThrow("SECRET_BACKEND_UNAVAILABLE");
});

test("rejects invalid selectors, names, malformed values and oversize bytes", async () => {
  await using f = await fixture();
  const p = f.provider;
  for (const input of [{}, { id: "a", name: "b" }, { id: "a", scope: { kind: "user", userId: "x" } },
    { name: "x", version: -1 }, { name: "x", caller: "root" }]) {
    await expect(p.get(call, input as never)).rejects.toThrow("SECRET_INVALID_SELECTOR");
  }
  for (const name of ["", "a/b", "..", "a\\b", "ab\n", "a".repeat(257)]) {
    await expect(p.put(call, { name, value: "" })).rejects.toThrow("SECRET_INVALID_NAME");
  }
  await expect(p.put(call, { name: "a", value: "😀".repeat(16385) })).rejects.toThrow("SECRET_VALUE_TOO_LARGE");
  await expect(p.rotate(call, { id: "a", newValue: { data: Buffer.alloc(65537).toString("base64"), mimeType: "a" } }))
    .rejects.toThrow("SECRET_VALUE_TOO_LARGE");
  await expect(p.put(call, { name: "a", value: { data: "!", mimeType: "a" } })).rejects.toThrow("SECRET_INVALID_SELECTOR");
});

test("a sudden exit during migration leaves the source active and staging recoverable", async () => {
  await using f = await fixture();
  const { id } = await f.provider.put(call, { name: "token", value: "still present" });
  const child = Bun.spawnSync([process.execPath, "-e", `
    import { Store } from "./src/store";
    const store = new Store(process.env.TEST_DIR, {
      async set({ name, value }) {
        await Bun.write(process.env.TEST_DIR + "/interrupted", JSON.stringify([name, value]));
        process.exit(42);
      },
    });
    await store.migrate("keychain");
  `], { cwd: join(import.meta.dir, ".."), env: { ...process.env, TEST_DIR: f.dir } });
  expect(child.exitCode, child.stderr.toString()).toBe(42);
  const [key, raw] = JSON.parse(await readFile(join(f.dir, "interrupted"), "utf8"));
  f.keychain.values.set(key, raw);
  expect(await f.store.status()).toEqual({ backend: "sqlite", count: 1, pending: 1 });
  expect((await f.provider.get(call, { id })).value).toBe("still present");
  await f.store.migrate("keychain");
  expect(f.keychain.values.has(key)).toBeFalse();
  expect((await f.store.status()).pending).toBe(0);
  expect((await f.provider.get(call, { id })).value).toBe("still present");
});

test("selecting an inaccessible backend on an empty store fails before switching", async () => {
  await using f = await fixture();
  f.keychain.failAt = 0;
  await expect(f.store.migrate("keychain")).rejects.toThrow("SECRET_BACKEND_UNAVAILABLE");
  expect(await f.store.status()).toEqual({ backend: "sqlite", count: 0, pending: 0 });
});

test("a read racing rotation rechecks the new version without blocking hooks", async () => {
  await using f = await fixture();
  const { id } = await f.provider.put(call, { name: "token", value: "old" });
  const checked: number[] = [];
  const reader = createProvider({
    ...context,
    async emit(ref, event, data, run, options) {
      if (event === "SecretRead") {
        checked.push((data as { version: number }).version);
        if (checked.length === 1) await f.provider.rotate(call, { id, newValue: "new" });
      }
      return context.emit(ref, event, data, run, options);
    },
  }, f.store);
  expect(await reader.get(call, { id })).toMatchObject({ metadata: { version: 2 }, value: "new" });
  expect(checked).toEqual([1, 2]);
});
