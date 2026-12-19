import { Database } from "bun:sqlite";
import { chmodSync, closeSync, constants, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { SecretError, type SecretMetadata, type SecretScope, type SecretValue } from "@windline/sdk";
import { decode, fail, namespace } from "./contract";

export type Backend = "sqlite" | "files" | "keychain";
type External = Exclude<Backend, "sqlite">;
type Location = { backend: External; key: string };
type Row = { metadata: string; key: string | null };
const service = "windline-localsecret";
const unavailable = () => fail("SECRET_BACKEND_UNAVAILABLE");

function privateDir(path: string) {
  const created = mkdirSync(path, { recursive: true, mode: 0o700 });
  if (created) syncDirectory(dirname(path));
  if (!lstatSync(path).isDirectory()) unavailable();
  chmodSync(path, 0o700);
}

function syncDirectory(path: string) {
  if (process.platform === "win32") return;
  const fd = openSync(path, "r");
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

// The catalogue is the commit point for all backends. External values are
// immutable and use fresh random keys, including on rotation and migration.
export class Store {
  private readonly db: Database;
  private readonly files: string;
  private tail = Promise.resolve();
  private closed = false;

  constructor(dir: string, private readonly keychain = Bun.secrets) {
    privateDir(dir);
    this.files = join(dir, "values");
    const path = join(dir, "secrets.sqlite");
    closeSync(openSync(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600));
    chmodSync(path, 0o600);
    this.db = new Database(path, { strict: true });
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA secure_delete = ON;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        backend TEXT NOT NULL CHECK (backend IN ('sqlite','files','keychain'))
      );
      INSERT OR IGNORE INTO settings VALUES (1, 'sqlite');
      CREATE TABLE IF NOT EXISTS secrets (
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, name TEXT NOT NULL, metadata TEXT NOT NULL,
        key TEXT, value TEXT, UNIQUE(scope, name), CHECK ((key IS NULL) != (value IS NULL))
      );
      CREATE TABLE IF NOT EXISTS pending (backend TEXT NOT NULL, key TEXT PRIMARY KEY);
    `);
  }

  async close() {
    this.closed = true;
    await this.tail;
    this.db.close();
  }

  // Serialize async keychain operations on this connection. BEGIN IMMEDIATE
  // also protects against a CLI invocation in another process.
  private run<T>(work: () => T | Promise<T>, cleanup = false): Promise<T> {
    if (this.closed) return Promise.reject(new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed"));
    const task = this.tail.then(async () => {
      try {
        this.db.exec("BEGIN IMMEDIATE");
        const result = await work();
        this.db.exec("COMMIT");
        return result;
      } catch (error) {
        if (this.db.inTransaction) this.db.exec("ROLLBACK");
        if (error instanceof SecretError) throw error;
        return unavailable();
      } finally {
        if (cleanup) await this.collect();
      }
    });
    this.tail = task.then(() => {}, () => {});
    return task;
  }

  private backend() {
    return this.db.query<{ backend: Backend }, []>("SELECT backend FROM settings").get()!.backend;
  }

  status() {
    return this.run(() => ({
      backend: this.backend(),
      count: this.db.query<{ n: number }, []>("SELECT count(*) AS n FROM secrets").get()!.n,
      pending: this.db.query<{ n: number }, []>("SELECT count(*) AS n FROM pending").get()!.n,
    }));
  }

  private row(id: string) {
    return this.db.query<Row, [string]>("SELECT metadata, key FROM secrets WHERE id = ?").get(id);
  }

  find(selector: { id: string } | { name: string; scope: SecretScope }): Promise<SecretMetadata | null> {
    return this.run(() => {
      const row = "id" in selector ? this.row(selector.id) :
        this.db.query<Row, [string, string]>("SELECT metadata, key FROM secrets WHERE scope = ? AND name = ?")
          .get(namespace(selector.scope), selector.name);
      return row ? JSON.parse(row.metadata) : null;
    });
  }

  list(scope: SecretScope): Promise<SecretMetadata[]> {
    return this.run(() => this.db.query<{ metadata: string }, [string]>(
      "SELECT metadata FROM secrets WHERE scope = ? ORDER BY name"
    ).all(namespace(scope)).map(row => JSON.parse(row.metadata)));
  }

  private path(key: string) {
    if (!/^[0-9a-f-]{36}$/.test(key)) unavailable();
    return join(this.files, key + ".json");
  }

  private async read(id: string, backend: Backend, key: string | null) {
    if (backend === "sqlite") {
      return this.db.query<{ value: string }, [string]>("SELECT value FROM secrets WHERE id = ?").get(id)!.value;
    }
    if (!key) return unavailable();
    if (backend === "keychain") return (await this.keychain.get({ service, name: key })) ?? unavailable();
    if (!lstatSync(this.files).isDirectory()) unavailable();
    const fd = openSync(this.path(key), constants.O_RDONLY | constants.O_NOFOLLOW);
    try { return readFileSync(fd, "utf8"); } finally { closeSync(fd); }
  }

  // Persist cleanup intent before writing outside SQLite. A process crash
  // leaves either unused staging keys or retired source keys here, never live keys.
  private reserve(backend: Backend, count: number): string[] {
    if (backend === "sqlite") return [];
    if (backend === "files") privateDir(this.files);
    const keys = Array.from({ length: count }, () => crypto.randomUUID());
    for (const key of keys) this.db.run("INSERT INTO pending VALUES (?, ?)", [backend, key]);
    const revision = () => this.db.query<{ data_version: number }, []>("PRAGMA data_version").get()!.data_version;
    const before = revision();
    // A competing writer could have changed our snapshot or collected our keys
    // in the gap between transactions. In that case start over on a later call.
    this.db.exec("COMMIT; BEGIN IMMEDIATE");
    if (before !== revision()) fail("SECRET_CONFLICT");
    return keys;
  }

  private async stage(backend: Backend, key: string | undefined, raw: string) {
    if (backend === "sqlite") return [null, raw];
    if (!key) return unavailable();
    if (backend === "files") {
      const fd = openSync(this.path(key), "wx", 0o600);
      try { writeFileSync(fd, raw); fsyncSync(fd); } finally { closeSync(fd); }
      syncDirectory(this.files);
    } else {
      await this.keychain.set({ service, name: key, value: raw, persist: "local" });
    }
    if (await this.read("", backend, key) !== raw) unavailable();
    this.db.run("DELETE FROM pending WHERE key = ?", [key]);
    return [key, null];
  }

  private retire(backend: Backend, key: string | null) {
    if (key) this.db.run("INSERT INTO pending VALUES (?, ?)", [backend, key]);
  }

  private async collect() {
    try {
      this.db.exec("BEGIN IMMEDIATE");
      for (const { backend, key } of this.db.query<Location, []>("SELECT * FROM pending").all()) {
        try {
          if (backend === "files") {
            if (!lstatSync(this.files).isDirectory()) unavailable();
            rmSync(this.path(key), { force: true });
            syncDirectory(this.files);
          } else {
            await this.keychain.delete({ service, name: key });
          }
          this.db.run("DELETE FROM pending WHERE key = ?", [key]);
        } catch { /* Retry on the next mutation or migration. */ }
      }
      this.db.exec("COMMIT");
    } catch {
      if (this.db.inTransaction) this.db.exec("ROLLBACK");
    }
  }

  // Hooks run outside the transaction. Reject a stale decision if another
  // writer changed the selected record while hooks were running.
  private current(metadata: SecretMetadata) {
    const row = this.row(metadata.id);
    if (!row || JSON.parse(row.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
    return row;
  }

  get(metadata: SecretMetadata) {
    return this.run(async () => {
      const row = this.current(metadata);
      if (metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now()) fail("SECRET_EXPIRED");
      const value = decode(await this.read(metadata.id, this.backend(), row.key));
      if (metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now()) fail("SECRET_EXPIRED");
      return value;
    });
  }

  put(metadata: SecretMetadata, value: SecretValue, previous: SecretMetadata | null) {
    return this.run(async () => {
      const backend = this.backend();
      const old = previous && this.current(previous);
      const [key] = this.reserve(backend, 1);
      const location = await this.stage(backend, key, JSON.stringify(value));
      if (old) {
        this.db.run("UPDATE secrets SET metadata = ?, key = ?, value = ? WHERE id = ?",
          [JSON.stringify(metadata), ...location, metadata.id]);
        this.retire(backend, old.key);
      } else {
        const result = this.db.run("INSERT OR IGNORE INTO secrets VALUES (?, ?, ?, ?, ?, ?)",
          [metadata.id, namespace(metadata.scope), metadata.name, JSON.stringify(metadata), ...location]);
        if (!result.changes) fail("SECRET_CONFLICT");
      }
    }, true);
  }

  delete(metadata: SecretMetadata) {
    return this.run(() => {
      const row = this.current(metadata);
      this.db.run("DELETE FROM secrets WHERE id = ?", [metadata.id]);
      this.retire(this.backend(), row.key);
    }, true);
  }

  migrate(target: Backend) {
    return this.run(async () => {
      const source = this.backend();
      if (source === target) return 0;
      const rows = this.db.query<{ id: string; key: string | null }, []>("SELECT id, key FROM secrets").all();
      const keys = this.reserve(target, rows.length || 1);
      if (!rows.length && target !== "sqlite") {
        // Verify access before selecting an empty backend.
        await this.stage(target, keys[0], JSON.stringify("probe"));
        this.retire(target, keys[0]);
      }
      for (const [i, row] of rows.entries()) {
        const raw = await this.read(row.id, source, row.key);
        decode(raw);
        const location = await this.stage(target, keys[i], raw);
        this.db.run("UPDATE secrets SET key = ?, value = ? WHERE id = ?", [...location, row.id]);
        if (target === "sqlite" && await this.read(row.id, target, null) !== raw) unavailable();
        this.retire(source, row.key);
      }
      this.db.run("UPDATE settings SET backend = ?", [target]);
      return rows.length;
    }, true);
  }
}
