import { Database, type Statement } from "bun:sqlite";
import { chmodSync, closeSync, constants, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { SecretError, type SecretMetadata, type SecretScope, type SecretValue } from "@windline/sdk";
import { decode, fail, namespace } from "./contract";

export type Backend = "sqlite" | "files" | "keychain";
type External = Exclude<Backend, "sqlite">;
type Location = { backend: External; key: string };
type Row = { metadata: string; key: string | null };
type GetRow = { metadata: string; key: string | null; value: string | null; backend: Backend };
type StatusRow = { backend: Backend; count: number; pending: number };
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

/** Computes an exclusive UTF-8 B-tree upper bound for `prefix`, or null if fallback filtering is needed. */
function prefixUpperBound(prefix: string): string | null {
  const last = prefix.charCodeAt(prefix.length - 1);
  if (last < 0xd7ff || (last >= 0xe000 && last < 0xffff)) {
    return prefix.slice(0, -1) + String.fromCharCode(last + 1);
  }
  return null;
}

// The catalogue is the commit point for all backends. External values are
// immutable and use fresh random keys, including on rotation and migration.
export class Store {
  private readonly db: Database;
  private readonly readDb: Database;
  private readonly files: string;

  // Prepared statements on the read-only connection
  private readonly readStatusStmt: Statement<StatusRow, []>;
  private readonly readRowByIdStmt: Statement<Row, [string]>;
  private readonly readRowByScopeNameStmt: Statement<Row, [string, string]>;
  private readonly readGetByIdStmt: Statement<GetRow, [string]>;
  private readonly readListByScopeStmt: Statement<{ metadata: string }, [string]>;
  private readonly readListByScopeRangeStmt: Statement<{ metadata: string }, [string, string, string]>;
  private readonly readListByScopeFromStmt: Statement<{ metadata: string }, [string, string]>;

  // Prepared statements on the read-write connection
  private readonly backendStmt: Statement<{ backend: Backend }, []>;
  private readonly rowByIdStmt: Statement<Row, [string]>;
  private readonly valueByIdStmt: Statement<{ value: string }, [string]>;
  private readonly insertPendingStmt: Statement<unknown, [Backend, string]>;
  private readonly deletePendingStmt: Statement<unknown, [string]>;
  private readonly hasPendingStmt: Statement<{ "1": number }, []>;
  private readonly allPendingStmt: Statement<Location, []>;
  private readonly dataVersionStmt: Statement<{ data_version: number }, []>;
  private readonly updateSecretStmt: Statement<unknown, [string, string | null, string | null, string]>;
  private readonly insertSecretStmt: Statement<unknown, [string, string, string, string, string | null, string | null]>;
  private readonly deleteSecretStmt: Statement<unknown, [string]>;
  private readonly allSecretKeysStmt: Statement<{ id: string; key: string | null }, []>;
  private readonly updateSecretLocationStmt: Statement<unknown, [string | null, string | null, string]>;
  private readonly updateBackendStmt: Statement<unknown, [Backend]>;

  private tail = Promise.resolve();
  private closed = false;

  // In-process async RWLock: concurrent external reads run in parallel while
  // collect() waits for active reads before deleting retired external keys.
  private activeReads = 0;
  private collectActive = false;
  private collectWaiting = 0;
  private readWaiters: Array<() => void> = [];
  private drainWaiters: Array<() => void> = [];

  constructor(dir: string, private readonly keychain = Bun.secrets) {
    privateDir(dir);
    this.files = join(dir, "values");
    const path = join(dir, "secrets.sqlite");
    closeSync(openSync(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600));
    chmodSync(path, 0o600);
    this.db = new Database(path, { strict: true });
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = DELETE;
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

    this.readDb = new Database(path, { readonly: true, strict: true });
    this.readDb.exec("PRAGMA busy_timeout = 5000;");

    this.readStatusStmt = this.readDb.query<StatusRow, []>(
      "SELECT (SELECT backend FROM settings) AS backend, (SELECT count(*) FROM secrets) AS count, (SELECT count(*) FROM pending) AS pending"
    );
    this.readRowByIdStmt = this.readDb.query<Row, [string]>("SELECT metadata, key FROM secrets WHERE id = ?");
    this.readRowByScopeNameStmt = this.readDb.query<Row, [string, string]>(
      "SELECT metadata, key FROM secrets WHERE scope = ? AND name = ?"
    );
    this.readGetByIdStmt = this.readDb.query<GetRow, [string]>(
      "SELECT s.metadata, s.key, s.value, cfg.backend FROM secrets s, settings cfg WHERE s.id = ?"
    );
    this.readListByScopeStmt = this.readDb.query<{ metadata: string }, [string]>(
      "SELECT metadata FROM secrets WHERE scope = ? ORDER BY name"
    );
    this.readListByScopeRangeStmt = this.readDb.query<{ metadata: string }, [string, string, string]>(
      "SELECT metadata FROM secrets WHERE scope = ? AND name >= ? AND name < ? ORDER BY name"
    );
    this.readListByScopeFromStmt = this.readDb.query<{ metadata: string }, [string, string]>(
      "SELECT metadata FROM secrets WHERE scope = ? AND name >= ? ORDER BY name"
    );

    this.backendStmt = this.db.query<{ backend: Backend }, []>("SELECT backend FROM settings");
    this.rowByIdStmt = this.db.query<Row, [string]>("SELECT metadata, key FROM secrets WHERE id = ?");
    this.valueByIdStmt = this.db.query<{ value: string }, [string]>("SELECT value FROM secrets WHERE id = ?");
    this.insertPendingStmt = this.db.query<unknown, [Backend, string]>("INSERT INTO pending VALUES (?, ?)");
    this.deletePendingStmt = this.db.query<unknown, [string]>("DELETE FROM pending WHERE key = ?");
    this.hasPendingStmt = this.db.query<{ "1": number }, []>("SELECT 1 FROM pending LIMIT 1");
    this.allPendingStmt = this.db.query<Location, []>("SELECT * FROM pending");
    this.dataVersionStmt = this.db.query<{ data_version: number }, []>("PRAGMA data_version");
    this.updateSecretStmt = this.db.query<unknown, [string, string | null, string | null, string]>(
      "UPDATE secrets SET metadata = ?, key = ?, value = ? WHERE id = ?"
    );
    this.insertSecretStmt = this.db.query<unknown, [string, string, string, string, string | null, string | null]>(
      "INSERT OR IGNORE INTO secrets VALUES (?, ?, ?, ?, ?, ?)"
    );
    this.deleteSecretStmt = this.db.query<unknown, [string]>("DELETE FROM secrets WHERE id = ?");
    this.allSecretKeysStmt = this.db.query<{ id: string; key: string | null }, []>("SELECT id, key FROM secrets");
    this.updateSecretLocationStmt = this.db.query<unknown, [string | null, string | null, string]>(
      "UPDATE secrets SET key = ?, value = ? WHERE id = ?"
    );
    this.updateBackendStmt = this.db.query<unknown, [Backend]>("UPDATE settings SET backend = ?");
  }

  private async acquireRead(): Promise<void> {
    if (this.collectActive || this.collectWaiting > 0) {
      await new Promise<void>(resolve => this.readWaiters.push(resolve));
    }
    this.activeReads++;
  }

  private releaseRead(): void {
    this.activeReads--;
    if (this.activeReads === 0 && this.drainWaiters.length > 0) {
      const next = this.drainWaiters.shift()!;
      next();
    }
  }

  private async acquireCollect(): Promise<void> {
    this.collectWaiting++;
    while (this.collectActive || this.activeReads > 0) {
      await new Promise<void>(resolve => this.drainWaiters.push(resolve));
    }
    this.collectWaiting--;
    this.collectActive = true;
  }

  private releaseCollect(): void {
    this.collectActive = false;
    if (this.drainWaiters.length > 0) {
      const next = this.drainWaiters.shift()!;
      next();
    } else if (this.readWaiters.length > 0) {
      const waiters = this.readWaiters.splice(0);
      for (const wake of waiters) wake();
    }
  }

  async close() {
    this.closed = true;
    await this.tail;
    await this.acquireCollect();
    try {
      this.readDb.close();
      this.db.close();
    } finally {
      this.releaseCollect();
    }
  }

  // Serialize async keychain operations on this connection. BEGIN IMMEDIATE
  // also protects against a CLI invocation in another process.
  private run<T>(work: () => T | Promise<T>, cleanup: boolean | (() => boolean) = false): Promise<T> {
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
        if ((typeof cleanup === "function" ? cleanup() : cleanup) && this.hasPendingStmt.get() !== null) await this.collect();
      }
    });
    this.tail = task.then(() => {}, () => {});
    return task;
  }

  private backend() {
    return this.backendStmt.get()!.backend;
  }

  async status() {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      const row = this.readStatusStmt.get()!;
      return { backend: row.backend, count: row.count, pending: row.pending };
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  private row(id: string) {
    return this.rowByIdStmt.get(id);
  }

  async find(selector: { id: string } | { name: string; scope: SecretScope }): Promise<SecretMetadata | null> {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      const row = "id" in selector
        ? this.readRowByIdStmt.get(selector.id)
        : this.readRowByScopeNameStmt.get(namespace(selector.scope), selector.name);
      return row ? JSON.parse(row.metadata) : null;
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  async list(scope: SecretScope, prefix?: string): Promise<SecretMetadata[]> {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      const ns = namespace(scope);
      if (!prefix) {
        return this.readListByScopeStmt.all(ns).map(row => JSON.parse(row.metadata));
      }
      const upper = prefixUpperBound(prefix);
      if (upper !== null) {
        return this.readListByScopeRangeStmt.all(ns, prefix, upper).map(row => JSON.parse(row.metadata));
      }
      const results: SecretMetadata[] = [];
      for (const row of this.readListByScopeFromStmt.all(ns, prefix)) {
        const meta: SecretMetadata = JSON.parse(row.metadata);
        if (meta.name.startsWith(prefix)) results.push(meta);
      }
      return results;
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  private path(key: string) {
    if (!/^[0-9a-f-]{36}$/.test(key)) unavailable();
    return join(this.files, key + ".json");
  }

  private async readExternal(backend: External, key: string | null) {
    if (!key) return unavailable();
    if (backend === "keychain") return (await this.keychain.get({ service, name: key })) ?? unavailable();
    if (!lstatSync(this.files).isDirectory()) unavailable();
    const fd = openSync(this.path(key), constants.O_RDONLY | constants.O_NOFOLLOW);
    try { return readFileSync(fd, "utf8"); } finally { closeSync(fd); }
  }

  private async read(id: string, backend: Backend, key: string | null) {
    if (backend === "sqlite") {
      return this.valueByIdStmt.get(id)!.value;
    }
    return this.readExternal(backend, key);
  }

  // Persist cleanup intent before writing outside SQLite. A process crash
  // leaves either unused staging keys or retired source keys here, never live keys.
  private reserve(backend: Backend, count: number): string[] {
    if (backend === "sqlite") return [];
    if (backend === "files") privateDir(this.files);
    const keys = Array.from({ length: count }, () => crypto.randomUUID());
    for (const key of keys) this.insertPendingStmt.run(backend, key);
    const before = this.dataVersionStmt.get()!.data_version;
    // A competing writer could have changed our snapshot or collected our keys
    // in the gap between transactions. In that case start over on a later call.
    this.db.exec("COMMIT; BEGIN IMMEDIATE");
    if (before !== this.dataVersionStmt.get()!.data_version) fail("SECRET_CONFLICT");
    return keys;
  }

  private async stage(backend: Backend, key: string | undefined, raw: string, syncDir = true): Promise<[string | null, string | null]> {
    if (backend === "sqlite") return [null, raw];
    if (!key) return unavailable();
    if (backend === "files") {
      const fd = openSync(this.path(key), "wx", 0o600);
      try { writeFileSync(fd, raw); fsyncSync(fd); } finally { closeSync(fd); }
      if (syncDir) syncDirectory(this.files);
    } else {
      await this.keychain.set({ service, name: key, value: raw, persist: "local" });
    }
    if (await this.readExternal(backend, key) !== raw) unavailable();
    this.deletePendingStmt.run(key);
    return [key, null];
  }

  private retire(backend: Backend, key: string | null) {
    if (key) this.insertPendingStmt.run(backend, key);
  }

  private async collect() {
    await this.acquireCollect();
    try {
      this.db.exec("BEGIN IMMEDIATE");
      let removedFiles = false;
      for (const { backend, key } of this.allPendingStmt.all()) {
        try {
          if (backend === "files") {
            if (!lstatSync(this.files).isDirectory()) unavailable();
            rmSync(this.path(key), { force: true });
            removedFiles = true;
          } else {
            await this.keychain.delete({ service, name: key });
          }
          this.deletePendingStmt.run(key);
        } catch { /* Retry on the next mutation or migration. */ }
      }
      if (removedFiles) syncDirectory(this.files);
      this.db.exec("COMMIT");
    } catch {
      if (this.db.inTransaction) this.db.exec("ROLLBACK");
    } finally {
      this.releaseCollect();
    }
  }

  // Hooks run outside the transaction. Reject a stale decision if another
  // writer changed the selected record while hooks were running.
  private current(metadata: SecretMetadata) {
    const row = this.row(metadata.id);
    if (!row || JSON.parse(row.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
    return row;
  }

  async get(metadata: SecretMetadata): Promise<SecretValue> {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      const initial = this.readGetByIdStmt.get(metadata.id);
      if (!initial || JSON.parse(initial.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
      if (metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now()) fail("SECRET_EXPIRED");
      if (initial.value !== null) {
        const value = decode(initial.value);
        if (metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now()) fail("SECRET_EXPIRED");
        return value;
      }

      await this.acquireRead();
      try {
        if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
        const row = this.readGetByIdStmt.get(metadata.id);
        if (!row || JSON.parse(row.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
        if (metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now()) fail("SECRET_EXPIRED");
        const raw = row.value !== null
          ? row.value
          : await this.readExternal(row.backend as External, row.key);
        const value = decode(raw);
        if (metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now()) fail("SECRET_EXPIRED");
        return value;
      } finally {
        this.releaseRead();
      }
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  put(metadata: SecretMetadata, value: SecretValue, previous: SecretMetadata | null) {
    return this.run(async () => {
      const backend = this.backend();
      const old = previous && this.current(previous);
      const [key] = this.reserve(backend, 1);
      const [locKey, locVal] = await this.stage(backend, key, JSON.stringify(value));
      if (old) {
        this.updateSecretStmt.run(JSON.stringify(metadata), locKey, locVal, metadata.id);
        this.retire(backend, old.key);
      } else {
        const result = this.insertSecretStmt.run(
          metadata.id, namespace(metadata.scope), metadata.name, JSON.stringify(metadata), locKey, locVal
        );
        if (!result.changes) fail("SECRET_CONFLICT");
      }
    }, true);
  }

  delete(metadata: SecretMetadata) {
    return this.run(() => {
      const row = this.current(metadata);
      this.deleteSecretStmt.run(metadata.id);
      this.retire(this.backend(), row.key);
    }, true);
  }

  migrate(target: Backend) {
    return this.changeBackend(target);
  }

  selectBackend(target: Backend, expected: Backend) {
    return this.changeBackend(target, expected);
  }

  private changeBackend(target: Backend, expectedEmptyBackend?: Backend) {
    let cleanup = expectedEmptyBackend === undefined;
    return this.run(async () => {
      const source = this.backend();
      if (expectedEmptyBackend !== undefined) {
        const { count, pending } = this.readStatusStmt.get()!;
        if (source !== expectedEmptyBackend || count || pending) {
          throw new SecretError("SECRET_CONFLICT", "Storage changed during setup. Run status and try setup again.");
        }
        cleanup = true;
      }
      if (source === target) return 0;
      const rows = this.allSecretKeysStmt.all();
      const keys = this.reserve(target, rows.length || 1);
      if (!rows.length && target !== "sqlite") {
        // Verify access before selecting an empty backend.
        await this.stage(target, keys[0], JSON.stringify("probe"));
        this.retire(target, keys[0]);
      }
      for (const [i, row] of rows.entries()) {
        const raw = await this.read(row.id, source, row.key);
        decode(raw);
        const [locKey, locVal] = await this.stage(target, keys[i], raw, false);
        this.updateSecretLocationStmt.run(locKey, locVal, row.id);
        if (target === "sqlite" && await this.read(row.id, target, null) !== raw) unavailable();
        this.retire(source, row.key);
      }
      if (target === "files" && rows.length > 0) syncDirectory(this.files);
      this.updateBackendStmt.run(target);
      return rows.length;
    }, () => cleanup);
  }
}
