import {
  SECRET_MAX_VALUE_BYTES, SecretError,
  type PutSecretInput, type SecretErrorCode, type SecretScope, type SecretValue,
} from "@windline/sdk";

export function fail(code: SecretErrorCode): never {
  throw new SecretError(code, code);
}

const string = { type: "string" };
const identifier = { ...string, minLength: 1, pattern: "^[^\\u0000-\\u001f\\u007f]+$" };
const plugin = { ...string, pattern: "^[a-zA-Z0-9._-]+$" };
const version = { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER };

function object(properties: Record<string, unknown>, required = Object.keys(properties)) {
  return { type: "object", properties, required, additionalProperties: false };
}

const scope = { oneOf: [
  object({ kind: { const: "plugin" }, plugin }),
  object({ kind: { const: "user" }, userId: identifier }),
  object({ kind: { const: "plugin_user" }, plugin, userId: identifier }),
] };

const IDENTIFIER_RE = /^[^\u0000-\u001f\u007f]+$/;
const PLUGIN_RE = /^[a-zA-Z0-9._-]+$/;
const INVALID_NAME_RE = /[\x00-\x1f\x7f-\x9f/\\]|\.\./;
const MAX_BASE64_LENGTH = 4 * Math.ceil(SECRET_MAX_VALUE_BYTES / 3);

const B64_TABLE = new Int8Array(128).fill(-1);
for (let i = 0; i < 26; i++) B64_TABLE[65 + i] = i;
for (let i = 0; i < 26; i++) B64_TABLE[97 + i] = 26 + i;
for (let i = 0; i < 10; i++) B64_TABLE[48 + i] = 52 + i;
B64_TABLE[43] = 62; // '+'
B64_TABLE[47] = 63; // '/'

/** Returns decoded byte length for canonical RFC 4648 base64, or -1 if non-canonical. */
export function canonicalBase64ByteLength(data: string): number {
  const len = data.length;
  if (len === 0) return 0;
  if ((len & 3) !== 0) return -1;
  const bodyEnd = len - 2;
  for (let i = 0; i < bodyEnd; i++) {
    const c = data.charCodeAt(i);
    if (c >= 128 || B64_TABLE[c] < 0) return -1;
  }
  const c2 = data.charCodeAt(bodyEnd);
  const c3 = data.charCodeAt(len - 1);
  if (c3 === 61) {
    if (c2 === 61) {
      if ((B64_TABLE[data.charCodeAt(len - 3)] & 0x0f) !== 0) return -1;
      return (len >> 2) * 3 - 2;
    }
    if (c2 >= 128 || B64_TABLE[c2] < 0 || (B64_TABLE[c2] & 0x03) !== 0) return -1;
    return (len >> 2) * 3 - 1;
  }
  if (c2 >= 128 || B64_TABLE[c2] < 0 || c3 >= 128 || B64_TABLE[c3] < 0) return -1;
  return (len >> 2) * 3;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isIdentifier(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && IDENTIFIER_RE.test(value);
}

function isPlugin(value: unknown): value is string {
  return typeof value === "string" && PLUGIN_RE.test(value);
}

function isVersion(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= Number.MAX_SAFE_INTEGER;
}

function snapshotScope(raw: unknown): SecretScope | null {
  if (!isPlainObject(raw)) return null;
  const keys = Object.keys(raw);
  const kind = raw.kind;
  if (kind === "plugin") {
    if (keys.length !== 2 || !Object.hasOwn(raw, "plugin")) return null;
    const p = raw.plugin;
    return isPlugin(p) ? { kind: "plugin", plugin: p } : null;
  }
  if (kind === "user") {
    if (keys.length !== 2 || !Object.hasOwn(raw, "userId")) return null;
    const u = raw.userId;
    return isIdentifier(u) ? { kind: "user", userId: u } : null;
  }
  if (kind === "plugin_user") {
    if (keys.length !== 3 || !Object.hasOwn(raw, "plugin") || !Object.hasOwn(raw, "userId")) return null;
    const p = raw.plugin;
    const u = raw.userId;
    return isPlugin(p) && isIdentifier(u) ? { kind: "plugin_user", plugin: p, userId: u } : null;
  }
  return null;
}

function snapshotLabels(raw: unknown): Record<string, string> | null {
  if (!isPlainObject(raw)) return null;
  const out: Record<string, string> = {};
  for (const key of Object.keys(raw)) {
    const val = raw[key];
    if (typeof val !== "string") return null;
    if (key === "__proto__") {
      Object.defineProperty(out, key, { value: val, enumerable: true, writable: true, configurable: true });
    } else {
      out[key] = val;
    }
  }
  return out;
}

function snapshotValue(raw: unknown): SecretValue | null {
  if (typeof raw === "string") return raw;
  if (!isPlainObject(raw)) return null;
  const keys = Object.keys(raw);
  if (keys.length !== 2 || !Object.hasOwn(raw, "data") || !Object.hasOwn(raw, "mimeType")) return null;
  const data = raw.data;
  const mimeType = raw.mimeType;
  if (typeof data !== "string" || !isIdentifier(mimeType)) return null;
  return { data, mimeType };
}

function checkSize(val: SecretValue) {
  if (typeof val === "string") {
    if (Buffer.byteLength(val) > SECRET_MAX_VALUE_BYTES) fail("SECRET_VALUE_TOO_LARGE");
  } else {
    if (val.data.length > MAX_BASE64_LENGTH) fail("SECRET_VALUE_TOO_LARGE");
    const decodedLen = canonicalBase64ByteLength(val.data);
    if (decodedLen < 0) fail("SECRET_INVALID_SELECTOR");
    if (decodedLen > SECRET_MAX_VALUE_BYTES) fail("SECRET_VALUE_TOO_LARGE");
  }
}

export function decode(raw: string): SecretValue {
  const parsed = JSON.parse(raw);
  const val = snapshotValue(parsed);
  if (val === null) fail("SECRET_BACKEND_UNAVAILABLE");
  checkSize(val);
  return val;
}

type Method = "put" | "get" | "list" | "delete" | "rotate";
type Fields = Partial<PutSecretInput> & {
  id?: string;
  newValue?: SecretValue;
  version?: number;
  expectedVersion?: number;
  prefix?: string;
};

// Snapshot caller-owned arguments into fresh plain objects before awaiting storage, permission checks or hooks.
export function validate<T extends Fields>(method: Method, input: T): T {
  let snap: Record<string, unknown>;
  try {
    if (!isPlainObject(input)) fail("SECRET_INVALID_SELECTOR");
    snap = {};
    for (const key of Object.keys(input)) {
      const val = (input as Record<string, unknown>)[key];
      if (key === "__proto__") {
        Object.defineProperty(snap, key, { value: val, enumerable: true, writable: true, configurable: true });
      } else {
        snap[key] = val;
      }
    }
  } catch (error) {
    if (error instanceof SecretError) throw error;
    fail("SECRET_INVALID_SELECTOR");
  }

  if (method !== "list" && Object.hasOwn(snap, "name") && snap.name !== undefined) {
    const n = snap.name;
    if (typeof n !== "string" || !n.trim() || n.length > 256 || INVALID_NAME_RE.test(n)) {
      fail("SECRET_INVALID_NAME");
    }
  }

  const out: Record<string, unknown> = {};
  try {
    for (const key of Object.keys(snap)) {
      const val = snap[key];
      switch (key) {
        case "scope": {
          const s = snapshotScope(val);
          if (!s) fail("SECRET_INVALID_SELECTOR");
          out.scope = s;
          break;
        }
        case "ownerUserId":
        case "delegation":
          if (!isIdentifier(val)) fail("SECRET_INVALID_SELECTOR");
          out[key] = val;
          break;
        case "id":
          if (method === "put" || method === "list" || !isIdentifier(val)) fail("SECRET_INVALID_SELECTOR");
          out.id = val;
          break;
        case "name":
          if (method === "list" || typeof val !== "string") fail("SECRET_INVALID_SELECTOR");
          out.name = val;
          break;
        case "value": {
          if (method !== "put") fail("SECRET_INVALID_SELECTOR");
          const v = snapshotValue(val);
          if (v === null) fail("SECRET_INVALID_SELECTOR");
          out.value = v;
          break;
        }
        case "newValue": {
          if (method !== "rotate") fail("SECRET_INVALID_SELECTOR");
          const v = snapshotValue(val);
          if (v === null) fail("SECRET_INVALID_SELECTOR");
          out.newValue = v;
          break;
        }
        case "description":
          if (method !== "put" || typeof val !== "string") fail("SECRET_INVALID_SELECTOR");
          out.description = val;
          break;
        case "labels": {
          if (method !== "put" && method !== "list") fail("SECRET_INVALID_SELECTOR");
          const l = snapshotLabels(val);
          if (!l) fail("SECRET_INVALID_SELECTOR");
          out.labels = l;
          break;
        }
        case "expiresAt":
          if ((method !== "put" && method !== "rotate") || typeof val !== "string") fail("SECRET_INVALID_SELECTOR");
          out.expiresAt = val;
          break;
        case "ifNotExists":
          if (method !== "put" || typeof val !== "boolean") fail("SECRET_INVALID_SELECTOR");
          out.ifNotExists = val;
          break;
        case "version":
          if (method !== "get" || !isVersion(val)) fail("SECRET_INVALID_SELECTOR");
          out.version = val;
          break;
        case "expectedVersion":
          if (method !== "rotate" || !isVersion(val)) fail("SECRET_INVALID_SELECTOR");
          out.expectedVersion = val;
          break;
        case "prefix":
          if (method !== "list" || typeof val !== "string") fail("SECRET_INVALID_SELECTOR");
          out.prefix = val;
          break;
        default:
          fail("SECRET_INVALID_SELECTOR");
      }
    }
  } catch (error) {
    if (error instanceof SecretError) throw error;
    fail("SECRET_INVALID_SELECTOR");
  }

  if (method === "put" && (out.name === undefined || out.value === undefined)) fail("SECRET_INVALID_SELECTOR");
  if (method === "rotate" && out.newValue === undefined) fail("SECRET_INVALID_SELECTOR");
  if (method !== "put" && method !== "list" &&
      ((out.id === undefined) === (out.name === undefined) ||
       (out.id !== undefined && out.scope !== undefined))) fail("SECRET_INVALID_SELECTOR");
  if (out.expiresAt !== undefined && !Number.isFinite(Date.parse(out.expiresAt as string))) {
    fail("SECRET_INVALID_SELECTOR");
  }
  if (method === "put") checkSize(out.value as SecretValue);
  if (method === "rotate") checkSize(out.newValue as SecretValue);
  return out as T;
}

export function namespace(scope: SecretScope) {
  return JSON.stringify([scope.kind, "plugin" in scope ? scope.plugin : null, "userId" in scope ? scope.userId : null]);
}

const event = { provider: string, caller: string, id: string, name: string, scope };
const owner = { ...event, ownerUserId: string };
const required = Object.keys(event);
export const eventSchemas = {
  "secret@1:SecretRead": object({ ...owner, version }, [...required, "version"]),
  "secret@1:SecretWrite": object({ ...owner, operation: { enum: ["put", "rotate"] }, expiresAt: string },
    [...required, "operation"]),
  "secret@1:SecretDelete": object(owner, required),
  "secret@1:SecretRotated": object({ ...event, oldVersion: version, newVersion: version, rotatedAt: string }),
};
