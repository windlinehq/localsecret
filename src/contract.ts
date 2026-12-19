import Ajv2020 from "ajv/dist/2020";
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
const labels = { type: "object", additionalProperties: string };
const value = { anyOf: [string, object({ data: string, mimeType: identifier })] };
const common = { scope, ownerUserId: identifier, delegation: identifier };
const selector = { ...common, id: identifier, name: string };
const ajv = new Ajv2020({ ownProperties: true, addUsedSchema: false });
const validators = {
  put: ajv.compile(object({ ...common, name: string, value, description: string, labels,
    expiresAt: string, ifNotExists: { type: "boolean" } }, ["name", "value"])),
  get: ajv.compile(object({ ...selector, version }, [])),
  list: ajv.compile(object({ ...common, prefix: string, labels }, [])),
  delete: ajv.compile(object(selector, [])),
  rotate: ajv.compile(object({ ...selector, expectedVersion: version, newValue: value, expiresAt: string }, ["newValue"])),
  value: ajv.compile(value),
};

function checkSize(value: SecretValue) {
  if (typeof value === "string") {
    if (Buffer.byteLength(value) > SECRET_MAX_VALUE_BYTES) fail("SECRET_VALUE_TOO_LARGE");
  } else {
    if (value.data.length > 4 * Math.ceil(SECRET_MAX_VALUE_BYTES / 3)) fail("SECRET_VALUE_TOO_LARGE");
    const decoded = Buffer.from(value.data, "base64");
    if (decoded.toString("base64") !== value.data) fail("SECRET_INVALID_SELECTOR");
    if (decoded.length > SECRET_MAX_VALUE_BYTES) fail("SECRET_VALUE_TOO_LARGE");
  }
}

export function decode(raw: string): SecretValue {
  const parsed = JSON.parse(raw);
  if (!validators.value(parsed)) fail("SECRET_BACKEND_UNAVAILABLE");
  checkSize(parsed as SecretValue);
  return parsed as SecretValue;
}

type Fields = Partial<PutSecretInput> & { id?: string; newValue?: SecretValue };

// Snapshot caller-owned arguments before awaiting storage, permission checks or hooks.
export function validate<T extends Fields>(method: Exclude<keyof typeof validators, "value">, input: T): T {
  let data: T;
  try { data = structuredClone(input); } catch { fail("SECRET_INVALID_SELECTOR"); }
  if (method !== "list" && data?.name !== undefined &&
      (typeof data.name !== "string" || !data.name.trim() || data.name.length > 256 ||
       /[\x00-\x1f\x7f-\x9f/\\]|\.\./.test(data.name))) fail("SECRET_INVALID_NAME");
  const valid: boolean = validators[method](data);
  if (!valid || (data.labels !== undefined && Object.getPrototypeOf(data.labels) !== Object.prototype)) {
    fail("SECRET_INVALID_SELECTOR");
  }
  if (method !== "put" && method !== "list" &&
      ((data.id === undefined) === (data.name === undefined) ||
       (data.id !== undefined && data.scope !== undefined))) fail("SECRET_INVALID_SELECTOR");
  if (data.expiresAt !== undefined && !Number.isFinite(Date.parse(data.expiresAt))) fail("SECRET_INVALID_SELECTOR");
  if (method === "put") checkSize(data.value!);
  if (method === "rotate") checkSize(data.newValue!);
  return data;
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
