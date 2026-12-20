import {
  secretPermissions, SecretError,
  type CallInfo, type PluginContext, type SecretEventMap, type SecretMetadata, type SecretPermissionOperation,
  type SecretScope, type SecretScopeProvider, type SecretSelector, type SecretValue,
} from "@windline/sdk";
import { fail, validate } from "./contract";
import type { Store } from "./store";

type Identity = { ownerUserId?: string; delegation?: string };

function callerScope({ caller }: CallInfo): SecretScope {
  const plugin = /^plugin:([a-zA-Z0-9._-]+)(?::|$)/.exec(caller)?.[1];
  if (!plugin) fail("SECRET_PERMISSION_DENIED");
  return { kind: "plugin", plugin };
}

function eventData({ caller }: CallInfo, { provider, id, name, scope }: SecretMetadata, input?: Identity) {
  return { provider, id, name, scope, caller, ...(input?.ownerUserId && { ownerUserId: input.ownerUserId }) };
}

function cloneMetadata(m: SecretMetadata): SecretMetadata {
  return {
    ...m,
    scope: { ...m.scope },
    ...(m.labels !== undefined && { labels: { ...m.labels } }),
  };
}

function cloneEvent<K extends keyof SecretEventMap>(data: SecretEventMap[K]): SecretEventMap[K] {
  return { ...data, scope: { ...data.scope } };
}

export function createProvider(context: PluginContext, store: Store, operator = false): SecretScopeProvider {
  function authorize(call: CallInfo, input: Identity, scope: SecretScope, operation: SecretPermissionOperation) {
    if (operator) return;
    try {
      const permission = secretPermissions.forScope(scope, operation);
      if (input.delegation !== undefined) {
        // Core's delegation+caller check expects the proof to name the caller.
        // Verify the plugin audience separately here.
        const proof = context.tokens.verifyDelegation(input.delegation, { expectedPlugin: context.name });
        if (input.ownerUserId !== undefined && input.ownerUserId !== proof.userId) fail("SECRET_PERMISSION_DENIED");
        if ("userId" in scope && proof.userId !== "root" && proof.userId !== scope.userId) fail("SECRET_PERMISSION_DENIED");
        if (proof.permissions && !proof.permissions.some(pattern => pattern === "*" || pattern === permission ||
            (pattern.endsWith(".*") && permission.startsWith(pattern.slice(0, -1))))) fail("SECRET_PERMISSION_DENIED");
        if (context.permissions.check({ userId: proof.userId, caller: call.caller, permission }).allowed) return;
      } else if (context.permissions.check({ principal: call.caller, permission }).allowed) {
        return;
      }
    } catch { /* Do not propagate credential or token errors. */ }
    fail("SECRET_PERMISSION_DENIED");
  }

  async function select(call: CallInfo, input: SecretSelector & Identity, operation: SecretPermissionOperation) {
    if (input.id !== undefined) {
      const metadata = await store.find({ id: input.id });
      if (!operator) authorize(call, input, metadata?.scope ?? callerScope(call), operation);
      return metadata;
    }
    const scope = input.scope ?? callerScope(call);
    authorize(call, input, scope, operation);
    return store.find({ name: input.name, scope });
  }

  async function emit<K extends keyof SecretEventMap, T>(event: K, data: SecretEventMap[K], run: () => Promise<T>) {
    try {
      const end = await context.emit("secret@1", event, cloneEvent(data), run, { editableFields: [] });
      if (end.cancelled) fail("SECRET_CANCELLED");
    } catch (error) {
      if (error instanceof SecretError) throw error;
      fail("SECRET_BACKEND_UNAVAILABLE");
    }
  }

  async function write(call: CallInfo, input: Identity, metadata: SecretMetadata, value: SecretValue,
                       previous: SecretMetadata | null, operation: "put" | "rotate") {
    const { expiresAt } = metadata;
    await emit("SecretWrite", {
      ...eventData(call, metadata, input), operation, ...(expiresAt && { expiresAt }),
    }, async () => {
      await store.put(metadata, value, previous);
      return cloneMetadata(metadata);
    });
    return metadata;
  }

  return {
    async describe() {
      return { id: context.name, label: "Local Secrets", readOnly: false, supportsVersioning: false };
    },
    async put(call, raw) {
      const input = validate("put", raw);
      const scope = input.scope ?? callerScope(call);
      authorize(call, input, scope, "write");
      const { name, value, expiresAt, description, labels } = input;
      const previous = await store.find({ name, scope });
      if (previous && input.ifNotExists) fail("SECRET_CONFLICT");
      const now = new Date().toISOString();
      return write(call, input, {
        provider: context.name, id: previous?.id ?? crypto.randomUUID(), scope, name,
        version: (previous?.version ?? 0) + 1, createdAt: previous?.createdAt ?? now, updatedAt: now,
        ...(previous?.rotatedAt && { rotatedAt: previous.rotatedAt }),
        ...(expiresAt && { expiresAt }), ...(description !== undefined && { description }), ...(labels && { labels }),
      }, value, previous, "put");
    },
    async get(call, raw) {
      const input = validate("get", raw);
      // If a rotation wins during a pre-hook, apply policy to the new version.
      for (let attempt = 0; ; attempt++) {
        const metadata = await select(call, input, "read");
        if (!metadata || (input.version !== undefined && metadata.version !== input.version)) fail("SECRET_NOT_FOUND");
        let value!: SecretValue;
        try {
          await emit("SecretRead", { ...eventData(call, metadata, input), version: metadata.version }, async () => {
            value = await store.get(metadata);
            return cloneMetadata(metadata);
          });
          return { metadata, value };
        } catch (error) {
          if (attempt || !(error instanceof SecretError) || error.code !== "SECRET_CONFLICT") throw error;
        }
      }
    },
    async getMetadata(call, raw) {
      const input = validate("get", raw);
      const metadata = await select(call, input, "list");
      return input.version === undefined || metadata?.version === input.version ? metadata : null;
    },
    async list(call, raw = {}) {
      const input = validate("list", raw);
      const scope = input.scope ?? callerScope(call);
      authorize(call, input, scope, "list");
      const labels = input.labels ? Object.entries(input.labels) : [];
      const rows = await store.list(scope, input.prefix);
      return labels.length ? rows.filter(m => labels.every(([k, v]) => m.labels?.[k] === v)) : rows;
    },
    async delete(call, raw) {
      const input = validate("delete", raw);
      const metadata = await select(call, input, "delete");
      if (!metadata) return { deleted: false };
      await emit("SecretDelete", eventData(call, metadata, input), async () => {
        await store.delete(metadata);
        return { deleted: true };
      });
      return { deleted: true };
    },
    async rotate(call, raw) {
      const input = validate("rotate", raw);
      const previous = await select(call, input, "rotate");
      if (!previous) fail("SECRET_NOT_FOUND");
      if (input.expectedVersion !== undefined && previous.version !== input.expectedVersion) fail("SECRET_CONFLICT");
      const now = new Date().toISOString();
      const metadata = await write(call, input, {
        ...previous, version: previous.version + 1, rotatedAt: now, updatedAt: now,
        ...(input.expiresAt && { expiresAt: input.expiresAt }),
      }, input.newValue, previous, "rotate");
      const data: SecretEventMap["SecretRotated"] = {
        ...eventData(call, metadata), oldVersion: previous.version, newVersion: metadata.version, rotatedAt: now,
      };
      try { await context.emit("secret@1", "SecretRotated", cloneEvent(data), undefined, { editableFields: [] }); }
      catch { /* Advisory only. The new version has already committed. */ }
      return metadata;
    },
  };
}
