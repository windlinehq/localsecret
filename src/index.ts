import {
  SECRET_EDITABLE_FIELDS, SECRET_MAX_VALUE_BYTES, SecretError,
  type PluginDefinition, type PluginRunInvocation, type SecretScopeProvider,
} from "@windline/sdk";
import { eventSchemas, fail } from "./contract";
import { registerCli } from "./cli";
import { createProvider } from "./provider";
import { Store } from "./store";

async function readValue() {
  if (process.stdin.isTTY) throw new Error("Redirect the secret into stdin.");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > SECRET_MAX_VALUE_BYTES + 2) fail("SECRET_VALUE_TOO_LARGE");
    chunks.push(chunk);
  }
  const value = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks)).replace(/\r?\n$/, "");
  if (!value) throw new Error("No value received on stdin.");
  return value;
}

async function runCli(store: Store, invocation: PluginRunInvocation) {
  const { args, context, userId, token, cli } = invocation;
  if (userId !== "root" || context.tokens.verify(token).userId !== "root") fail("SECRET_PERMISSION_DENIED");
  const admin = createProvider(context, store, true);
  const call = { caller: "root" };
  return registerCli({
    status: () => store.status(),
    async selectBackend(target, expected) {
      try { return await store.selectBackend(target, expected); }
      catch (error) {
        if (error instanceof SecretError && error.code === "SECRET_BACKEND_UNAVAILABLE") {
          throw new Error(`Cannot use ${target}. Check file access or unlock the OS keychain, then retry setup.`);
        }
        throw error;
      }
    },
    migrate: target => store.migrate(target),
    async put(plugin, name) {
      const { id } = await admin.put(call, {
        name, scope: { kind: "plugin", plugin }, value: await readValue(), ifNotExists: true,
      });
      return `secret:${id}:${context.name}`;
    },
    async list(plugin) { return admin.list(call, { scope: { kind: "plugin", plugin } }); },
    async rotate(id) {
      return (await admin.rotate(call, { id, newValue: await readValue() })).version;
    },
    async delete(id) {
      return (await admin.delete(call, { id })).deleted;
    },
  })(args, cli);
}

let active: { store: Store; provider: SecretScopeProvider } | undefined;
function runtime() {
  return active ?? fail("SECRET_BACKEND_UNAVAILABLE");
}

const secrets: SecretScopeProvider = {
  describe: call => runtime().provider.describe!(call),
  put: (call, input) => runtime().provider.put(call, input),
  get: (call, input) => runtime().provider.get(call, input),
  getMetadata: (call, input) => runtime().provider.getMetadata(call, input),
  list: (call, filter) => runtime().provider.list(call, filter),
  rotate: (call, input) => runtime().provider.rotate(call, input),
  delete: (call, input) => runtime().provider.delete(call, input),
};

export default {
  scopes: { "secret@1": secrets },
  eventSchemas,
  editableFields: SECRET_EDITABLE_FIELDS,
  init(context) {
    const store = new Store(context.dataDir);
    active = { store, provider: createProvider(context, store) };
  },
  async unload() {
    const store = active?.store;
    active = undefined;
    await store?.close();
  },
  async run(invocation) {
    try { return await runCli(runtime().store, invocation); }
    catch (error) {
      if (error instanceof SecretError && error.code === "SECRET_BACKEND_UNAVAILABLE") {
        const message = "Secret storage unavailable. Check file access and the OS keychain, then retry. Run status to check the active backend.";
        const cli = invocation.cli;
        if (cli) cli.io.err(cli.ui.color ? cli.ui.pc.red(cli.terminalLine(message)) : message);
        else console.error(message);
        return 1;
      }
      if (invocation.cli?.isCancelled(error)) return invocation.cli.printError(error);
      if (invocation.cli) return invocation.cli.printError(error);
      throw error;
    }
  },
} satisfies PluginDefinition;
