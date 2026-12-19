import {
  SECRET_EDITABLE_FIELDS, SECRET_MAX_VALUE_BYTES, SecretError,
  type PluginDefinition, type PluginRunInvocation, type SecretScopeProvider,
} from "@windline/sdk";
import { eventSchemas, fail } from "./contract";
import { createProvider } from "./provider";
import { Store } from "./store";

const usage = `Usage
  windline plugin localsecret status
  windline plugin localsecret migrate <sqlite|files|keychain>
  windline plugin localsecret put <plugin> <name> < value.txt
  windline plugin localsecret list <plugin>
  windline plugin localsecret rotate <id> < value.txt
  windline plugin localsecret delete <id>

Put creates a new secret. Use rotate to replace it. Values come from redirected UTF-8 stdin.`;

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

async function runCli(store: Store, { args, context, userId, token }: PluginRunInvocation) {
  if (userId !== "root" || context.tokens.verify(token).userId !== "root") fail("SECRET_PERMISSION_DENIED");
  const admin = createProvider(context, store, true);
  const call = { caller: "root" };
  const [command, arg, name] = args;
  if (!args.length || command === "--help") {
    console.log(usage);
  } else if (command === "status" && args.length === 1) {
    console.log(JSON.stringify(await store.status()));
  } else if (command === "migrate" && args.length === 2 && (arg === "files" || arg === "sqlite" || arg === "keychain")) {
    const moved = await store.migrate(arg);
    console.log(`Active backend: ${arg}. Migrated ${moved} secrets.`);
  } else if (command === "put" && args.length === 3) {
    const { id } = await admin.put(call, {
      name, scope: { kind: "plugin", plugin: arg }, value: await readValue(), ifNotExists: true,
    });
    console.log(`secret:${id}:${context.name}`);
  } else if (command === "list" && args.length === 2) {
    console.log(JSON.stringify(await admin.list(call, { scope: { kind: "plugin", plugin: arg } }), null, 2));
  } else if (command === "rotate" && args.length === 2) {
    const { version } = await admin.rotate(call, { id: arg, newValue: await readValue() });
    console.log(`Rotated to version ${version}.`);
  } else if (command === "delete" && args.length === 2) {
    const { deleted } = await admin.delete(call, { id: arg });
    console.log(deleted ? "Deleted." : "No such secret.");
  } else {
    console.error(usage);
    return 2;
  }
  if (["migrate", "put", "rotate", "delete"].includes(command)) {
    const { backend, pending } = await store.status();
    if (pending) {
      console.error(`${pending} old or staged values await cleanup. Run migrate ${backend} after restoring access.`);
      return 1;
    }
  }
  return 0;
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
        console.error("Secret storage unavailable. Check file access and the OS keychain, then retry. Run status to check the active backend.");
        return 1;
      }
      throw error;
    }
  },
} satisfies PluginDefinition;
