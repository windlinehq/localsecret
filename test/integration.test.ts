import { expect, test } from "bun:test";
import { createPluginCliHost, ensureHome, startCore } from "@windline/core";
import type { PluginContext, SecretMetadata } from "@windline/sdk";
import { mkdtempDisposable, symlink } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const name = "windline-localsecret";
const root = resolve(import.meta.dir, "..");
const cli = resolve(root, "../core/bin/windline.ts");
const secret = "sensitive-xyz";
const replacement = "sensitive-abc";

async function fixture() {
  const temp = await mkdtempDisposable(join(tmpdir(), "localsecret-home-"));
  const home = temp.path;
  await ensureHome(home);
  await symlink(root, join(home, "plugins", name), "dir");
  const client = join(home, "plugins", "client");
  await Bun.write(join(client, "windline.json"), JSON.stringify({
    name: "client", entry: "index.ts", require: ["secret@1"],
    hooks: ["SecretRead", "SecretWrite", "SecretDelete", "SecretRotated"].map(event => "secret@1:" + event),
  }));
  const path = join(client, "index.ts");
  await Bun.write(path, `
    export const state = { events: [] };
    const observe = {
      check(envelope) { if (state.block === envelope.event) return { cancel: true }; },
      end(end) { state.events.push(end); }
    };
    export default {
      init(context) { state.context = context; },
      hooks: { "secret@1:SecretRead": observe, "secret@1:SecretWrite": observe,
               "secret@1:SecretDelete": observe, "secret@1:SecretRotated": observe },
    };
  `);
  const core = await startCore({ home, log() {} });
  expect(core.rejected).toEqual([]);
  const state: { events: unknown[]; block?: string; context: PluginContext } = (await import(path)).state;
  const call = (method: string, input: unknown) => state.context.scopes.call("secret@1", name, method, input);
  function run(args: string[], stdin = "", success = true) {
    const result = Bun.spawnSync([process.execPath, cli, "plugin", "localsecret", ...args], {
      env: { ...process.env, WINDLINE_HOME: home }, stdin: Buffer.from(stdin),
    });
    const output = result.stdout.toString() + result.stderr.toString();
    expect(output).not.toContain(secret);
    expect(output).not.toContain(replacement);
    expect(result.exitCode === 0, output).toBe(success);
    return result.stdout.toString().trim();
  }
  return {
    core, state, call, run, home,
    async [Symbol.asyncDispose]() { await core.stop(); await temp[Symbol.asyncDispose](); },
  };
}

test("setup selects files through the plugin entry point", async () => {
  await using f = await fixture();
  expect(JSON.parse(f.run(["status"]))).toMatchObject({ backend: "sqlite" });
  const cli = createPluginCliHost({
    interactive: true,
    io: { out() {}, err() {} },
    prompts: {
      async select(_message, choices) { return choices.find(({ value }) => value === "files")!.value; },
      async confirm(_message, initialValue) { expect(initialValue).toBe(false); return true; },
      async text() { throw new Error("Unexpected text prompt"); },
      async multiselect() { throw new Error("Unexpected multiselect prompt"); },
      async password() { throw new Error("Unexpected password prompt"); },
    },
  });
  expect(await f.core.runPlugin(name, ["setup"], cli)).toBe(0);
  expect(JSON.parse(f.run(["status"]))).toEqual({ backend: "files", count: 0, pending: 0 });
});

test("Core permissions use the stored scope, hooks can cancel, and events are redacted", async () => {
  await using f = await fixture();
  const { call, state, core: { permissions: p, tokens } } = f;
  expect(state.context.scopes.providers("secret@1")).toEqual([name]);
  await expect(call("put", { name: "a", value: secret })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  p.createUser("service");
  p.attachPrincipal("plugin:client", "service");
  p.grantUserPermission("service", "secret.plugin.client.*");
  const { id } = await call("put", { name: "a", value: secret }) as SecretMetadata;
  expect(await call("get", { id })).toMatchObject({ value: secret });
  p.denyUserPermission("service", "secret.plugin.client.read");
  await expect(call("get", { id })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  expect(await call("getMetadata", { id })).toMatchObject({ name: "a" });
  p.removeUserDeny("service", "secret.plugin.client.read");
  for (const [event, method, input] of [
    ["SecretWrite", "rotate", { id, newValue: replacement }],
    ["SecretRead", "get", { id }],
    ["SecretDelete", "delete", { id }],
  ] as const) {
    state.block = event;
    await expect(call(method, input)).rejects.toThrow("SECRET_CANCELLED");
  }
  state.block = undefined;
  expect(await call("rotate", { id, newValue: replacement, expectedVersion: 1 })).toMatchObject({ id, version: 2 });
  expect(state.events.at(-1)).toMatchObject({ envelope: { event: "SecretRotated", data: { oldVersion: 1, newVersion: 2 } } });
  expect(await call("delete", { id })).toEqual({ deleted: true });

  const scope = { kind: "user", userId: "alice" };
  p.createUser("alice");
  p.grantUserPermission("alice", "secret.user.alice.*");
  p.grantUserPermission("service", "secret.user.alice.*");
  const { token } = tokens.mint({ userId: "alice" });
  const { delegation } = tokens.signDelegation({ token, plugin: name, permissions: ["secret.user.alice.write"] });
  const personal = await call("put", { scope, name: "key", value: secret, delegation }) as SecretMetadata;
  await expect(call("get", { id: personal.id, delegation })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  await expect(call("put", { scope, name: "key", value: secret, delegation, ownerUserId: "eve" }))
    .rejects.toThrow("SECRET_PERMISSION_DENIED");
  const wrong = tokens.signDelegation({ token, plugin: "client" });
  await expect(call("get", { id: personal.id, delegation: wrong.delegation })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  p.revokeUserPermission("service", "secret.user.alice.*");
  await expect(call("get", { id: personal.id })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  const events = JSON.stringify(state.events);
  for (const sensitive of [secret, replacement, token, delegation]) expect(events).not.toContain(sensitive);
});

test("CLI migration switches a running provider without changing existing references", async () => {
  await using f = await fixture();
  const { permissions: p } = f.core;
  p.createUser("service");
  p.attachPrincipal("plugin:client", "service");
  p.grantUserPermission("service", "secret.plugin.client.read");
  const ref = f.run(["put", "client", "api"], secret + "\n");
  expect(ref).toMatch(/^secret:[0-9a-f-]+:windline-localsecret$/);
  const id = ref.split(":")[1];
  f.run(["put", "client", "api"], replacement, false);
  expect(await f.call("get", { id })).toMatchObject({ value: secret });
  f.run(["migrate", "files"]);
  expect(JSON.parse(f.run(["status"]))).toMatchObject({ backend: "files", count: 1 });
  expect(await f.call("get", { id })).toMatchObject({ value: secret });
  f.run(["rotate", id], replacement);
  f.run(["migrate", "sqlite"]);
  expect(JSON.parse(f.run(["list", "client"]))[0]).toMatchObject({ id, version: 2 });
  expect(await f.call("get", { id })).toMatchObject({ value: replacement });
  f.run(["delete", id]);
  await expect(f.call("get", { id })).rejects.toThrow("SECRET_NOT_FOUND");
});
