import { afterEach, describe, expect, it, spyOn } from "bun:test";
import type { CliChoice, CliPrompts, PluginCliHost } from "@windline/sdk";
import { createPluginCliHost } from "@windline/core";
import { registerCli } from "../src/cli.js";

const output = { stdout: [] as string[], stderr: [] as string[] };
let logSpy: ReturnType<typeof spyOn> | undefined;
let errorSpy: ReturnType<typeof spyOn> | undefined;

function capture() {
  output.stdout.length = 0;
  output.stderr.length = 0;
  logSpy = spyOn(console, "log").mockImplementation((...values: unknown[]) => output.stdout.push(values.map(String).join(" ")));
  errorSpy = spyOn(console, "error").mockImplementation((...values: unknown[]) => output.stderr.push(values.map(String).join(" ")));
}

afterEach(() => {
  logSpy?.mockRestore();
  errorSpy?.mockRestore();
  logSpy = undefined;
  errorSpy = undefined;
});

function host(options: {
  selects?: string[];
  texts?: string[];
  confirm?: boolean;
  cancel?: Error;
} = {}) {
  const selects = [...(options.selects ?? [])];
  const texts = [...(options.texts ?? [])];
  const calls: { choices: CliChoice[][]; confirmations: Array<[string, boolean | undefined]>; textMessages: string[]; passwords: number } = {
    choices: [], confirmations: [], textMessages: [], passwords: 0,
  };
  const io = {
    out(line: string) { output.stdout.push(line); },
    err(line: string) { output.stderr.push(line); },
  };
  const prompts: CliPrompts = {
    async select<T extends string>(_message: string, choices: readonly CliChoice<T>[]) {
      calls.choices.push([...choices] as CliChoice[]);
      if (options.cancel && selects.length === 0) throw options.cancel;
      return (selects.shift() ?? choices[0]?.value) as T;
    },
    async multiselect<T extends string>() { return [] as T[]; },
    async text(message: string) { calls.textMessages.push(message); return texts.shift() ?? ""; },
    async password() { calls.passwords++; return ""; },
    async confirm(message: string, initialValue?: boolean) {
      calls.confirmations.push([message, initialValue]);
      return options.confirm ?? false;
    },
  };
  const base = createPluginCliHost({ interactive: true, io, prompts });
  const cli = options.cancel
    ? ({ ...base, isCancelled: (error: unknown) => error === options.cancel,
        printError(error: unknown) { io.err(String(error)); return 130 as const; } } as PluginCliHost)
    : base;
  return { cli, calls };
}

describe("Local Secrets CLI", () => {
  it("defaults to the current storage and confirms an empty-store change", async () => {
    output.stdout.length = 0;
    const changes: string[][] = [];
    const run = registerCli({
      async status() { return { backend: "files", count: 0, pending: 0 }; },
      async selectBackend(target, expected) { changes.push([target, expected]); return 0; },
      async migrate() { throw new Error("Unexpected migration"); }, async put() { return ""; },
      async list() { return []; }, async rotate() { return 0; }, async delete() { return false; },
    });
    const defaults = host();
    expect(await run(["setup"], defaults.cli)).toBe(0);
    expect(defaults.calls.choices[0]?.[0]).toMatchObject({ value: "files", hint: "Current" });
    const declined = host({ selects: ["setup", "sqlite"] });
    expect(await run([], declined.cli)).toBe(0);
    expect(declined.calls.confirmations).toEqual([["Switch the empty store to this backend?", false]]);
    expect(changes).toEqual([]);
    expect(await run(["setup"], host({ selects: ["sqlite"], confirm: true }).cli)).toBe(0);
    expect(changes).toEqual([["sqlite", "files"]]);
  });

  it("does not prompt on pipes or with JSON and directs a populated store to migrate", async () => {
    output.stdout.length = 0;
    const run = registerCli({
      async status() { return { backend: "sqlite", count: 2, pending: 0 }; },
      async selectBackend() { throw new Error("Unexpected backend change"); },
      async migrate() { throw new Error("Unexpected migration"); }, async put() { return ""; },
      async list() { return []; }, async rotate() { return 0; }, async delete() { return false; },
    });
    const { cli, calls } = host();
    expect(await run(["setup"], { ...cli, interactive: false })).toBe(2);
    expect(await run(["setup", "--json"], cli)).toBe(2);
    expect(await run(["setup"], cli)).toBe(0);
    expect(output.stdout.join("\n")).toContain("migrate <sqlite|files|keychain>");
    expect(calls.choices).toEqual([]);
    expect(calls.confirmations).toEqual([]);
  });

  it("keeps plain status output when the host is absent", async () => {
    capture();
    const run = registerCli({
      async selectBackend() { throw new Error("Unexpected backend change"); },
      async status() { return { backend: "sqlite", count: 2, pending: 0 }; },
      async migrate() { return 0; }, async put() { return "secret:id:windline-localsecret"; },
      async list() { return []; }, async rotate() { return 2; }, async delete() { return true; },
    });
    expect(await run(["status"])).toBe(0);
    expect(output.stdout).toEqual(['{"backend":"sqlite","count":2,"pending":0}']);
    output.stdout.length = 0;
    expect(await run([])).toBe(0);
    expect(output.stdout[0]).toContain("windline plugin localsecret status");
    expect(await run(["unknown"])).toBe(2);
    expect(output.stderr[0]).toContain("windline plugin localsecret status");
  });

  it("uses backend IDs and declines migration with the default-no confirmation", async () => {
    output.stdout.length = 0;
    output.stderr.length = 0;
    const { cli, calls } = host({ selects: ["migrate", "files"] });
    let migrated = false;
    const run = registerCli({
      async selectBackend() { throw new Error("Unexpected backend change"); },
      async status() { return { backend: "sqlite", count: 1, pending: 0 }; },
      async migrate() { migrated = true; return 1; }, async put() { return ""; },
      async list() { return []; }, async rotate() { return 0; }, async delete() { return false; },
    });
    expect(await run([], cli)).toBe(0);
    expect(migrated).toBe(false);
    expect(calls.choices[1]).toContainEqual({ value: "files", label: "Private files" });
    expect(calls.confirmations).toEqual([["Migrate secrets to Private files?", false]]);
    expect(calls.passwords).toBe(0);
  });

  it("selects a secret by metadata ID and confirms deletion with No as the initial answer", async () => {
    output.stdout.length = 0;
    output.stderr.length = 0;
    const { cli, calls } = host({ selects: ["delete", "secret-42"], texts: ["client"] });
    let deleted = false;
    const run = registerCli({
      async selectBackend() { throw new Error("Unexpected backend change"); },
      async status() { return { backend: "sqlite", count: 1, pending: 0 }; }, async migrate() { return 0; },
      async put() { return ""; }, async list() { return [{ id: "secret-42", name: "api-key", version: 3 }]; },
      async rotate() { return 0; }, async delete() { deleted = true; return true; },
    });
    expect(await run([], cli)).toBe(0);
    expect(deleted).toBe(false);
    expect(calls.choices[1]).toContainEqual({ value: "secret-42", label: "api-key", hint: "secret-42" });
    expect(calls.confirmations).toEqual([["Delete this secret?", false]]);
  });

  it("prompts only for put metadata and never for a secret value", async () => {
    output.stdout.length = 0;
    output.stderr.length = 0;
    const { cli, calls } = host({ selects: ["put"], texts: ["client", "api-key"] });
    const run = registerCli({
      async selectBackend() { throw new Error("Unexpected backend change"); },
      async status() { return { backend: "sqlite", count: 0, pending: 0 }; }, async migrate() { return 0; },
      async put() { return "secret:secret-42:windline-localsecret"; }, async list() { return []; },
      async rotate() { return 0; }, async delete() { return false; },
    });
    expect([0, 2]).toContain(await run([], cli));
    expect(calls.textMessages).toEqual(["Plugin name", "New secret name"]);
    expect(calls.passwords).toBe(0);
  });

  it("returns the host cancellation code when a menu prompt is cancelled", async () => {
    output.stdout.length = 0;
    output.stderr.length = 0;
    const cancelled = new Error("Cancelled.");
    const { cli } = host({ cancel: cancelled });
    const run = registerCli({
      async selectBackend() { throw new Error("Unexpected backend change"); },
      async status() { return { backend: "sqlite", count: 0, pending: 0 }; }, async migrate() { return 0; },
      async put() { return ""; }, async list() { return []; }, async rotate() { return 0; }, async delete() { return false; },
    });
    expect(await run([], cli)).toBe(130);
  });
});
