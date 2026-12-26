import type { CliDocSpec, PluginCliHost } from "@windline/sdk";
import type { Backend } from "./store";

export interface LocalSecretCliActions {
  selectBackend(target: Backend, expected: Backend): Promise<number>;
  status(): Promise<{ backend: Backend; count: number; pending: number }>;
  migrate(target: Backend): Promise<number>;
  put(plugin: string, name: string): Promise<string>;
  list(plugin: string): Promise<readonly { id: string; name: string; version: number }[]>;
  rotate(id: string): Promise<number>;
  delete(id: string): Promise<boolean>;
}

const backends: readonly { value: Backend; label: string }[] = [
  { value: "sqlite", label: "SQLite database" },
  { value: "files", label: "Private files" },
  { value: "keychain", label: "OS keychain" },
];
const commands = ["setup", "status", "migrate", "put", "list", "rotate", "delete"] as const;
type Command = typeof commands[number];

export const localSecretCliDoc: CliDocSpec = {
  title: "Windline Local Secrets",
  command: "windline plugin localsecret",
  summary: "Manage local secret storage and its active backend.",
  sections: [
    { title: "Storage", commands: [
      { name: "setup", hint: "Choose the backend for an empty store", tip: "Run in a terminal. Use migrate to switch a store that already holds secrets." },
      { name: "status", hint: "Show active backend, count and pending cleanup" },
      { name: "migrate", hint: "Move secrets to a storage backend", args: "<sqlite|files|keychain>" },
    ] },
    { title: "Secrets", commands: [
      { name: "put", hint: "Create a secret from redirected stdin", args: "<plugin> <name> < value.txt" },
      { name: "list", hint: "List secret metadata for a plugin", args: "<plugin>" },
      { name: "rotate", hint: "Replace a secret from redirected stdin", args: "<id> < value.txt" },
      { name: "delete", hint: "Delete a secret by ID", args: "<id>" },
    ] },
  ],
  tip: "Secret values must come from redirected UTF-8 stdin. The CLI never prompts for or prints values.",
};

const usage = `Usage
  windline plugin localsecret setup
  windline plugin localsecret status
  windline plugin localsecret migrate <sqlite|files|keychain>
  windline plugin localsecret put <plugin> <name> < value.txt
  windline plugin localsecret list <plugin>
  windline plugin localsecret rotate <id> < value.txt
  windline plugin localsecret delete <id>

Put creates a new secret. Use rotate to replace it. Values come from redirected UTF-8 stdin.`;

function out(cli: PluginCliHost | undefined, line: string) { cli ? cli.io.out(line) : console.log(line); }
function err(cli: PluginCliHost | undefined, line: string) { cli ? cli.io.err(line) : console.error(line); }
function json(value: unknown) { return JSON.stringify(value, null, 2); }
function safe(value: unknown, cli: PluginCliHost) { return cli.terminalLine(String(value)); }

function usageFailure(cli: PluginCliHost | undefined, message: string, topic?: readonly string[]): number {
  if (cli?.interactive) return cli.printUsageError(message, localSecretCliDoc, topic);
  err(cli, usage);
  return 2;
}

function runtimeFailure(cli: PluginCliHost | undefined, error: unknown): number {
  if (!cli) throw error;
  return cli.printError(error);
}

async function promptPlugin(cli: PluginCliHost): Promise<string> {
  return cli.prompts.text("Plugin name");
}

async function setup(cli: PluginCliHost, actions: LocalSecretCliActions): Promise<number> {
  const current = await actions.status();
  if (current.count || current.pending) {
    out(cli, cli.keyValues([["Active backend", current.backend], ["Secrets", String(current.count)], ["Pending cleanup", String(current.pending)]]));
    if (current.pending) out(cli, `Run windline plugin localsecret migrate ${current.backend} to retry cleanup.`);
    out(cli, "Run windline plugin localsecret migrate <sqlite|files|keychain> to move existing secrets.");
    return 0;
  }
  const choices = backends.map((item) => item.value === current.backend ? { ...item, hint: "Current" } : item);
  choices.sort((a, b) => Number(b.value === current.backend) - Number(a.value === current.backend));
  const target = await cli.prompts.select("Choose local secret storage", choices);
  out(cli, cli.keyValues([["Active backend", current.backend], ["Selected backend", target]]));
  if (target !== current.backend) {
    if (!(await cli.prompts.confirm("Switch the empty store to this backend?", false))) return 0;
    await actions.selectBackend(target, current.backend);
    out(cli, `Active backend is now ${target}.`);
    if (await pendingResult(actions, cli)) return 1;
  }
  out(cli, "Run windline plugin localsecret status to inspect storage.");
  out(cli, "Use windline plugin localsecret put <plugin> <name> with redirected stdin to add a secret.");
  return 0;
}

async function pickSecret(cli: PluginCliHost, actions: LocalSecretCliActions): Promise<string | undefined> {
  const plugin = await promptPlugin(cli);
  const secrets = await actions.list(plugin);
  if (!secrets.length) {
    out(cli, cli.emptyHint("No secrets found for that plugin."));
    return undefined;
  }
  return cli.prompts.select("Choose a secret", secrets.map((item) => ({
    value: item.id,
    label: safe(item.name, cli),
    hint: safe(item.id, cli),
  })), true);
}

export function registerCli(actions: LocalSecretCliActions) {
  return async (inputArgs: readonly string[], cli?: PluginCliHost): Promise<number> => {
    const topic = cli?.parseHelpTopic(inputArgs, localSecretCliDoc)
      ?? (inputArgs[0] === "help" ? inputArgs.slice(1)
        : inputArgs.length === 1 && (inputArgs[0] === "--help" || inputArgs[0] === "-h") ? []
        : inputArgs.length === 2 && (inputArgs[1] === "--help" || inputArgs[1] === "-h") ? [inputArgs[0]!]
        : undefined);
    if (topic) {
      if (!topic.length && !cli?.interactive) { out(cli, usage); return 0; }
      if (cli) {
        const rendered = cli.renderHelp(localSecretCliDoc, topic);
        if (rendered) { out(cli, rendered); return 0; }
        err(cli, cli.ui.pc.red("Unknown help topic. Try windline plugin localsecret --help."));
        return 2;
      }
      if (topic.length === 0 || commands.includes(topic[0] as Command)) { out(undefined, usage); return 0; }
      err(undefined, "Unknown help topic. Try windline plugin localsecret --help.");
      return 2;
    }

    let args = [...inputArgs];
    let fromMenu = false;
    try {
      if (!args.length) {
        if (!cli?.interactive) { out(cli, usage); return 0; }
        const picked = await cli.browseMenu(localSecretCliDoc);
        if (!picked) return 0;
        args = picked;
        fromMenu = true;
        if (args[0] === "migrate") {
          const target = await cli.prompts.select<Backend>("Choose a backend", backends.map(({ value, label }) => ({ value, label })));
          args.push(target);
          if (!(await cli.prompts.confirm(`Migrate secrets to ${backends.find((item) => item.value === target)?.label ?? target}?`, false))) return 0;
        } else if (args[0] === "put") {
          args.push(await promptPlugin(cli), await cli.prompts.text("New secret name"));
        } else if (args[0] === "list") {
          args.push(await promptPlugin(cli));
        } else if (args[0] === "rotate" || args[0] === "delete") {
          const id = await pickSecret(cli, actions);
          if (!id) return 0;
          args.push(id);
          if (!(await cli.prompts.confirm(args[0] === "delete" ? "Delete this secret?" : "Replace this secret?", false))) return 0;
        }
      }
    } catch (error) {
      return runtimeFailure(cli, error);
    }

    const [command, arg, name] = args;
    if (!commands.includes(command as Command)) return usageFailure(cli, `Unknown Local Secrets command "${command ?? ""}".`, []);
    if (fromMenu && (command === "put" || command === "rotate") && process.stdin.isTTY) {
      const commandArgs = command === "put" ? `${arg} ${name}` : arg;
      return usageFailure(cli, `Use redirected stdin for the secret value: windline plugin localsecret ${command} ${commandArgs} < value.txt`, [command]);
    }
    try {
      if (command === "setup" && args.length === 1) {
        if (!cli?.interactive) {
          err(cli, "Setup requires a terminal. Run windline plugin localsecret status or use migrate <sqlite|files|keychain> to select a backend explicitly.");
          return 2;
        }
        return await setup(cli, actions);
      }
      if (command === "status" && args.length === 1) {
        const status = await actions.status();
        out(cli, cli?.interactive
          ? cli.keyValues([["Backend", status.backend], ["Secrets", String(status.count)], ["Pending cleanup", String(status.pending)]])
          : JSON.stringify(status));
        return 0;
      }
      if (command === "migrate" && args.length === 2 && backends.some((item) => item.value === arg)) {
        const moved = await actions.migrate(arg as Backend);
        out(cli, `Active backend: ${arg}. Migrated ${moved} secrets.`);
        return await pendingResult(actions, cli);
      }
      if (command === "put" && args.length === 3) {
        out(cli, await actions.put(arg!, name!));
        return await pendingResult(actions, cli);
      }
      if (command === "list" && args.length === 2) {
        const secrets = await actions.list(arg!);
        out(cli, cli?.interactive
          ? secrets.length ? cli.table(["ID", "Name", "Version"], secrets.map((item) => [safe(item.id, cli), safe(item.name, cli), String(item.version)])) : cli.emptyHint("No secrets found.")
          : json(secrets));
        return 0;
      }
      if (command === "rotate" && args.length === 2) {
        const version = await actions.rotate(arg!);
        out(cli, `Rotated to version ${version}.`);
        return await pendingResult(actions, cli);
      }
      if (command === "delete" && args.length === 2) {
        const deleted = await actions.delete(arg!);
        out(cli, deleted ? "Deleted." : "No such secret.");
        return await pendingResult(actions, cli);
      }
      return usageFailure(cli, `Check the arguments for ${command}.`, [command]);
    } catch (error) {
      return runtimeFailure(cli, error);
    }
  };
}

async function pendingResult(actions: LocalSecretCliActions, cli?: PluginCliHost): Promise<number> {
  const { backend, pending } = await actions.status();
  if (!pending) return 0;
  err(cli, `${pending} old or staged values await cleanup. Run migrate ${backend} after restoring access.`);
  return 1;
}
