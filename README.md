# windline-localsecret

Local [Windline](https://github.com/windlinehq/core) storage for `secret@1`. SQLite is the default. Switch to individual files or the OS keychain with one command. Existing secret IDs, versions and config references keep working.

## Install and choose storage

From this checkout, with a Windline home already set up, run

```sh
windline plugin install --local "$PWD" --copy
windline plugin localsecret setup
```

Restart a running Windline runtime after installing the plugin. Use the same Windline home and OS account for the CLI and the runtime.

In a terminal, setup defaults to the active backend. It can switch an empty store after confirmation and checks access to the destination before activating it. If the store has secrets or pending cleanup, setup shows the relevant `migrate` command. For scripts, use `status` to inspect storage and `migrate <backend>` to explicitly select a backend.

| Backend | Where values live |
| --- | --- |
| `sqlite` | Plaintext in the plugin's SQLite database. Works headless. |
| `files` | Plaintext JSON, one file per value under `values/`. Filenames are random and change on rotation. |
| `keychain` | One OS credential per value through [Bun.secrets](https://bun.com/docs/runtime/secrets). The OS credential service must be accessible to Windline. Platform size limits apply. |

Every backend uses `$WINDLINE_HOME/data/windline-localsecret/secrets.sqlite` for metadata, the active backend and cleanup records. Keep that index with the data. The default home is `~/.windline`. On Unix the plugin uses mode 0700 for directories and 0600 for data files. Keep names, descriptions and labels free of sensitive data. Protect the Windline home and backups, and install only trusted plugins.

## Migrate

For example, to move all secrets from SQLite into individual files, run

```sh
windline plugin localsecret migrate files
windline plugin localsecret status
```

Use `migrate keychain` or `migrate sqlite` to switch again. The same command selects a backend on an empty store. No config edits or restart are needed.

Migration reads each value back from the destination and verifies it before committing the switch. It includes every namespace and expired secret. Access can briefly block during the copy. A failed copy leaves the original backend active. A successful switch retires the old copies. The plugin never falls back to another backend when a value is inaccessible.

If interrupted, check `status` for the active backend, secret count and number of pending removals. Restore access to both storage locations and repeat the migration. Running `migrate` with the active backend retries cleanup without moving data. A nonzero `pending` count means old or staged values may still exist. Moving data cannot erase old backups or guarantee forensic erasure.

## Give a plugin a secret

This example creates a key for `windline-search-exa`. Redirect UTF-8 input from a protected source. The CLI strips one trailing newline, rejects empty input and prints only the reference.

```sh
windline plugin localsecret put windline-search-exa api-key < /run/secrets/exa
```

Use the returned `secret:<id>:windline-localsecret` as the consumer's `apiKeySecret`. Grant its Core user permission to read that namespace. If the plugin already has an attached user, grant the permission to that user and skip creation and attachment.

```sh
windline user create exa-service
windline principal attach plugin:windline-search-exa exa-service
windline permission grant exa-service secret.plugin.windline-search-exa.read
```

The operator CLI runs as Windline root. Use the ID from the reference or metadata listing for rotation and deletion.

```sh
windline plugin localsecret list windline-search-exa
windline plugin localsecret rotate "$id" < /run/secrets/replacement
windline plugin localsecret delete "$id"
```

## Scope

The provider implements `describe`, `put`, `get`, `getMetadata`, `list`, `rotate` and `delete`. For example, a consumer declaring `"want": ["secret@1"]` can read its own key by name.

```ts
const result = await context.scopes.call("secret@1", "windline-localsecret", "get", {
  name: "api-key",
});
```

- Use an ID alone or a name with an optional scope. The default is the calling plugin. Explicit `plugin`, `user` and `plugin_user` scopes use the SDK's `secretPermissions.forScope` nodes. ID lookups check the stored scope. Metadata calls require `list`.
- Values are UTF-8 strings or `{ data, mimeType }` with standard padded base64. The limit is 65,536 UTF-8 or decoded bytes. Keychain writes that fail or truncate are rejected.
- SDK `put` replaces by name unless `ifNotExists` is true. CLI `put` always requires a new name. Rotation supports `expectedVersion`, retains metadata and keeps the original expiry unless given a new one. Only the current version is retained.
- Only `get` returns values. Read, write and delete hooks can cancel operations. Rotation also emits the advisory `SecretRotated` event. Hooks receive no values or delegation proofs.

## Development

With Bun and a sibling Windline Core checkout at `../core`, run `bun install --frozen-lockfile`, `bun run typecheck` and `bun test`. Tests use temporary homes and an in-memory keychain substitute.
