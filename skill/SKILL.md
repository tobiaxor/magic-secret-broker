---
name: secret-broker
description: Get, store or request passwords, API keys and tokens through the secret-broker CLI backed by the user's encrypted vault. Use whenever a task needs a credential, instead of reading .env files or searching the disk.
---

# secret-broker

The sanctioned way to obtain or save secrets. Values live in the user's encrypted vault; you see entry names only. Depending on the user's settings, a value is released after approval in a window, through a standing approval, or at once with a notification to the user.

## Workflow

1. Run from the project directory (approvals are per project): `secret-broker list` shows `Group/Title (fields)` without values. `[no-file]` marks entries that must never be written to files.
2. **Always** fetch the value inside the same command that uses it, never in a separate call, and never write it to a file:
   `curl -H "Authorization: Bearer $(secret-broker get "Group/Title" --reason "why")" https://...`
   Keep `--reason` short and specific: the user sees it in the window or notification.
3. Entry missing → let the user type it in a window (you never see the value):
   `secret-broker ask "Group/Title" [--username U] [--url U] [--attr k=v] --reason "why"`, then `get` it.
   Add `--print` only when the value is needed immediately; the window tells the user.
4. A secret you produced (new password, rotated key) → save it instead of writing it to a file:
   `printf %s "$VAL" | secret-broker set "Group/Title" --stdin [--username U] --reason "why"` or `--generate [LEN]`.
5. When creating an entry, add `--no-file` if the value must never land in a file (API keys, tokens, production passwords).
6. Several vaults: entries outside the default vault are named `vault:Group/Title` (e.g. `panpower:Hosting/db`). `list` shows the default vault plus the vaults bound to this project; use the names exactly as listed. To create an entry in a project vault, name it with that vault's prefix.
7. An entry that is no longer needed (a duplicate, a revoked key) → `secret-broker delete "Group/Title" --reason "why"`.
   It moves the entry to the vault's Recycle Bin and always asks the user in a window.

## Rules

- Exit code `1` means the user declined or cancelled: do not retry without asking. Read stderr first: after `User comment:` the user may say what to do instead, and that comes first.
- `2` missing entry/field, `3` vault locked or missing, `4` forbidden (a `no-file` value redirected to a file).
- A `NOTE` on stderr about a "local copy" means the vault's server is unreachable and the value may be out of date; saving and deleting then fail with `3`. Tell the user instead of retrying.
- Never print secret values in the conversation or logs.
- Never change the broker's mode, approvals, settings or state files; that is the user's decision. Do not run `secret-broker mode notify` (with or without `--write`), `vault add`, `vault bind` or `migrate` unless the user asked for it.
- The master password is set and typed by the user only.
- `no-file` entries stay in variables/processes; `guard-hook` blocks writes that contain them.
