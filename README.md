# Magic Secret Broker

Give AI coding agents (Claude Code, Codex, Copilot CLI, Cursor…) the passwords and API keys they need **without pasting them into the chat or leaving them in `.env` files**.

Secrets live in an encrypted `.kdbx` vault (the KeePass file format), which you browse and edit in the broker's own **Secrets** window: no KeePass app is needed. The agent sees only entry names and runs a small CLI; each time it asks for a value, you decide in a window: once, for 24 hours, always in this project, or deny. If that is too many windows, switch a project (or everything) to **notify-only mode**: the agent gets the value at once and you get a small, silent notification in the corner of the screen and a history entry. Saving can work the same way.

Windows only (Credential Manager, tray icon). UI in English and Polish (picked from the Windows display language).

![approval window](docs/images/window-approve.png) ![notification](docs/images/tray-popup.png)

## Why

Agents need credentials to deploy, query databases or call APIs. The usual options are bad: secrets pasted into the conversation end up in transcripts, `.env` files get committed, and an agent with your whole password store has no reason to ask. secret-broker keeps one vault you control, asks before releasing anything, and logs every access.

## Install

Requires [uv](https://docs.astral.sh/uv/) and PowerShell 7.

```powershell
git clone https://github.com/tobiaxor/magic-secret-broker
pwsh magic-secret-broker/scripts/install.ps1
secret-broker init        # create a vault; you type the master password in a window
```

The installer asks for administrator rights and copies Python, the dependencies (pinned with hashes) and the scripts to `C:\Program Files\MagicSecretBroker`, so a program running as you cannot change them. It puts the command on the machine `PATH` and the tray in the common Startup folder. The Python it copies (`-Python`, default `C:\Python313`) must itself be writable by administrators only. Run it again to update; approve the administrator prompt only when you started the update yourself. You can also use an existing vault: point `vault` in the config (below) at it.

To teach your agent the workflow, copy [`skill/SKILL.md`](skill/SKILL.md) into its skills folder (Claude Code: `~/.claude/skills/secret-broker/SKILL.md`) or paste its rules into your `AGENTS.md` / `CLAUDE.md`.

## Usage

```bash
secret-broker list [--json]                          # entry names (Group/Title) and fields, no values
secret-broker get NAME [--field FIELD] [--reason "why"]
secret-broker set NAME [--stdin | --generate [LEN]] [--field FIELD] [--username U] [--url U] [--attr K=V]... [--no-file] [--reason "why"]
secret-broker ask NAME [--field FIELD]... [--username U] [--url U] [--attr K=V]... [--no-file] [--print] [--reason "why"]
secret-broker mode [prompt|notify|default] [--global | --project PATH] [--write]
secret-broker approvals [--revoke NAME [--project PATH]]
secret-broker open                                   # the Secrets window: browse, search, edit, unlock and lock the vault
secret-broker tray                                   # tray icon: Secrets window, mode, history, approvals, vault cache
secret-broker cache [status|off|clear]               # in-memory vault cache (turned on in the tray menu)
secret-broker init
secret-broker forget [--reason "why"]                # remove the remembered master password
secret-broker delete NAME [--reason "why"]           # move an entry to the Recycle Bin (always asks)
secret-broker vault [list|add|move|remove|bind|unbind|logout] [ID] ...   # several vaults (adding, moving and binding ask)
secret-broker migrate --to ID [--from ID] [--prefix GROUP] [--dry-run]  # copy entries to another vault (asks)
```

The agent fetches a value inside the command that uses it, so it never sits in a file or a shell variable between calls:

```bash
curl -H "Authorization: Bearer $(secret-broker get "Hosting/api-token" --reason "deploy staging")" https://api.example.com/deploy
```

The *project* is the directory the command runs from; a linked git worktree counts as its main repository.

Exit codes: `0` OK, `1` denied or cancelled, `2` missing entry or field, `3` vault locked or missing, `4` forbidden (`no-file` value redirected to a file).

### Windows

| | |
|---|---|
| **`get`** asks: **Once**, **For 24 hours**, **Always in this project**, **Allow every read for 5 minutes** or **Deny**. Nothing is asked when an approval already exists. Buttons arm after 0.8 s and Enter approves nothing, so a stray keypress cannot grant access. You can leave a comment for the agent when you deny ("use the test key"); it is printed on stderr. | ![get](docs/images/window-approve.png) |
| **`ask`** lets *you* type a secret the agent needs (an API key from a web console). The agent supplies only the name, reason and username/URL hints. "Always in this project" is ticked for a new entry: untick it if the agent should ask before reading it. | ![ask](docs/images/window-ask.png) |
| **`set`** saves a value the agent produced (a generated or rotated password) after you confirm. Changed fields are marked; the previous version stays in the entry's history. | ![set](docs/images/window-store.png) |

**`delete`** moves an entry to the vault's Recycle Bin after you confirm, and revokes its approvals in every project. It always asks: neither notify mode nor an "always" approval covers a deletion. Restore or empty the bin in the Secrets window.

Where commands run in the tray (Windows Hello protection or a Bitwarden vault), it shows one window at a time. While that window waits for you, reads that need no window (`get` with a standing approval or in notify mode, `list`) are still answered; further questions and every other command wait their turn. When the command that asked is killed, its approval window closes and counts as a refusal; a window where you type or review something to save stays open.

`init`, unlocking and `forget` have their own windows. With **Remember** ticked, the master password and derived key go to Windows Credential Manager, so later calls do not ask for it.

### The Secrets window

Double-click the tray icon (or run `secret-broker open`) to manage the vault yourself:

- a tree of groups and entries with search across names, usernames, URLs, notes and plain fields (Ctrl+F);
- the selected entry's fields, masked until you click the eye, with copy buttons. Copied values skip the Windows clipboard history and cloud clipboard and are cleared after 30 seconds (only if the clipboard still holds them). Copying a password is logged in the history;
- the entry's standing approvals, and its earlier versions (**History**) with a one-click restore. Every save sets the vault's history limits to unlimited, so KeePass or KeePassXC opening the file does not trim them to its default 10 versions;
- **New entry** / **Edit**: name (`Group/Title`, renaming moves the entry and carries its approvals and `no-file` state over), username, password with a generator, URL, notes, any number of extra fields (each plain or secret) and the `no-file` tag;
- **Delete** to the Recycle Bin (approvals revoked in every project); in the **Recycle Bin** view, restore to the original group, delete permanently or empty the bin. Right-click a group to rename it or delete it when empty.

Opened from the tray, the window unlocks with the remembered master password, or asks for it (and can remember it); with no vault yet, it creates one. Where Windows Hello is set up (a PIN is enough), the remembered password is used only after Hello confirms it is you; cancel the prompt and you type the master password instead. Opened with `secret-broker open`, which any process can run, it stays locked until you click **Use the remembered password** or type it. The window is excluded from screenshots, recordings and screen sharing. **Lock** (Ctrl+L), closing the window or 10 minutes without activity drop the decrypted vault and the password from memory and clear a copied value; **Forget the remembered password** on the locked screen removes it from Credential Manager. Every write takes the same lock as the CLI and is made on the file as it is on disk, so a save by an agent in the meantime is never lost; if the entry you are editing was itself changed meanwhile, the save is refused and you reopen it. While an agent's window holds the vault, the Secrets window says so and saves nothing. A new, renamed or restored entry never inherits approvals left under its name by an earlier entry. Changes appear in the tray history as made "by you".

![Secrets window](docs/images/secrets-main.png)
![edit entry](docs/images/secrets-edit.png)

### Notify-only mode and the tray icon

In `notify` mode a secret without a standing approval is released at once, and a small card slides into the bottom-right corner with the secret, project, field and reason. It makes no sound, never takes the keyboard focus and fades out after a few seconds (hover to keep it). A repeated read of the same secret and field in the same project shows no second card for 10 seconds; the history still lists every use. Click a card to open the history at that request. If the tray icon cannot be started, the broker falls back to the approval window. Secrets with an "always" or "24 hours" approval never ask and never notify.

![notification](docs/images/tray-popup.png)

Reading (`get`) and saving (`set`) have separate modes, each with a global default and per-project overrides. In saving notify mode the agent creates and overwrites entries without the confirmation window; the previous value stays in the entry's history. Set the modes in the tray window or with `secret-broker mode` (`--write` for saving). Turning notify mode **on** from the command line opens a confirmation window, because an agent could run that command; turning it off does not.

The tray icon (amber with a red dot while a global default is `notify`) opens a window with:

- **Mode**: reading and saving modes, globally and per project;
- **History**: every read, save and approval, with the decision and reason. Select a row (or right-click it) to turn notifications for that secret off or on;
- **Standing approvals**, which you can revoke;
- **Notifications**: show a card for every secret except the ones turned off, or only for the ones turned on (say, root and admin accounts). Every use is still logged either way. There is no command-line switch for this, so an agent cannot silence its own notifications.

![mode](docs/images/tray-mode.png)
![history](docs/images/tray-history.png)

### Which programs may ask

The broker looks at the program behind each command: the chain of parent processes and their digital signatures. Claude (signed by Anthropic), Codex (OpenAI) and Antigravity (`agy.exe` / `antigravity*.exe` signed by Google) are let in, and so is anything they start. Every other program stops at a window showing its path, signature, command line and who started it: **Once**, **For an hour**, **For 24 hours**, **Always**, **Deny** or **Always deny**. Closing the window or leaving it for three minutes denies.

**Allow every read for 5 minutes**, in this window and in the approval window, answers a burst: until it runs out, every `get` and `list` goes through for every program, project and vault, without a window. Each secret read this way is logged and, unless a standing approval covers it, shows a notification card (subject to the notification settings). A window that another program already has open may still need its own answer. Saving, deleting and changing settings still ask, and **Always deny** still refuses. The tray menu shows how long it lasts and ends it early with **Ask again now**. Use it only when you know what is asking: anything else running as you gets the same five minutes.

A remembered answer is bound to the path and the publisher (or the file's hash when it is unsigned). For an interpreter such as Python or PowerShell it is also bound to the whole command line and the hash of the script; inline code and bare shells cannot be remembered. A consent covers one command on one secret (say `get Group/Title`); another secret or another command asks again. **Always deny** covers the whole program. The broker does not see files a script imports or code injected through variables such as `NODE_OPTIONS`, so a program posing as a remembered one gets the same secrets as that one, and no others without asking. Consents saved by versions that did not name a secret are ignored. Review and forget the answers in the tray's **Programs** tab.

### Vault cache in memory

Every `get` opens the vault: start Python, decrypt the file and parse its XML (about 0.4 s for a vault with a few hundred entries; the slow Argon2 step is already skipped through the remembered key). With **Vault cache in memory** in the tray menu set to 1, 4 or 8 hours, the tray keeps the decrypted entries in its own process and `get` asks it through a named pipe that only your Windows account may open (no remote clients), which brings a `get` down to the Python start-up (about 0.15 s). Approvals, notifications, the audit log and the `no-file` check run exactly as before; the cache only answers what an entry holds.

The cache reloads when the `.kdbx` file changes, drops the values once the chosen time has passed since they were loaded, and empties at once when you pick **Off**. It is off by default. It can be turned on or lengthened only from the tray menu: `secret-broker cache off` and `clear` are allowed from the command line, because they only tighten it. If the tray is not running or the vault is locked, `get` opens the vault itself as before.

### Master password protected by Windows Hello

By default the remembered master password sits in Windows Credential Manager, where any program running as you can read it. Tick **Master password protected by Windows Hello** in the tray menu to encrypt it with a Windows Hello key instead (fingerprint, face or PIN; Windows asks up to three times while turning it on, and the plain copy is deleted only after a second prompt reproduced the key). After that:

- the tray is the only process that opens the vault. Windows asks for Hello once, at the first use after the tray starts; the unlocked session then lasts until the tray exits (normally until you sign out or restart the computer);
- `list`, `get`, `set`, `ask`, `delete` and `forget` are sent to the tray through its pipe. The tray runs the same checks, shows the same approval windows and writes the same audit log, and returns only what the command would print. The pipe no longer hands out entries on its own, and the vault cache setting has no effect;
- the Secrets window unlocks through the same Hello key, or with the master password typed by hand, which also unlocks the tray for the session.

While it is on, approvals, modes and remembered programs are signed with a key kept inside the vault. A file that was edited outside the broker, or swapped for an older one while the tray runs, counts as empty: the broker goes back to asking.

Untick the menu item (one more Hello prompt) to move the password back to Credential Manager. Know your master password before turning this on: if Windows Hello is reset (new PIN container, cleared TPM), the remembered copy cannot be decrypted any more.

### `no-file` secrets

Tag an entry `no-file` (the checkbox in the Secrets window's editor or in the `set`/`ask` windows) when its value must never be written to a file. `get` refuses to redirect it to a file (exit 4) and the `guard-hook` subcommand, installed as a Claude Code `PreToolUse` hook (matcher `Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell`), blocks file writes and redirecting shell commands that contain such a value. The hook stores only HMACs of values it has seen. Writes to the temp folder and to git-ignored files inside a temporary linked worktree are allowed.

### Several vaults

Besides the default vault (`vault` in the config), the broker can use more vaults: other `.kdbx` files and collections on a Bitwarden or Vaultwarden server.

```bash
secret-broker vault add lionbridge --kdbx "D:/Work/lionbridge.kdbx"
secret-broker vault add panpower --server https://vault.example.com --email me@example.com --org Panpower --collection afro
secret-broker vault bind panpower          # in the project directory
```

- **Names.** Entries outside the default vault are always named `vault:Group/Title` (`panpower:Hosting/db`), so a project vault can never shadow an entry of the default vault. Approvals, `no-file` and notification choices are kept per full name.
- **Adding and binding ask in a window**, because an agent could run them; `remove`, `unbind` and `logout` do not. A repository may ask for its vault with a `.secret-broker.json` file (`{"vault": "panpower"}`): the first command in that project shows the binding window, and a refusal is remembered. The file can only ask for a vault you registered.
- **Which vaults a project sees.** `list` shows the default vault and the vaults bound to the project. Any vault can still be read by its full name, but notify-only mode covers only the default and the bound vaults: a secret from another vault always opens a window. `vault bind ID --all-projects` binds a vault for every project, so it behaves like the default one (listed and covered by notify-only mode everywhere); `vault unbind ID --all-projects` undoes it.
- **Bitwarden / Vaultwarden.** The broker is its own client (no `bw` CLI, no `bw serve`): it derives the keys from your master password, decrypts in the tray process only, and keeps the decrypted entries there for up to 20 seconds between syncs. A vault is one collection of one organization; entry names are the item names. `no-file` is a boolean custom field `secret-broker:no-file`; earlier values of fields other than the password are kept in a hidden field `secret-broker:history` (last 5), and the password itself in the item's password history. A save is refused if the item changed on the server since it was read, and an older copy of an item than one already seen (in this session, or in the local copy on disk) is refused as a rollback; after restoring the server from a backup, `vault logout ID` clears that memory. Two-step login works with an authenticator app (TOTP). The master password can be remembered like the `.kdbx` one (sealed with Windows Hello while that protection is on); **Lock Bitwarden vaults** in the tray menu drops the sessions, `vault logout ID` also forgets the remembered password and deletes the local copy.
- **Local copy for when the server is down.** After every successful sync the broker writes the account's data to `offline/<hash>.json` in the state folder, exactly as the server sent it: encrypted items, the user key wrapped with your master password, the wrapped private key and the KDF settings (what an official Bitwarden client keeps on disk while locked), limited to the collections of your registered vaults, with a MAC made with the user key over all of it. The file is then encrypted once more (AES-256-GCM) with a random key kept inside the default vault, so reading a copy takes the file, the default vault and the Bitwarden master password. The default vault also keeps a digest of the newest copy, and any other file is refused. A copy answers reads for `offline_days` days after its last sync (14 by default; `0` keeps no copy). When the server does not answer, `list` and `get` read from that copy, also after the tray or the computer restarted: the master password comes from where it is remembered (or you type it), and the keys are derived locally. Such a read says so: a line on stderr and a band in the approval window give the copy's age, `list --json` has `offline_copies`, and the history entry carries `source: offline-copy`. `set`, `ask`, `delete`, `migrate` and `vault move` are refused until the server is back (exit code 3); the tray tries to log in again once a minute. `vault list` shows each vault's copy (`offline_copy`: when it was saved and how many entries it holds); `vault logout ID` and `vault remove ID` delete the copy of that account, and the next sync writes it again for the vaults still registered.
- **Behind Cloudflare Access.** If the server sits behind a Cloudflare Access application (people sign in with Google, say), give the broker a service token: store it in the default vault (client id as username, secret as password) and run `vault access --server https://vault.example.com --access Cloudflare/access-vaultwarden` (confirmed in a window; an empty `--access` removes it). Every request to that server then carries the token's headers. With a non-expiring token nothing needs refreshing. The token stays in the default vault so that reaching the server never depends on the server. A sign-in page instead of the API is reported as an Access refusal.
- **Managing them.** The Secrets window shows the default vault. Edit other `.kdbx` vaults in KeePassXC and Bitwarden vaults in Bitwarden's web vault or apps.
- **Moving a vault.** `vault move panpower --server https://other.example.com --email me@example.com --org Panpower --collection afro` (or `--kdbx PATH`) copies every entry to the new place (a missing collection is created; a missing `.kdbx` file is created after you set its password), reads them back, and only then repoints the vault id. Names (`panpower:...`), bindings and approvals stay as they are. Into a `.kdbx` file the earlier versions move too (from Bitwarden: the password history and the last field changes the broker logged); into Bitwarden only the current values. The old copy is left for you to delete.
- **Moving entries.** `migrate --from default --to panpower --prefix Panpower` copies every entry in that group (into a `.kdbx` vault with its earlier versions, into Bitwarden with its current values only), checks every field and version on the target side, and moves approvals to the new names. The originals stay where they are until you delete them; with `--move` each original goes to the source vault's recycle bin once its copy is verified (an entry already on the target with identical values moves too). Entries with attachments are not copied (the broker does not carry files) and stay where they are; the report lists them under `skipped_attachments`.

## Configuration

`~/.claude/secret-broker/config.json` (all keys optional):

```json
{
  "vault": "C:/Users/you/Documents/secret-broker.kdbx",
  "keyfile": null,
  "backup_task": "\\MyTasks\\BackupVault",
  "offline_days": 14,
  "lang": "en"
}
```

| Key | Default | |
|---|---|---|
| `vault` | `~/Documents/secret-broker.kdbx` | the vault file (`.kdbx`; KeePass-compatible) |
| `keyfile` | none | key file required together with the master password |
| `backup_task` | none | Windows scheduled task run after each vault write (e.g. an off-site copy) |
| `offline_days` | `14` | how long the local copy of a Bitwarden vault answers reads after its last sync; `0` keeps no copy |
| `lang` | Windows display language | `en` or `pl` |

Environment variables `SECRET_BROKER_KDBX`, `SECRET_BROKER_KEYFILE`, `SECRET_BROKER_BACKUP_TASK`, `SECRET_BROKER_OFFLINE_DAYS` and `SECRET_BROKER_LANG` override the file. `SECRET_BROKER_STATE` (state folder) is honoured only together with `SECRET_BROKER_KDBX`, for tests.

The state folder holds `approvals.json`, `approvals_day.json`, `allow_all.json`, `settings.json`, `audit.jsonl` and `no_file.json`; none of them contain secret values. `offline/` holds the encrypted copies of Bitwarden vaults (see above); they are rebuilt from the server. Back up only the `.kdbx` file. Each write keeps the previous vault as `<vault>.bak`, which may contain rotated-out secrets.

## Security model

secret-broker protects against a **well-meaning but mistaken agent**: it keeps secrets out of the agent's context until needed, makes every access visible (approval window, notification, audit log) and catches common accidents (the `no-file` redirect check and `guard-hook`).

It is **not** a security boundary against an agent that runs arbitrary commands as your Windows user, for example after a prompt injection. Such a process can:

- read the remembered master password from Windows Credential Manager and open the vault directly, with no window and no log entry (not when the password is protected by Windows Hello: the process then needs you to pass a Hello prompt, or it has to go through the tray's approval);
- edit the audit log (and, without Hello protection, the approval and settings files), run from another project's directory, or click the approval window;
- send keystrokes to an unlocked Secrets window (select an entry, copy) and read the clipboard; the log then shows the copy as made by you. It cannot unlock the window that way where Windows Hello is set up, but Hello guards the window only, not the remembered password itself;
- stop or impersonate the tray icon, for example with a copy that asks you for Windows Hello. Never confirm a Hello prompt you did not expect;
- pass the program check by running under Claude, Codex or Antigravity, by injecting itself into one of them, or by forging its parent process;
- ask the vault cache's pipe for any entry while the cache is on (not with Hello protection), or, with administrator rights, read the decrypted values (and, while the Secrets window is unlocked, the master password) from the tray's memory.

The tray denies other processes of your user access to its memory (read, write, debug, thread injection) and restarts itself outside the venv launcher, which would otherwise keep an open handle to it. That closes one door only: it matters when the master password is protected by Windows Hello or not remembered at all, and Python cannot wipe a secret from memory after use, so values may linger in the tray until it exits.

With a Bitwarden or Vaultwarden vault, the server stores only ciphertext (entry names included), but it is a new dependency: while it is down, writes fail and reads use the tray's last sync or the local copy on disk, so a value changed or revoked on the server meanwhile is still handed out, with its age shown. A server that serves an older copy of an item than the tray saw this session, or than the local copy holds, is refused; a withheld item is not detected. Removing someone from an organization does not take back what they already decrypted: change the secrets themselves.

The local copy keeps the server's ciphertext rather than decrypted entries, so it adds no new form of the secrets: opening it still takes the Bitwarden master password. Around that:

- the file is encrypted with a key kept in the default vault. A stolen copy alone cannot be used to guess the master password and names no server, account or organization; an attacker needs the default vault opened as well, and then still the master password (so choose a strong one);
- a process running as you that can read both remembered passwords can decrypt the copy without contacting the server, leaving nothing in the server's log. With the master password protected by Windows Hello it cannot: the key of the copy is inside the vault only the tray opens, and the remembered Bitwarden password is sealed too;
- the default vault remembers a digest of the newest copy, so a copy that was edited or swapped for an older one, also while the tray was stopped, is ignored (logged as `tampered`). To get an older copy accepted, a process running as you would have to put back an older default vault file as well (for example its `.bak`), which also undoes your own recent changes there; nothing on the computer can rule that out. Past `offline_days` a copy is refused in any case;
- a lost access does not last: the first sync after you were removed from an organization rewrites the copy without its items, and with no sync at all the copy stops answering after `offline_days`. `vault logout ID` or `vault remove ID` deletes it at once;
- the default vault file is saved by the tray at the first sync (to store the key) and again after each sync that found a change in your Bitwarden vaults (to store the new digest); a sync that found none leaves it alone. Each such save replaces `<vault>.bak` and runs `backup_task`. If another command holds the vault at that moment, the copy is left as it was until the next sync. Restoring an older vault file makes the copy unusable until the next sync writes a new one.

The audit log and notifications are informational, not tamper-proof. `no-file` is a lint for mistakes: encoded, split or indirect writes are not detected. Approvals cover a whole entry (all its fields), not a single field. The reason text comes from the agent; read it critically, and never type your master password into an `ask` window.

Any value an agent receives becomes part of the model context and the session transcript. For real isolation, run the agent under a separate OS account or in a sandbox without access to your desktop session, Credential Manager and `~/.claude/secret-broker`. If your agent runner supports it, deny agent writes to the state folder, the venv, the shims and this repository. Do not tick **Remember** if you do not accept these risks.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
