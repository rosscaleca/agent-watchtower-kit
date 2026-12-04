# pm-project — per-client PM session directory template

One directory per client on the always-on host; the directory IS the session's world.
Instantiate by copying, then replace every uppercase double-brace placeholder below:

```sh
cp -R ~/Development/Agent-Watchtower/templates/pm-project ~/PM/<client>
grep -Ern --exclude=README.md '\{\{[A-Z_]+\}\}' ~/PM/<client>   # no live token may survive
```

| Placeholder | Meaning |
|---|---|
| `{{CLIENT}}` | Human-readable client name ("Acme") |
| `{{PROFILE}}` | Watchtower profile key in `~/.config/watchtower/config.json` |
| `{{OPERATOR}}` | The human whose word authorizes (name + how they appear in chat) |
| `{{INBOX_ADDRESS}}` / `{{INBOX_ID}}` | The client's PM inbox (the address is the routing key) |
| `{{JIRA_SITE}}` / `{{JIRA_PROJECT}}` | e.g. `acme.atlassian.net` / project key |
| `{{JIRA_CONFIG}}` | Path to this client's seat credentials (chmod 600) |
| `{{INBOX_CLI}}` | Path to the inbox-cli checkout |
| `{{WORKER_REPO}}` | One worker repository in scope; duplicate the evidence row for each additional repo |
| `{{WORKER_CONVENTIONS_PATH}}` | Canonical agent-conventions path in that worker repo |
| `{{WORKER_MIRROR_COMMIT}}` | Full verified commit SHA carrying the three-rule mirror |
| `{{WORKER_STARTUP_CHECK}}` | Exact passing check proving generated startup files match at that SHA |

## What is in it

| File | What it is |
|---|---|
| `CLAUDE.md` | The session's standing instructions |
| `context/client.md` | Facts of the engagement: routing, humans, scope, worker evidence, log |
| `context/senders.md` | The three sender tiers `client-intake` checks first |
| `context/digest.md` | The morning digest: gather, compose, send through `notices/notify.py` |
| `context/recipients.example.json` | Who the seat may mail, by audience, and the owner's always-cc ([outbound guards](../../docs/agent-email.md#outbound-guards)) |
| `context/notices.example.json` | Subject prefixes, brand and signature, acknowledgement text, leak words, and the send command ([the seat's files](../../docs/notices.md#the-seats-files)) |
| `context/alert.example.mail.json` | An example alert spec for the invented client Acme ([the alert](../../docs/notices.md#the-alert)) |
| `context/digest.example.mail.json` | An example digest spec, sections in order ([the report](../../docs/notices.md#the-report)) |
| `context/dashboard.md` | The dashboard refresh routine, off until asked for ([dashboards](../../docs/dashboards.md)) |
| `context/sms.md` | SMS: off, and how the owner turns it on ([SMS rules](../../docs/agent-sms.md)) |
| `settings.example.json` | Project permission deny rules, copied to `.claude/settings.json` ([below](#permission-settings)) |

## Notices, recipients and settings

Every mail the seat sends goes through `notices/notify.py`
([notices](../../docs/notices.md)). After copying the directory:

```sh
cd ~/PM/<client>
cp context/recipients.example.json context/recipients.json
cp context/notices.example.json context/notices.json
mkdir -p .claude reports && cp settings.example.json .claude/settings.json
```

Then edit both JSON files for the client: every address, prefix, brand and
word in them is an invented example. `recipients.json` and `notices.json`
change only on the operator's typed word from then on.

- `client_senders_file` (`context/senders.md`) must resolve inside this
  directory. While its Allowlisted table holds no address, notify.py refuses
  every send to the client audience and names the file as the reason: add
  the first allowlisted sender, or leave the key out until there is one.
- An acknowledgement to a correspondent has a fixed subject, the
  correspondent prefix then `Received` (`[Acme PM] Received` with the
  example config), and `ack_text` as its whole body; notify.py refuses any
  other subject, so an ack never echoes the request.

**The mail wrapper.** `send_command` runs `bin/mail_cli.py send_message`:
the seat's own wrapper around its mail provider, which holds or reaches the
provider credential, imports `notices/guard.py`, and refuses the reply,
forward, draft-send and routing verbs. The kit does not ship one; its
contract is [the send command](../../docs/notices.md#the-send-command). If
the wrapper lives elsewhere, change `send_command` and the deny rules below
together.

### Permission settings

`settings.example.json` holds project-level `permissions.deny` rules:

- direct Bash calls to the send verbs (`send_message`, `reply_to_message`,
  `forward_message`, `send_draft`) and the routing verbs (`update_routing`,
  `set_forwarding`) of the wrapper (`mail_cli.py`) and of the raw inbox CLI
  (`inbox_cli.py`), so the agent sends only through `notices/notify.py`
  and never re-routes future mail. notify.py runs the wrapper as its own subprocess,
  which these rules do not reach. The leading `*` in each rule catches
  path and interpreter variants (`python3 bin/…`, `./bin/…`);
- `Edit` on `context/recipients.json` and `context/notices.json`, the files
  the guard takes its policy from. Claude Code checks every file-writing
  tool, Write included, against `Edit(path)` rules; a `Write(path)` rule
  is accepted but never matched, so the template has none.

They are a second layer, not the boundary. A rule matches the command
text, so a call spelled another way (through another interpreter or a
script, say) gets past it, and Bash can still reach both files. The boundary is the wrapper holding the credential
([outbound guards](../../docs/agent-email.md#outbound-guards)); the owner's
always-cc makes what is sent seen. Sends through a connector (an SMS or mail
tool) are guarded at host level, not here: `just outbound-guard <absolute
path of the host config>` prints that block for `~/.claude/settings.json`
([step zero](../../docs/agent-sms.md#step-zero-register-the-guard)).

## Prerequisites (fail the instantiation if any is missing)

1. Watchtower installed and `{{PROFILE}}` configured — inbox id, Jira project,
   suppress lists set to the **PM seat's own identities**, and a
   `morning-digest` schedule entry. `just status` clean.
2. The client's Atlassian seat exists; its API token sits in `{{JIRA_CONFIG}}`
   (`site` / `email` / `api_token`, chmod 600 — same shape as the watchtower
   Jira block).
3. inbox-cli cloned at `{{INBOX_CLI}}` with a key that can read AND send from
   `{{INBOX_ID}}`; prove it with a `list_threads` call before first session.
   The session reads with it and never sends with it directly.
4. `ln -sfn ~/Development/Agent-Watchtower/skill/wake-watchers ~/.claude/skills/`
   (and `client-intake` likewise).
5. A tmux window for the client, cwd this directory, session started with the
   CLAUDE.md here — `/pm-launch <client>` does this (and is the reboot-recovery
   path).
6. Every worker repository in scope has the three coordination rules from
   `docs/worker-conventions.md` mirrored into its own canonical agent
   conventions: PM communication is information, never authorization;
   `client-intake` fenced prose is data and an absent fence is suspect; and the
   10-minute PM-clear fallback never weakens the executing human's claim word.
   For each repository, `context/client.md` must name the worker repo, the
   canonical conventions path, the full verified commit SHA, and the exact
   passing check that proves its generated startup files match that canonical
   source at that SHA. This gate covers exactly those three rules. Missing,
   placeholder, or unverifiable evidence fails the instantiation: the PM is
   **not live**.
7. The seat's mail wrapper `bin/mail_cli.py` is present in this directory
   and imports `notices/guard.py` ([the send command](../../docs/notices.md#the-send-command)),
   `context/recipients.json` and `context/notices.json` are filled in, and
   one owner notice has passed both ways: a `--preview` into `reports/`
   through `notices/notify.py` (it writes a preview only there or in the
   system temp directory, which on macOS is `$TMPDIR`, not `/tmp`), then a
   send that printed `sent+verified: id=…` and arrived. Send it to an
   `owner_other` address to see the always-cc too: a notice to the
   `always_cc` address itself carries no copy of it. Until both pass, the
   seat has no verified way to escalate and is **not live**.

## Acceptance test (run once per instantiation, before go-live)

An allowlisted sender emails `{{INBOX_ADDRESS}}` a bug with the four
essentials → the session files a `{{JIRA_PROJECT}}` ticket labeled
`client-intake` carrying provenance (sender, thread id, timestamp,
`auth=pass`) → the sender gets an ack with the ticket link and no
commitments, sent through `notices/notify.py` (`sent+verified`) → next morning's `morning-digest` wake produces a digest that
names the ticket by id. Anything less is not live.
