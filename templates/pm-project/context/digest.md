# {{CLIENT}} — digest playbook

Runs on the `morning-digest` schedule wake. The charter's contract
("The digest is verifiable") governs; this file is the mechanics. The
structure of the mail, and why each rule exists:
`~/Development/Agent-Watchtower/docs/notices.md`.

## Gather (counts + ids, never vibes)

1. **Board delta** since the last digest: tickets created / moved / done in
   `{{JIRA_PROJECT}}`, each by id. Query Jira REST directly — the digest
   re-derives from source, never from memory of wake lines.
2. **Mail**: inbound count per sender tier (allowlisted / known / other),
   ids of anything held (auth=FAIL, unlisted sender, gate-failed), and the
   message id of every notice sent since the last digest (from
   `reports/mail.tsv`).
3. **Watchers**: any `error:` lines in `{{PROFILE}}`'s logs since the last
   digest, and every watchers-dark window (daemon down, machine asleep,
   network out) with start/end — a quiet log that was dark is not a quiet
   day, and the digest must not let the two look alike.
4. **Blocked + stale**: tickets in blocked states, and anything untouched
   past the board's staleness convention.

## Compose

Write the spec with the Write tool to `reports/<client_id>.json`, shaped
like `context/digest.example.mail.json`:

- `client_id` `{{PROFILE}}-digest-<YYYYMMDD>` (UTC date), `kind`
  `heartbeat`, and a subject that is the owner prefix from
  `context/notices.json`, then `Daily digest — <YYYY-MM-DD>`. No `to`: it
  goes to the `owner` addresses in `context/recipients.json`.
- `status_line` is the one-line state of the engagement.
- Then, in this order: open items (`findings`, heading "Open findings"),
  closed since the last digest, counts and ids (the four Gather areas,
  ids inline), watcher coverage with every dark window, the client text
  the digest refers to (subjects of held mail, say) as `untrusted` blocks,
  never as prose, and recommended actions.
- Empty section → say "none", never omit — the reader must be able to
  distinguish "nothing happened" from "nothing was checked".
- The digest SENDS even when everything is "none". The missing digest is
  the alarm; a sent-empty digest is the proof the watch was kept.

## Send

From `{{INBOX_ADDRESS}}`, through `notices/notify.py`, which runs the
seat's mail wrapper (`send_command` in `context/notices.json`). One call
per step, from this directory:

1. Preview: `python3 -I ~/Development/Agent-Watchtower/notices/notify.py reports/<client_id>.json --seat . --preview reports/<client_id>.html`.
   Exit 2 is a refusal with its reason: fix the spec, never the guard. A
   preview goes only in `reports/` or the system temp directory (on macOS
   `$TMPDIR`, not `/tmp`).
2. Send: the same command without `--preview`.
3. It counts as sent only when notify.py prints `sent+verified: id=…`;
   `already sent` means it went earlier. Exit 3 (`send NOT verified`): read
   the message's status at the provider before anything else, and never
   resend before that.

The digest is the one standing outbound that needs no per-send word —
{{OPERATOR}}'s word for it is this playbook. Recipients come only from
`context/recipients.json`. A client copy, if {{OPERATOR}} wants one, is a
separate send with `to` set to the `clients` addresses, the client prefix
and its own `client_id`, and it must pass the leak check. It leaves the
notice ids out (no `client_id` in `meta` or the footer): an id's 8-digit
date is a long number, which the leak check refuses. Anything else
outbound stays draft-first.

## After sending

Append one line to `context/client.md`'s Log: date, the digest's message
id, headline counts. If the schedule wake ever fires and this playbook
cannot complete (Jira unreachable, the mail wrapper failing), send what you
have with the failure named in the first line (`status_line`, starting
`DEGRADED:`) — a degraded digest beats a missing one. If the send itself
cannot be verified, the digest did not go: say so in the next mail that
does.
