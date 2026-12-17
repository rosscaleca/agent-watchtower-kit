# Notices: the structure of alert and report mail

A seat that watches something mails its owner two kinds of notice: an **alert** when something needs the owner this hour, and a **report** (the daily digest, or any scheduled report) that proves the watch was kept. This page is their structure: what each holds and in what order, how subjects and ids are built, the severity words, and how a notice goes out.

Who a seat may mail, what each audience may receive, the leak check and the owner's always-cc are the [outbound guards](agent-email.md#outbound-guards); this page does not repeat them. Text someone else wrote goes in a notice only inside [the fence](untrusted-input.md#the-fence).

Every notice goes out through `notices/notify.py`, which guards, renders, sends, verifies and logs it. The examples on this page are the template's: [`alert.example.mail.json`](../templates/pm-project/context/alert.example.mail.json) and [`digest.example.mail.json`](../templates/pm-project/context/digest.example.mail.json), for an invented client, Acme.

## Alert or report

| | Alert | Report (digest) |
|---|---|---|
| When | Within the hour for a Critical or High finding, or a Medium one where the admin asked for a heads-up ([severity](#severity)), or when the seat's own checks are failing | On schedule, every time, even when there is nothing to say |
| `kind` | `findings`, or `fail` for the seat's own failure | `heartbeat` |
| `client_id` | `<seat>-alert-<YYYYMMDD>-<HH>-<n>`; `<seat>-fail-<YYYYMMDD>-<HH>` for a `fail` | `<seat>-digest-<YYYYMMDD>` |
| Subject | `<prefix><label>: <one line>`, e.g. `<prefix>Critical: …` | `<prefix>Daily digest — <YYYY-MM-DD>` |
| Holds | The new findings, fenced untrusted text, recommended actions | Where everything stands: open findings, what closed, counts and ids, watcher coverage |

**Alert only for Critical and High,** plus a same-hour heads-up for a Medium where the admin asked for one. Everything else waits for the digest. Why: an alert interrupts, and a seat that alerts on everything trains its owner to ignore alerts, the Critical one included.

**A finding alerts once.** After its alert, it lives in the digest's open findings until it closes. A seat that re-alerts every hour on the same open finding is noise; one that never mentions it again lets it drop out of sight.

**The seat's own failure is an alert too.** When the checks themselves keep failing (an expired token, a lost permission, an API outage), the seat sends `kind` `fail` with the error and the last good run, and repeats it at most once every 6 hours while the failure lasts. A watcher that cannot see is never quiet about it.

## Kinds

`kind` is one of the guard's seven. It picks the header colour and, with the audience, decides whether the send is allowed ([who may receive what](agent-email.md#outbound-guards)).

| `kind` | What it is | Header |
|---|---|---|
| `findings` | An alert carrying findings | Amber |
| `fail` | The seat's own checks are failing | Red |
| `heartbeat` | The scheduled report or digest | Slate |
| `quiet` | A per-check report with nothing new, for a seat whose routine sends one | Green |
| `ack` | The fixed acknowledgement to a correspondent; an intake acknowledgement or clarifying question to a client | Slate |
| `reply` | A reply. To a correspondent or a client it needs `approved` | Slate |
| `nudge` | A note to a worker agent | Slate |

## Subjects and prefixes

Every subject starts with its audience's prefix, from `prefixes` in the seat's `notices.json`, and `notify.py` refuses a subject without it. A send to an audience with no prefix configured is refused too; `""` opts out explicitly. With the template's config:

| Audience | Prefix | Example subject |
|---|---|---|
| owner | `[Acme PM] ` | `[Acme PM] Critical: a new inbox rule forwards a staff mailbox outside Acme` |
| client | `[Acme project] ` | `[Acme project] Received: login page error` |
| correspondent | `[Acme PM] ` | `[Acme PM] Received`, the fixed subject of an [acknowledgement](agent-email.md#the-fixed-acknowledgement); `notify.py` refuses any other on an ack |

Then one line that says what it is. An alert leads with its severity, so the owner can triage from the lock screen. A subject holds no control characters and no line breaks. Why a prefix at all: the owner, and the owner's mail rules, can tell the seat's mail from a person's, and client mail from internal mail.

## Ids

Each notice carries a `client_id` built from what it is, never from when the seat happened to run:

- **Alert:** `<seat>-alert-<YYYYMMDD>-<HH>-<n>`: the UTC date and hour of the check that found it, and `n` counting that hour's alerts from 1. `acme-alert-20261203-16-1` is the first alert from the 16:00Z check.
- **Digest:** `<seat>-digest-<YYYYMMDD>`, the UTC date of the digest: `acme-digest-20261203`.
- **Others** follow the same shape: `<seat>-fail-<YYYYMMDD>-<HH>` for a failure notice, and for an acknowledgement, the provider's id for the mail being acknowledged.

An id is 1 to 200 characters of `A-Z a-z 0-9 . _ : -`. Why deterministic: a check rerun after a crash builds the same id, and `notify.py` answers "already sent" instead of mailing the owner twice. Use UTC, so an id does not shift with daylight saving.

## The alert

Top to bottom, which is the order `render.py` draws the spec's fields:

1. **The headline:** `title` (the subject without its prefix, or a shorter form of it) and `status_line`, one line of state: `1 Critical, 1 Needs attention · check of 2026-12-03 16:05Z`.
2. **What happened,** in `intro`: two or three sentences in the seat's own words. Say that the seat changed nothing, if it is read-only.
3. **`meta`:** the check's time, the sources read, the alert's id.
4. **`findings`:** each with a `severity`, a one-line `title` and a `detail` saying what, when, who and from where, by id. Counts and ids, never impressions.
5. **`untrusted`:** names, rule text, mail subjects and anything else the monitored system's users wrote, verbatim, each block with its `source`. It renders fenced. The seat's summary stays outside the fence.
6. **`actions`:** numbered recommendations for the owner. The seat recommends; the owner acts.
7. **`footer`:** the id again, and where the finding goes next (the digest).

A copy for the client leaves the notice ids out, in `meta` and the footer alike: an id's 8-digit date is a long number, which the client leak check refuses.

In a copy for the client, write a date with at most one count after it, and nothing that reads as more digits: `2026-12-03 412 sign-ins` and `1. 2026-12-03 412 sign-ins` pass, but `2026-12-03 24/24 checks ran` and `2026-11-20 - 2026-12-03 (14 days)` are refused as phone numbers. Write `24 of 24 checks` and `2026-11-20 to 2026-12-03`, and put commas between counts (`12, 15, 19, 14, 20`).

## The report

The digest's sections, always in this order:

1. **The one-line state,** in `status_line`: how many checks ran, how many findings are open, how long the watchers were dark. A degraded digest puts its failure here instead (below).
2. **Open findings:** `findings`, with `findings_heading` set to `Open findings`, each with its state and how long it has been open.
3. **Closed since the last digest,** a section.
4. **Counts and ids,** a section, usually a table: what happened, how many, and the ids, so a count can be checked.
5. **Watcher coverage,** a section: every dark window (a daemon down, the machine asleep, the network out), named with its start and end. A quiet log that was dark is not a quiet day.
6. **Fenced untrusted names:** `untrusted`, the names and subjects the sections above refer to.
7. **Recommended actions.**

**An empty section says "none".** It is never left out, so the reader can tell "nothing happened" from "nothing was checked".

**The digest sends even when everything is "none".** A missing digest is the alarm; a sent, empty one is the proof the watch was kept. Say so in the footer, with when the next one is due.

**A degraded digest names its failure first.** If the digest cannot be completed (a source unreachable, a credential refused), it still goes out on time with what the seat has, and the first line says what failed and what is missing as a result: `DEGRADED: the sign-in log was unreadable from 02:10Z; sign-in counts are missing`. A degraded digest beats a missing one, and it must not look like a complete one.

## Severity

Two scales, with two jobs. **When to notify** is set by the severity table in [monitoring by system](systems/README.md#severity-and-notices): Critical, High, Medium, Low and Informational, with an alert within the hour for Critical and High, and a same-hour heads-up for Medium where the admin asked for one. Everything else goes in the digest. **What a notice shows** is the seat's judgement as one of four labels, and only these, each mapped from that table:

| Label | From the severity | Meaning | Goes out |
|---|---|---|---|
| **Critical** | Critical | Likely harm now: an account or a system that looks compromised, data leaving | An alert within the hour, then the digest until closed |
| **Needs attention** | High or Medium | Should be looked at soon: a strong signal (High) or a risky change (Medium), nothing confirmed burning | High: an alert within the hour, then the digest until closed. Medium: the digest, or a same-hour heads-up where the admin asked for one |
| **Routine** | Low (or Informational) | Hygiene, posture and expected activity, counted | The digest's counts |
| **Likely benign** | A finding judged benign | Looked unusual, checked, and explained | The digest, with the explanation, once |

The renderer also badges a vendor's own severity as the vendor gave it (Critical, High, Medium, Low, Informational), a state (Open, Resolved) and a check result (OK, Fail). Any other word renders as a grey badge. Don't translate a vendor's High into the seat's Critical in the badge: give the vendor's word, and the seat's judgement in the finding's title or detail.

## Sending: preview, send, verify, log

1. **Write the spec** to a file with the Write tool, for example `reports/<client_id>.json`. The [spec's fields](#the-spec) are below.
2. **Preview:** `python3 -I <kit>/notices/notify.py reports/<client_id>.json --seat <seat dir> --preview reports/<client_id>.html`. This runs every guard and the prefix check, then writes the HTML, and sends and logs nothing. A preview goes only in the seat's `reports/`, which must already exist (`mkdir -p reports` once), or in the system temp directory. On macOS that is `$TMPDIR` (`/var/folders/…/T`), not `/tmp`, so a preview to `/tmp/x.html` is refused. Any other path is refused, and so are a symlink, a directory, the seat's `context/` and the log, so a preview can never overwrite a file the guards rely on. An empty path (`--preview ""`, as an unset shell variable gives) is refused too, and nothing is sent. Exit 2 is a refusal, with the reason printed: fix the spec, never the guard. For a notice the owner has named as standing (the digest, an alert), the preview is the seat's own check; anything else is shown to the owner before it is sent.
3. **Send:** the same command without `--preview`. `notify.py` never prints the body, only status lines.
4. **Verify:** it reads the send command's reply, and counts the mail as sent only if the provider says `status` `sent` and the recipients match what the guard allowed. Exit 0 prints `sent+verified: id=<message id> to=… cc=…`, or `already sent: id=…` for an id it has sent before. Exit 3 is `send NOT verified`: the mail may or may not have gone. Read its status at the provider before anything else, and only then retry ([a failed send may still have sent](agent-email.md#sending)). Exit 3 also follows `sent+verified: id=… — NOT logged`: the mail went, but its `sent` row could not be written. Record it by hand before anything else; its `pending` row still blocks a resend.
5. **Log:** `notify.py` writes the log itself (`reports/mail.tsv` unless `log` says otherwise), a tab-separated file with the columns `logged_utc state kind audience client_id message_id to subject`. It adds a `pending` row before the send and a `sent` row after it is verified. If the send command cannot even start (a wrong path in `send_command`, say), nothing was sent: it adds an `unsent` row, which closes that `pending` row, and exits 2. Fix `send_command` and run it again. Any other `pending` row with no `sent` row blocks any resend of that id until a human has read the status and removed the row. The seat records the message id wherever its routine keeps state, and names it in the next digest.

## Saying you escalated is not escalating

An escalation is a sent and verified mail with a message id. "Alerted the owner" in a transcript, in a ledger line or in a digest, with no id behind it, is not one. If `notify.py` did not print `sent+verified`, the mail did not go: say so in the next notice that does, and retry only after reading the status. The same holds for every claim of an action in a notice: name the id, or it did not happen.

## The seat's files

A seat keeps two files for its notices, beside its sender list. Both change only on the owner's typed word, and the project's `.claude/settings.json` denies edits to them (`Edit(path)` rules, which cover the Write tool too) as a second layer ([what the guards do not stop](agent-email.md#what-the-guards-do-not-stop)). Templates: [`notices.example.json`](../templates/pm-project/context/notices.example.json) and [`recipients.example.json`](../templates/pm-project/context/recipients.example.json).

### `context/notices.json`

| Key | What it is |
|---|---|
| `prefixes` | Audience (`owner`, `correspondent`, `client`, `agent`) to subject prefix. `""` opts out; a missing audience refuses |
| `brand`, `signature`, `actions_note` | The header eyebrow, the sign-off and the note under "Recommended actions", for the owner, agent and correspondent-reply audiences |
| `client_brand`, `client_signature`, `client_actions_note` | The same for the client audience |
| `ack_text` | The fixed words of an [acknowledgement to a correspondent](agent-email.md#the-fixed-acknowledgement). Its subject is fixed too: the correspondent prefix, then `Received` |
| `leak_patterns`, `leak_words` | What the leak check refuses besides its defaults: lists of regular expressions, and of words matched whole and case-insensitively (a word may start or end with punctuation: `#acme-ops`, `C++`). The seat's internal names go here. Any other type is refused |
| `send_command` | The argv of the [send command](#the-send-command), run in the seat directory |
| `output_shape` | `plain` (default) or `mcp`: how to read the send command's reply |
| `send_input` | `stdin` (default) or `argv`: how the send command gets its payload |
| `log` | The log's path inside the seat. Default `reports/mail.tsv` |

Any other key is refused, naming it, so a misspelt key cannot quietly switch a setting off. A comment key such as `_comment` is no exception: while it is there, every send and every preview is refused. The SMS policy is not here. It lives in the outbound guard's host config, outside every seat ([turning SMS on](agent-sms.md#turning-it-on)).

### `context/recipients.json`

`owner`, `owner_other`, `correspondents`, `clients` and `agents` are lists of addresses, one list per audience; `always_cc` is the owner's address copied on every send to anyone else; `client_senders_file` names the seat's `senders.md`, whose allowlisted tier (the table under the heading whose first word is `Allowlisted`) joins the client audience.

A key that differs from one of these only in case or separators (`always_CC`, `alwayscc`) is refused, naming it, since it would quietly drop what it carries; any other unknown key is ignored.

`client_senders_file` is a path relative to the seat and must resolve inside it. If it resolves outside the seat, is missing, or yields no addresses, every send to the client audience, or to an address on no list, is refused with a reason naming the file and the cause, so a broken sender list is never mistaken for "not a known address". Owner mail is unaffected. A seat with no allowlisted senders yet leaves the key out, or `null`.

An invented example:

```json
{"owner": ["owner@example.com"], "clients": ["security-reports@acme.example"],
 "always_cc": "owner@example.com", "client_senders_file": "context/senders.md"}
```

The [outbound guards](agent-email.md#outbound-guards) say what each audience may receive.

### The send command

`notify.py` never talks to a mail provider. It runs the seat's own mail wrapper, the script that holds or reaches the provider credential, named by `send_command`: in the template, `["python3", "-I", "bin/mail_cli.py", "send_message"]`. The kit does not ship that wrapper; each seat writes its own for its provider, importing `notices/guard.py` so that its other sends get the same checks.

- **It runs in the seat directory,** with a 120-second timeout.
- **It gets one JSON object on stdin:** `to` (a list), `cc` (a list, present when there is a cc), `subject`, `text`, `html` and `client_id`. Use `client_id` as the provider's idempotency key where it has one. With `send_input` `argv` the object comes as the last argument instead, where the process list shows it; prefer stdin.
- **It prints one JSON object:** `id`, `status` (`sent` when sent), `to_addresses` and `cc_addresses` as the provider reports them. With `output_shape` `mcp`, it prints `{"content": [{"text": "<that object as JSON>"}], "isError": false}` instead.
- **A non-zero exit, a timeout or unreadable output** is `send NOT verified`, and so is output that is not valid UTF-8.

Because `notify.py` runs it as its own subprocess, a permission deny rule on the wrapper's send verbs stops the agent calling it directly without stopping `notify.py` ([the template's settings](../templates/pm-project/README.md#permission-settings)).

### The spec

A spec is a JSON object with these fields and no others: a `brand`, `signature` or `actions_note` in a spec is refused, because those are seat config.

| Field | Required | What it is |
|---|---|---|
| `client_id` | yes | The deterministic id |
| `subject` | yes | Prefix, then one line |
| `kind` | yes | One of the seven kinds |
| `to`, `cc` | | Lists of addresses. No `to` means the `owner` addresses |
| `approved` | | `<YYYY-MM-DDTHH:MMZ> seat` or `<YYYY-MM-DDTHH:MMZ> mail:<message-id>`, an attested record of the owner's word; a reply to a correspondent or a client needs it |
| `title`, `status_line` | | The headline and the one line of state |
| `intro` | | A paragraph, or a list of them |
| `meta` | | `[["label", "value"], …]` |
| `findings`, `findings_heading` | | `[{"severity", "title", "detail"}]`; `detail` is a string or a list. The heading defaults to "Findings" |
| `sections` | | `[{"heading", "intro", "table", "bullets", "paragraphs"}]`. A `table` is `{"columns", "rows", "nowrap"}`; a cell is a string, `{"badge": "<severity>"}` or `{"text", "href"}`, linked only for `https://` |
| `untrusted` | | `[{"source", "lines"}]`, rendered fenced |
| `actions` | | A list of recommended actions, numbered |
| `footer` | | A closing line above the signature |

In the HTML part every string is HTML-escaped wherever it lands. The text part is plain text, so nothing in it is escaped. In both, the fence glyph is neutralised ([the fence](untrusted-input.md#the-fence)). A field inside `findings` or `sections` with the wrong shape (a `bullets` that is not a list, say) is refused, exit 2.
