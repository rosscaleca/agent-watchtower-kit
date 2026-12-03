# KnowBe4: security-awareness training monitoring

A PM session can watch a client's KnowBe4 security-awareness training: which campaigns are
running, who has finished, and who is overdue. The data changes slowly, so the check runs once a
day. The shared model (severity, digest, failure handling) is in the
[systems overview](README.md#shared-operating-model-for-scheduled-systems). The script is in
[`systems/knowbe4/`](../../systems/knowbe4/README.md).

## What it watches

KnowBe4's **Reporting API**, read-only:

| API | Read |
|---|---|
| `GET /v1/account` | Account name, `subscription_level`, `number_of_seats`, `current_risk_score` |
| `GET /v1/training/campaigns` | Training campaigns, with `start_date` and `end_date` |
| `GET /v1/training/enrollments` | Each person's enrollments: module, campaign and status |

Enrollment statuses seen in practice: `Passed`, `Past Due`, `In Progress`, `Not Started`.

**Phishing security tests** (`/v1/phishing/security_tests`) are optional and off by default.
Per-person phish-prone results are sensitive: they go to the owner's private digest only.

## Access

A **Reporting API key** only, created by the account admin in the KnowBe4 console:
**Account Settings → API → Reporting API**. It is read-only. Which plans include the API varies,
so check that Account Settings → API shows the Reporting API; if it doesn't, the plan doesn't
include it.

Don't use the other KnowBe4 interfaces:

- **The Product API** can change users and groups.
- **The User Event API** pushes events into KnowBe4.
- **Webhooks** need a public inbound endpoint that an always-on agent machine doesn't have. A
  daily read is enough for training deadlines.

**Region** comes from the console address: `training.knowbe4.com` means `us`. The others are
`eu`, `ca`, `uk` and `de`. The base URL is `https://<region>.api.knowbe4.com`.

**Credential file:** JSON, mode 600:

```json
{"api_key": "…", "region": "us"}
```

The owner creates it in their own terminal, never by pasting the key into an agent chat: a pasted
key lands in the transcript. For example:

```sh
umask 077 && mkdir -p ~/.config/knowbe4-monitor && nano ~/.config/knowbe4-monitor/<seat directory name>.json
chmod 600 ~/.config/knowbe4-monitor/<seat directory name>.json
```

The script reads `$KNOWBE4_CRED` if set, else
`~/.config/knowbe4-monitor/<seat directory name>.json`. This is the same pattern as
`M365_CRED` in [Microsoft 365](microsoft-365.md#setup). Give each seat its own file. The script
refuses a key file that is group- or world-readable, and never prints the key.

Then probe: `python3 -I <seat>/bin/knowbe4.py probe`. It makes one `GET /v1/account` and prints
`ok: account=… plan=… seats=… risk_score=…`.

## Frequency

| What | When |
|---|---|
| Pull and summary | Once a day, on the seat's daily check, typically a few hours before the digest |

Be gentle with the API: the script sleeps about 0.3 s between pages and backs off on HTTP 429.

## Signals and severities

The scale is the kit's. Nothing here is **Critical** by itself.

| Signal | Severity |
|---|---|
| The current campaign's completion; new campaigns; passed counts | **Routine** |
| Anyone not finished 3 days before the current campaign's end date | **Needs attention** |
| Any `Past Due` enrollment (name the module and how long it has been overdue) | **Needs attention** |
| A person in the directory with no enrollments at all (when the seat can compare) | **Needs attention** |
| The daily pull failing 2 days running | **Needs attention** |

## Reporting and privacy

- **The agent never mails staff about training.** The vendor's own campaign reminders do that,
  from a sender staff expect. An outside agent's "please finish your security training" mail has
  exactly the shape of the phishing the training teaches people to report.
- **Names belong in the owner's digest only.** A dashboard that others can open shows counts and
  completion percentages, never names. `knowbe4.py summary` prints counts by default; names
  appear only with `--names`.
- **Raw pulls stay on the agent machine.** They hold names and email addresses.

## Gotchas

- **`GET /v1/training/campaigns` returns 10 rows a page whatever `per_page` says.** A pager that
  stops on a short page sees only the first 10. The script pages until an empty page, capped at
  200 pages.
- **Campaign names are free text, and the date in a name can be wrong** (for example "2027.10"
  on a campaign that started in October 2026). Use `start_date` and `end_date`, not the name.
- **Old leftover `Past Due` modules can sit for years.** Report them once with their age, and
  let the owner decide whether to finish or remove them.
- **An enrollment's campaign may not be in the campaigns list** (deleted or archived campaigns).
  Key on `campaign_name` and tolerate the gap.
