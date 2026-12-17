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

Enrollment statuses (from KnowBe4's public spec): `Not Started`, `In Progress`, `Completed`,
`Passed` and `Past Due`. `Completed` is a done state, used for example by policy-acknowledgement
campaigns. A person has finished a campaign when all their enrollments in it are `Passed` or
`Completed`.

**Phishing security tests** (`/v1/phishing/security_tests`) are not implemented. If they are
added later, per-person phish-prone results are sensitive and belong only in the owner's private
digest.

## Access

A **Reporting API key** only, created by the account admin in the KnowBe4 console:
**Account Settings → API → Reporting API**. It is read-only. Check that Account Settings → API shows
the Reporting API.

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

Be gentle with the API: the script sleeps 1.2 s between pages (the API allows bursts of 50
requests a minute) and backs off on HTTP 429.

## Signals and severities

The scale is the kit's. Nothing here is **Critical** by itself.

| Signal | Severity |
|---|---|
| The current campaign's completion; new campaigns; passed counts | **Routine** |
| Anyone not finished 3 days before the current campaign's end date | **Needs attention** |
| Any `Past Due` enrollment (name the module and the days since it was assigned) | **Needs attention** |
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

- **`GET /v1/training/campaigns` returns at most 10 rows unless `exclude_percentages=true` is
  sent.** With it, all campaigns come back in one page. The script always sends it.
- **Paging is by cursor, not `page`** (KnowBe4 deprecates `page` in November 2026). The first
  request sends `cursor=true` and `per_page=500`, and the next sends `cursor=<nextCursor>`. The
  published spec says only "set `cursor=0` or `cursor=true` in your first request" and declares
  both list endpoints' bodies as bare arrays. The response envelope,
  `{"data": [...], "pagination": {"perPage": …, "nextCursor": "…"}}`, and `nextCursor` itself
  were **observed on the live Reporting API on 2026-12-03 and are not in the published spec**.
  So the script fails loudly if the shape changes, and an owner can tell: a response that is
  not the envelope (a bare list included) is an error, and so is a page that comes back full
  (`per_page` rows) with no `nextCursor`, which would otherwise silently cut enrollments at the
  page size (or, rarely, the data really is exactly `per_page` rows; check before trusting a
  partial pull). Either way it exits 1 naming the path and writes nothing. The script stops when
  `nextCursor` is missing or empty on a short page, or `data` is empty. It is capped at 200
  requests; hitting the cap is an error and nothing is written.
- **Campaign names are free text, the date in a name can be wrong** (for example "2031.04" on a
  campaign that started in 2030), **and names repeat** ("Annual Training" every year). Use
  `start_date` and `end_date`, not the name, and match enrollments to campaigns by
  `campaign_id`. The script sends `include_campaign_id=true` on enrollments; the `campaign_id`
  field on an enrollment was **observed on the live API on 2026-12-03 and is not in the
  published spec's Enrollment schema**. It falls back to the name only for an enrollment that
  has no id. If no enrollment in a pull carries a `campaign_id`, `pull` warns once on stderr
  that matching falls back to campaign names (once per run, not once ever), so a change in the API is visible.
- **Old leftover `Past Due` modules can sit for years.** Report them once with their age, and
  let the owner decide whether to finish or remove them.
- **An enrollment's campaign may not be in the campaigns list** (deleted or archived campaigns).
  Tolerate the gap.
- **A campaign with no end date** appears in the per-campaign rows only while its `status` is
  `Created`, `Enrolling` or `In Progress`, or when it started within the 12-month window, or when its start date can't be read, since the script can't show it's old. An old
  campaign with no end date that is `Completed` or `Cancelled` is dropped. (Spec statuses:
  Created, Enrolling, In Progress, Completed, Cancelled.)
