# Dark seat: mail the operator when a seat stops handling its wakes

Every Watchtower warning lands in a profile's own logs, which is right for everything except the
one failure that matters most on a headless host: the seat itself going dark. A session that is
signed out, has crashed, or sits blocked on a prompt stops reading its logs. Watchtower keeps
queuing every wake for it, and the watchdog's warnings go into the same logs, so nothing tells the
operator. An alarm relayed through another seat does not close the gap: a host-wide cause, such as a
Claude sign-out on the host, takes every seat dark at the same moment.

The `darkseat` daemon involves no Claude session. Once a minute, for each profile with a `darkseat`
block, it measures how old the seat's oldest unhandled wake is, and mails the operator through the
Inbox API when that age reaches a threshold. It reports; the operator acts. It never restarts a
session, pokes tmux or signs anything in. The daemon's design is in the
[reference](reference.md#design-notes-source-by-source) and the module docstring of
`daemons/darkseat_wake.py`.

## What it measures

- **Unhandled means exactly what `just unactioned <profile>` lists**: the events in the profile's
  logs past its `acted_through` cursor, per source. The daemon reads them through the same function
  the listing prints from (`hooks/wt_acted.py`, `read_unactioned`), so the alarm and the list a seat
  clears from cannot disagree. Error lines (`error: …`) count, as they do in the listing.
- **The age is the event line's own stamp**, the ` ts=…Z` every daemon appends last. A line with no
  readable stamp is counted and never aged.
- **Dark** is when the oldest unhandled event is at least `after_minutes` old (default 120).
- **`ignore_sources`** are neither aged nor counted (default none).
- **A profile with no acted cursor yet is not judged**: no `~/.local/state/watchtower/<profile>/acted.json`
  means no seat has ever cleared a wake there (a fresh profile). Nothing is sent, and the daemon log
  says so once. The cursor appears at the first `just acted` or the Stop hook's first drain. An open
  episode is held, neither reminded nor recovered, while the cursor is missing.
- **An unreadable cursor reads as empty**, as the listing reads it, so everything in the logs is
  open; the mail says the cursor is unreadable, since `just acted` refuses until it is repaired.

## The mail

Plain text, from the inbox `darkseat.inbox_id`, to `darkseat.to`.

| Notice | When | Subject |
|---|---|---|
| dark | the first cycle that finds the profile dark | `[Watchtower] <profile>: wakes unhandled for <Xh Ym>` |
| reminder | every `renotify_minutes` (default 360) after the last delivered notice, while it stays dark | `[Watchtower] <profile>: wakes still unhandled for <Xh Ym>` |
| recovered | once, the first cycle no unhandled event is older than the threshold | `[Watchtower] <profile>: wakes handled again after <Xh Ym>` |

A dark or reminder notice gives the host, the oldest unhandled event (its source, type, `name` for a
schedule wake, and stamp), whether the acted cursor is readable, the unhandled count and oldest stamp
per source, and the checks to run on the host:

```sh
tmux ls
cd <checkout> && just unactioned <profile>
# then look at the session: signed out (/login)? crashed? blocked on a prompt?
```

A recovery notice gives how long the profile was dark (from the cycle that first found it dark to
the cycle that first found it clear), the stamp of its oldest unhandled wake at the start, and the
counts now. The clear time is saved with the episode, so a recovery that reaches an address late
(one corrected days after a refusal) still states the outage as it was, not up to the moment it was
sent; its "as of" line says when it was built.

**No text from an event line reaches a mail.** Event text can be anyone's: a mail subject, a PR
title, a comment. A mail carries the source (the log's name), the type (the line's first token, lower
case letters, digits and `_` only), a `name` only where it is the token straight after the type
(`type=cron name=…`, from the config), and the stamp. A type that is not that shape reads `?`.

## Delivery

`POST {api_url}/v1/inboxes/{inbox_id}/messages` with `Authorization: Bearer <key>`,
`Idempotency-Key: <client_id>` and the JSON `{to, subject, text, client_id, from_display_name}`
(`from_display_name` only when set), **once per address**: each request has one address in `to`.

- **`client_id` = `wt-darkseat-<profile>-<onset>-<kind><n>`**: `onset` is the epoch of the cycle that
  first found the episode dark, saved before anything is sent; `n` is the notice's number in the
  episode (`dark1`, `reminder2`, `reminder3`, `recovered4`). With more than one address in `to`,
  each address's request has its own key: that, then `-<tag>`, the first 10 hex digits of the
  SHA-256 of the address in lower case (`wt-darkseat-acme-1767614400-dark1-e06adb6a9c`). A key is
  stable across restarts, and the address itself is never in a key or a log line.
- **One request per address.** The Inbox API refuses a whole send when any one address in it is
  suppressed, and it suppresses an address by itself after a hard bounce or a complaint, so a setup
  that worked can stop later with no config change. With one request to every address, one refused
  address would stop the alarm for all of them: a day with one good and one suppressed address would
  deliver nothing. Instead a refused address costs only its own mail:
  - **Delivered once any address has it.** The episode advances (the count, the reminder clock) and
    the failing streak ends at the first 2xx.
  - **Never twice to one address.** An address that has the notice is not sent it again; only the
    others retry, each on its own key, under the rules below, each with its own wait.
  - **Until the next notice.** The rest keep trying until the notice no longer fits, or the next
    notice is due, which goes to every address. A recovery that reached any address closes the
    episode; it is kept only while the rest still have the recovery to get, or until the profile is
    dark again, which is a new episode.
  - **Named by position.** An address that keeps failing is named in `daemon-darkseat.log`, the
    profile log's `error:` line and `just status` by its place in `to` (`recipient 2 of 2`), never
    by address.
  - **One address, one request.** A profile with one address sends the notice under its own key,
    with no tag.
- **A notice is built once.** Its payload is saved with the state before the first attempt, and
  every retry, after a restart too, sends those exact bytes. The API replays a key's answer only for
  an identical body, so a same-key retry, after a lost answer or a restart, never sends a second
  mail by itself. **A notice can still go twice**, though: when the API's own send fails after the
  mail provider took the mail, the API cannot know the mail went and answers a 502 marked
  `outcome: unknown` (below), which spends the key, and the notice is built again under a new key.
  So can a key in flight past the bound (below), and a disk that refuses writes (see State).
- **What the Inbox API does with a key** is what the rules below rely on:
  - the same key with the same body **replays** the first request's answer, so a retry sends
    nothing a second time;
  - the same key with a different body is a **conflict**, a 409 `idempotency_conflict`;
  - a request that lands while the first request with its key is still running finds the key
    **in flight**, a 409 `idempotency_in_flight`;
  - a refusal the API knows sent nothing (a list block, a 422, or a mail-provider refusal it
    recognizes) **releases** the key, so a retry with the same key is a real retry, sent again;
  - a send failure whose outcome the API cannot know (the mail provider failed, timed out, or gave
    an answer it does not recognize) **stores** its 502 on the key, marked
    `error.details.outcome: "unknown"`, and replays that 502 to every retry with the key for as long
    as it keeps the key, deliberately, because the provider may have taken the mail. A same-key
    retry after one can never deliver.
- **Nothing advances without a 2xx.** A failed send is noted in `daemon-darkseat.log`. The third
  failed attempt in a row is told once on the profile's own log, as
  `error: darkseat: <kind> notice to the operator not delivered after 3 attempts — last: HTTP 401; …`
  (`not confirmed`, when the last answer was in flight; `to the operator (recipient 2 of 2)` when
  `to` has more than one address), so the seat and `just unactioned` see it when the seat is back.
  An attempt is a cycle: one with a failed request is one more in a row, however many addresses
  failed in it. A delivery ends the streak first, so a cycle with a delivery to one address and a
  failure to another starts a new streak at 1. The streak belongs to the episode: a notice built
  again does not restart it, a restart does not forget it, and only a delivery ends it, after which a
  new streak is told again. When the addresses failed for different reasons, the line gives each
  one's (`last: recipient 1: HTTP 422 …; recipient 2: HTTP 503`).
- **No answer** (a timeout, a network error): the same key goes again next cycle. The request may
  have reached the API and may still be running, and a same-key retry is the safe way to learn what
  became of it. No answer spends nothing: a later unmarked 5xx is still a first one. **A hung API
  costs up to 20 s (`SEND_TIMEOUT_SECS`) per address per profile each cycle**, so a cycle with three
  addresses on two profiles can take two minutes.
- **One address's request cannot stop another's.** Whatever one address's request raises (an
  address that is not valid Unicode was one) is that address's failed attempt, noted as
  `send error (<type>)`, and its key is kept.
- **A 5xx:**
  - **Rebuilt under the next number,** after the wait: a 502 marked `outcome: unknown` (the key can
    never deliver), or a second 5xx on one key.
  - **One same-key retry,** after the wait: a first unmarked 5xx. Only unknown-outcome failures are
    stored and marked, so an unmarked 5xx is never a replay, even after a timeout: it is a gateway
    page or an unstored 500 or 503. If the timed-out request did get a 2xx, the same-key retry
    replays it, and the mail goes once.
  - **The wait** doubles from 2 minutes (`BACKOFF_FIRST_SECS`) to a 15-minute cap
    (`BACKOFF_5XX_MAX_SECS`). A `Retry-After` on a 5xx is used, but never below 2 minutes, and held
    to the same cap. The wait holds across the rebuild, and through no answer, an in-flight 409, a
    408 or a 425 in between, so a hanging provider still doubles it. A rebuilt notice may send the
    mail twice, if the first did go out; a duplicate beats an alarm that never fires.
- **A 409 is read by its `error.code`.**
  - **`idempotency_in_flight`:** the first request with this key is still running. At a 60 s cycle
    that is, in steady state, an attempt that timed out and is still going a minute or more later.
    The notice is kept and the SAME key goes again next cycle, so the API replays the original
    rather than send it twice.
  - **In flight for 15 minutes** (`IN_FLIGHT_STUCK_SECS`): the key is taken as not finishing, and the
    notice is built again under a new key, which may send it twice. On the API above no key stays in
    flight for long (a failed send releases its key or stores a 502), so this is a **safety net**:
    for an API that does not behave that way, or a request that died mid-flight. The clock counts
    from the key's first in-flight answer and survives a restart. Only a 422 resets it: the API
    answers a same-body retry with a 422 only once the key's earlier request has finished and
    released it, so a later in-flight answer is a new request, timed from then. No answer, a 429, a
    408, a 425 or another refusal says nothing about whether the request is still running, and leaves
    it.
  - **`idempotency_conflict`, or a 409 with no readable code:** the key is held for another body, so
    the next cycle builds the notice again under the next number.
- **A refusal waits.** After a 4xx (but 408, 409 and 425) or a 429, the next attempt waits.
  - **How long:** the answer's `Retry-After` (delta-seconds of at most nine ASCII digits, or an HTTP
    date), or, with no `Retry-After` header at all, its `error.details.retry_after_seconds`, or else
    2 minutes (`BACKOFF_FIRST_SECS`) doubling each time.
  - **An unreadable `Retry-After`** gives no hint at all; the body's is not read in its place.
  - **The floor:** a doubled wait is never less than 2 minutes, so a `Retry-After: 0` cannot stick.
  - **The cap:** the wait is held at 30 minutes (`BACKOFF_MAX_SECS`), so the alarm always tries
    again.
  - **A released key:** a 422 list block releases its key, so these same-key retries are real
    retries, and a permanent refusal is retried at that cap. Fix the address, and the corrected
    notice goes at once.
  - **Next cycle:** a 408 and a 425 are tried next cycle.
  - **What ends a wait:** a corrected `to` or sender name, or a new key or URL, is tried at once. A
    5xx between two refusals starts the refusal wait again. No answer, an in-flight 409, a 408 and a
    425 leave a wait in place.
  - **Across notice kinds:** a wait holds for the next notice of any kind, and its doubling carries on,
    so a seat flipping between dark and clear does not start it again at 2 minutes on every flip. The
    one exception: the recovery notice never waits behind a dark or reminder notice's wait; it goes at
    once, and the wait is kept for the next failure. **Its cost, at steady state:** up to two notices
    per 15-minute window during a 5xx outage, where a recovery that waited too would send one. On a
    flapping seat each capped wait ends in a reminder and, on the next clear cycle, a recovery (each
    recovery's failure re-arms the wait from its own send), so about 7.6 new keys an hour against 4:
    62 in 8 h of a 60 s flip, against 35. Each extra key is a different notice, never a second copy
    of one, and the rate stays flat.
  - **Memory only:** the wait is kept in memory, so a restart tries at once.
- **`just status` shows it too**: a darkseat row with an open episode reads
  `since=… DARK since <onset>, <n> notice(s) delivered`, and while a notice is failing,
  `; <kind> notice NOT delivered (<f> failed in a row, last: HTTP 401)` (`in flight, not confirmed`
  when the last answer was in flight). The streak and its last failure are the episode's, so the row
  keeps saying so while a spent key's notice is built again and waits. A profile that is clear again,
  with only its recovery notice outstanding, reads `clear again; recovery notice NOT delivered (…);
  was dark since <onset>, <n> notice(s) delivered`. A seat dark again after a failed recovery reads
  `DARK since …; reminder notice NOT delivered (…)`: the recovery's failure is carried over as the
  reminder's, the notice the dark seat is owed, so a failing send path still shows. A notice that
  reached some addresses and not the rest reads `…; dark notice delivered to 1 of 2 recipients, NOT
  to recipient 2 (3 failed in a row, last: HTTP 422 …)`, or `…, not yet to recipient 2` while that
  address waits; a recovery likewise, after `clear again;`. Each address's last failure is kept, so
  addresses that failed for different reasons read `NOT to recipients 2, 3 (… last: recipient 2: HTTP
  422 …; recipient 3: HTTP 503)`, and so does a notice no address has yet. When the send path is what
  failed, the error line above lands in the dark seat's own log, so the operator's glance at the host
  is the one place left that says so.
- **A notice retried for hours keeps its bytes**, so the age it gives is the age when it was built,
  and its last line says when that was.
- **A notice that no longer fits is dropped unsent**: a dark or reminder notice once the profile is
  clear, and a recovery once it is dark again. A dark notice that never got through closes its
  episode silently when the profile clears: there is nothing to recover from.
- **A changed `to` or `from_display_name` builds the notice again** under a new number, so a
  corrected address is used at once, for every address that does not have the notice yet: one that
  has it is not sent it again. Remove a refused address, and a notice every remaining address has is
  complete.
- **Redirects are refused**: urllib would carry the `Authorization` header to wherever one points.
  A 3xx is a failed send.

## Configuration

Per profile, in `~/.config/watchtower/config.json` (re-read every cycle; no restart needed):

```json
"darkseat": {
  "to": ["operator@acme.example"],
  "inbox_id": "00000000-0000-0000-0000-000000000000",
  "after_minutes": 120,
  "renotify_minutes": 360,
  "ignore_sources": [],
  "from_display_name": "Watchtower"
}
```

| Key | Default | Meaning |
|---|---|---|
| `to` | required | A list of addresses, or one address as a string. Each address gets its own request; one named twice (in any case) is sent once. No usable `to`: the profile is not watched, and a block that holds anything else says so once in `daemon-darkseat.log`. |
| `inbox_id` | required | The inbox the mail is sent from. Without it the profile is parked. |
| `api_key` | the inbox block's | Optional. See the key order below. |
| `api_url` | `inbox.api_url` | Optional, and only together with `api_key`: set without it, the profile is parked. Must be `https://`. |
| `after_minutes` | 120 | The threshold, in minutes (at least 1). |
| `renotify_minutes` | 360 | The reminder interval, in minutes (at least 1). |
| `ignore_sources` | `[]` | Log names (`advisories`, `status`, …) whose events are neither aged nor counted. |
| `from_display_name` | the inbox's | The sender name the mail shows. |

A bad number or list falls back to its default and is noted once in `daemon-darkseat.log`, so a typo
never silences the alarm. That includes `NaN` and `Infinity`, which JSON as Python reads it accepts.

**The key**, in order: `darkseat.api_key`; the per-inbox key for `darkseat.inbox_id` in the
profile's `inbox` block (`inboxes.<inbox_id>.api_key`); the profile's `inbox.api_key`. A level that
is absent, empty or `PASTE-KEY-HERE` falls through to the next, as `inbox_wake` does. With no usable
key the profile is **parked**: one note, no state file and no network call, and the watchdog reads it
as parked from the same resolution. The key must be able to send from `inbox_id`. It is read into one
request header in-process and never printed, logged, saved or put on a command line.

**The key and the URL go together.** `darkseat.api_url` is used only with `darkseat.api_key`; a key
from the `inbox` block only ever goes to `inbox.api_url`, the URL it was set up for. A
`darkseat.api_url` without a usable `darkseat.api_key` parks the profile, rather than send the inbox
block's key to another host.

## State and the watchdog

`~/.local/state/watchtower/darkseat/<profile>.json` holds the episode (`onset`, the oldest stamp at
onset, the notice number `seq`, the delivered count `sent`, `last_kind`, `last_sent`, the failing
streak `failing` and whether it was told, `reasons` (each address's last failure, keyed by the
address's tag, never the address), `closed` once a recovery reached an address, `cleared` (when the
profile was first found clear, while it stays clear), and the `pending` notice with its payload and,
per address, its request, whether it was delivered, and its key's attempts),
plus `since` (the last cycle, shown by `just status`, with the episode as above) and `build` (for
`just fleet`). It is rewritten every completed cycle, so it is the source's watermark: the watchdog
reports a dead or wedged darkseat daemon (`error: watchdog: darkseat stale`) like any other source. A
cycle that raises does not touch it, so a broken daemon goes stale rather than looking alive. A state
file that cannot be read (truncated, not JSON) starts the profile fresh and says so in
`daemon-darkseat.log`, by the error's type alone; it never stops the daemon, and whatever it holds
costs at most that profile's cycle.

The watchdog asks the daemon's own functions whether a profile's `darkseat` block is configured and
whether it is parked, so the two cannot disagree. It gets a reason back, never a key, and still holds
no credential and makes no network call.

`darkseat_wake.py` runs as the daemon with no arguments, and as `darkseat_wake.py --status <file>` for
`just status`, which reads one file and sends nothing. Any other command line prints the usage and
exits 2, without starting a second daemon.

The daemon keeps the state in memory and reads the file only when it first sees a profile, so a disk
that refuses writes costs the memory of a restart, never a mail every cycle. **A full disk does not
stop the alarm**: nothing the daemon writes before a send (its own log, the state file, the
profile's log) can end the cycle, so a notice is still sent when its save failed (an alarm beats a
dedupe); a line the daemon log cannot take is lost, never the mail. After a restart on such a disk
a notice can go again: under its own key, which the API answers from its record of the key, or
under a new onset, a second mail.

## Setup

1. `just install darkseat` (once per host).
2. **Look at the backlog first:** `just unactioned <profile>`. A profile whose seat already leaves a
   wake open longer than `after_minutes` is mailed on the daemon's first cycle, and every 6 hours
   after. Act on that backlog (and clear it with `just acted`), or, for a source the seat leaves open
   on purpose, add it to `ignore_sources`.
3. Add a `darkseat` block to each profile whose seat should be watched. The profile's `inbox` block
   usually already holds a key for its inbox; set `inbox_id` to an inbox that key can send from, or
   give the block its own `api_key` (and, only with it, its own `api_url`).
4. `tail ~/Library/Logs/watchtower/daemon-darkseat.log`: each profile is `state initialized`, or
   `parked: <why>`. `grep 'parked:' ~/Library/Logs/watchtower/daemon-darkseat.log` lists every
   parked profile and why.
5. Prove it on a test profile, not a live seat: a profile with one old wake in a log, an acted
   cursor, and `after_minutes: 1`. The dark mail should arrive within two minutes; `just acted` it,
   and the recovery should follow within a minute. Then remove the test block.

## Gotchas

- **It judges only seats that clear their wakes.** A seat that never runs `just acted` (and has no
  Stop hook) has no cursor, and is never judged.
- **A seat busy for longer than the threshold is dark** to this daemon, though it is alive. Raise
  `after_minutes` for a seat that runs long jobs without clearing, or ignore the sources it leaves
  open on purpose with `ignore_sources`.
- **A seat that runs just past the threshold costs two mails per flip, even with a healthy API**: a
  dark notice when its oldest wake reaches `after_minutes`, and a recovery a cycle or two later when
  it clears, every time it does so (two per address in `to`). The cost during an outage is under
  Delivery; this one needs no outage. Raise `after_minutes` above the seat's usual turnaround.
- **One address in `to` can be refused for good** by the Inbox API, which suppresses an address by
  itself after a hard bounce or a complaint. The other addresses still get every notice; the refused
  one is retried at the 30-minute cap, told on the seat's log, and shown on the darkseat row of
  `just status` as `NOT to recipient <n>`. Fix or remove that address in `to`.
- **The mail goes through the Inbox platform, and nothing else carries the alarm.** If the platform
  is down, or the key or `to` is wrong, the notice keeps being retried, never given up: a refusal
  (a wrong key or `to`, a 429) waits 2 doubling to 30 minutes, a 5xx 2 doubling to 15 minutes, and
  only a timeout or a network error is retried each minute. The third failure in a row is told on the
  seat's own log, which a dark seat does not read, and on the darkseat row of `just status`. Prove
  the send path at setup (step 5), and again after rotating the key.
- **A flapping seat costs mail during an outage.** A seat that flips between dark and clear while
  the send path returns 5xx answers sends a reminder and a recovery per 15-minute window, each under
  a new key (see "Across notice kinds" above); each one that reaches the provider may arrive.
- **A parked profile says so once, in `daemon-darkseat.log` only**, as every daemon's parked profile
  does. Read it after any config change (Setup, step 4).
- **Who watches this daemon?** The watchdog, into the seat's own watchdog log, and launchd's
  `KeepAlive`. A darkseat daemon that dies while the seat is dark too is told only to that seat.
- **A dark notice whose answer was lost and which then cleared** may get no recovery notice: the
  daemon cannot know the first one went out.
- **The daemon imports `hooks/wt_acted.py` and `hooks/stop_drain.py`.** `just fleet` compares only
  `darkseat_wake.py`, so after a change to either hook, kickstart the darkseat daemon too (the
  update loop in the [reference](reference.md#updating-a-host-that-already-runs-watchtower) does).
