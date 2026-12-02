# ESET PROTECT Cloud: endpoint monitoring

A PM session can watch a client's ESET PROTECT Cloud console: detections on every managed
device, device health, and, once a day, what changed in inventory and policy. The shared model
(window, severity, alerts, digest, failure handling) is in the
[systems overview](README.md#shared-operating-model-for-scheduled-systems).

## What it watches

| When | API (ESET Connect REST, region-prefixed hosts) | Read |
|---|---|---|
| Hourly | `device-management /v1/devices` | Device list and health |
| Hourly | `incident-management /v1/detections` | Detections in the window (paged, capped at 10 pages) |
| Daily | Device groups, policies and policy assignments; vulnerability and patch management | Inventory and policy diff against the previous day |
| Daily (if licensed) | `application-management /v1/executables` | Executable inventory. Returns 403 when the module isn't licensed (for example without ESET Inspect); record that as unlicensed, not as a failure. |

## Access

Create a **dedicated API user** in ESET PROTECT Hub. The client's admin does this:

- **Integrations**: on.
- **My company**: Read.
- **ESET PROTECT**: Access, or **Custom** with a read-only permission set.
- **No two-factor authentication** on this account. API sign-in can't answer it.
- **Sign in once interactively** in Hub before first use. Until then the token call fails with
  `invalid_grant`.
- A Superuser can't be an API user.

Authentication is an OAuth password grant. Each token is a JWT that lasts about 60 minutes, is
requested per run, and is never stored. Keep the password in the macOS login Keychain. The seat's
config file holds only the region and the username.

## Frequency

| What | When |
|---|---|
| Hourly check (devices + detections) | `HH:05` local, with the shared window rules |
| Inventory and policy diff | Daily, before the digest |

## Signals and severities

| Signal | Severity |
|---|---|
| Web blocks | **Routine** (counted) |
| Fingerprinting or QR-code detections; a single phishing PDF | **Likely false positive**; a repeat on the same device within 24 hours becomes Medium |
| Any named malware family; ARP cache poisoning; any detection on a server; a device that also appears in a cloud or identity finding | **Medium** |
| A detection on a server, repeated, or not cleaned/blocked | **High** |
| A device going unprotected, or a policy unassigned or weakened (daily diff) | **Medium** |

## Gotchas

- **Rate limit:** 10 calls a second per account and per source IP. Throttle to about 7.5 a
  second, and back off on HTTP 429.
- **Dedupe detections by `uuid`.** The detections API returns repeats across pages and windows.
- **Keychain access needs a logged-in GUI session** on the host. It can fail over SSH, so run
  the session where the login keychain is unlocked.
- **Mask people's names** in client-facing mail. Device names and file paths (`/Users/<user>/…`)
  often contain them.
