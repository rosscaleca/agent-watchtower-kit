# KnowBe4 monitor script

One stdlib-only Python script (3.9+) that lets a PM seat read a KnowBe4 account's
security-awareness training status without being able to change anything. Access, frequency,
signals and privacy rules are in [docs/systems/knowbe4.md](../../docs/systems/knowbe4.md).

| Command | What it does |
|---|---|
| `knowbe4.py probe` | One `GET /v1/account`. Prints `ok: account=… plan=… seats=… risk_score=…`. |
| `knowbe4.py pull --out <dir>` | Saves campaigns and enrollments to `<dir>/<UTC date>/` (files mode 600, directory 700). Prints counts and the status histogram only. |
| `knowbe4.py summary <pull dir> [--names]` | Prints JSON: per-campaign counts for campaigns that ended in the last 12 months, or that have no end date and are active, started in the last 12 months or have an unreadable start, and past-due modules grouped by campaign and module. `--names` adds the people. |

Run it as `python3 -I <seat>/bin/knowbe4.py …`. Exit codes: 0 ok, 1 API or network error, 2
usage or credential problem. The key file is `$KNOWBE4_CRED`, else
`~/.config/knowbe4-monitor/<seat directory name>.json`; the owner writes it in their own
terminal.
