"""Write the Microsoft 365 credential file for this seat. Run by the tenant admin in their
own terminal (not through a Claude pane).
Part of agent-watchtower-kit; see docs/systems/microsoft-365.md.

Writes {"tenant_id", "client_id", "client_secret"} at mode 600 to the same path
bin/m365_poll.py reads: the file named by the M365_CRED environment variable if set, else
~/.config/m365-monitor/<seat>.json, where <seat> is the name of the directory that holds
bin/ (one credential file per seat). Prints the path before prompting and again after
writing. The two ids are prompted normally; the client secret with getpass (not echoed).
Nothing secret is printed. Refuses to overwrite an existing file.

Usage:  python3 -I bin/setup_m365_cred.py
"""
import getpass, importlib.util, json, os, re, stat, sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("m365_poll", os.path.join(HERE, "m365_poll.py"))
_mp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mp)

OUT = _mp.CRED
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

if os.path.exists(OUT):
    sys.exit(f"STOP: {OUT} already exists. Move it aside first if you mean to replace it.")
print(f"Credential file for this seat: {OUT}")

tenant = input("Directory (tenant) ID: ").strip()
client = input("Application (client) ID: ").strip()
for name, v in (("tenant ID", tenant), ("client ID", client)):
    if not GUID.match(v):
        sys.exit(f"That {name} is not a GUID ({v!r}). Nothing written.")
secret = getpass.getpass("Client secret VALUE (not the secret ID; not echoed): ").strip()
if not secret:
    sys.exit("No secret entered. Nothing written.")
if GUID.match(secret):
    sys.exit("That looks like the secret ID (a GUID), not the secret Value. Nothing written.")

os.makedirs(os.path.dirname(OUT), mode=0o700, exist_ok=True)
fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"tenant_id": tenant, "client_id": client, "client_secret": secret}, f)
mode = stat.S_IMODE(os.stat(OUT).st_mode)
print(f"Wrote {OUT} mode {oct(mode)} (tenant {tenant}, client {client}). "
      "Tell the seat the credential is written; it runs m365_poll.py --probe next.")
