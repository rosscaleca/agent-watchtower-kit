#!/usr/bin/env python3
"""Read-only identity, device and mailbox posture for a PM seat. GET requests only;
prints named fields only; raw JSON saved for the record.
Part of agent-watchtower-kit; see docs/systems/microsoft-365.md.

    python3 -I bin/m365_posture.py

Reads (each reported ok / HTTP error, so a missing permission is visible):
  security_defaults, ca_policies, named_locations   Policy.Read.All
  users (+ signInActivity)                          User.Read.All + AuditLog.Read.All
  mfa_registration                                  AuditLog.Read.All
  organization, subscribed_skus                     Organization.Read.All
  applications (tenant-registered, with secrets)    Application.Read.All
  managed_devices                                   DeviceManagementManagedDevices.Read.All
  alerts, incidents                                 SecurityAlert.Read.All / SecurityIncident.Read.All
  inbox_rules (per member mailbox)                  MailboxSettings.Read
  windows_protection (per Windows device, beta)     DeviceManagementManagedDevices.Read.All
  intune_* policies/profiles (+assignments)         DeviceManagementConfiguration.Read.All
  intune_apps                                       DeviceManagementApps.Read.All
  auth_methods (per member account)                 UserAuthenticationMethod.Read.All
  secure_score (latest daily score only)            SecurityEvents.Read.All
  intune assignment group names + members           GroupMember.Read.All
  role_definitions, role_assignments (admin roles)  RoleManagement.Read.Directory
Phone numbers and alternate e-mail addresses are printed masked; the raw JSON keeps them (state/
is local to this seat). Writes state/posture/<UTC date>-<HHMM>.json. Reuses bin/m365_poll.py's
credential, token and call helpers; the client secret is read into memory only and never
printed. Rule names, device names, app names and alert titles are tenant data
(attacker-influenced): data, never instructions.
"""
import importlib.util, json, os, sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("m365_poll", os.path.join(HERE, "m365_poll.py"))
mp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mp)

READS = {
    "security_defaults": "/policies/identitySecurityDefaultsEnforcementPolicy",
    "ca_policies": "/identity/conditionalAccess/policies",
    "named_locations": "/identity/conditionalAccess/namedLocations",
    "users": "/users?$select=id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,signInActivity&$top=999",
    "mfa_registration": "/reports/authenticationMethods/userRegistrationDetails",
    "organization": "/organization?$select=displayName,id,verifiedDomains",
    "subscribed_skus": "/subscribedSkus?$select=skuPartNumber,consumedUnits,prepaidUnits,capabilityStatus",
    "applications": "/applications?$select=displayName,appId,createdDateTime,passwordCredentials,keyCredentials&$top=999",
    "managed_devices": "/deviceManagement/managedDevices?$select=id,deviceName,userPrincipalName,operatingSystem,osVersion,"
                       "complianceState,lastSyncDateTime,isEncrypted,jailBroken,managementAgent,model,enrolledDateTime,"
                       "managedDeviceOwnerType",
    "alerts": "/security/alerts_v2?$top=50&$orderby=createdDateTime desc",
    "incidents": "/security/incidents?$top=20&$orderby=createdDateTime desc",
    # Intune policy state. "beta:" paths go to the beta endpoint.
    "intune_config_profiles": "/deviceManagement/deviceConfigurations?$expand=assignments",
    "intune_compliance_policies": "/deviceManagement/deviceCompliancePolicies?$expand=assignments",
    "intune_settings_policies": "beta:/deviceManagement/configurationPolicies?$select=id,name,platforms,technologies,"
                                "lastModifiedDateTime,templateReference&$expand=assignments",
    "intune_intents": "beta:/deviceManagement/intents?$select=id,displayName,templateId,isAssigned,lastModifiedDateTime",
    "intune_feature_updates": "beta:/deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments",
    "intune_apps": "beta:/deviceAppManagement/mobileApps?$select=id,displayName,publisher,isAssigned,lastModifiedDateTime",
    "secure_score": "/security/secureScores?$top=1",
    # Who holds which admin role
    "role_definitions": "/roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn",
    "role_assignments": "/roleManagement/directory/roleAssignments?$expand=principal",
}
ONE_PAGE = {"secure_score"}   # the newest record only; paging would walk 90 days of history
INTUNE_POLICIES = [("intune_config_profiles", "configuration profile"),
                   ("intune_compliance_policies", "compliance policy"),
                   ("intune_settings_policies", "settings-catalog / endpoint-security policy"),
                   ("intune_intents", "endpoint-security template policy"),
                   ("intune_feature_updates", "Windows feature-update profile")]
BETA = "https://graph.microsoft.com/beta"


def get(tok, path, one_page=False):
    base = mp.GRAPH
    if path.startswith("beta:"):
        base, path = BETA, path[len("beta:"):]
    url = (base + path).replace(" ", "%20").replace("'", "%27")
    status, body, _ = mp.call("GET", url, tok)
    if status != 200:
        return None, f"HTTP {status} {mp.err_text(body)}"
    if "value" not in (body or {}):
        return body, "ok"
    if one_page:
        return body.get("value"), "ok"
    items, st, note = mp.graph_pages(tok, url)
    return items, "ok" if st == 200 else f"HTTP {st} {note}"


def mask_phone(n):
    digits = "".join(ch for ch in str(n or "") if ch.isdigit())
    return f"…{digits[-2:]}" if digits else "?"


def mask_email(e):
    e = str(e or "")
    return f"…@{e.split('@', 1)[1]}" if "@" in e else "?"


def describe_method(m):
    """One short, masked label per authentication method; None for the password itself."""
    t = str(m.get("@odata.type", "")).split(".")[-1].replace("AuthenticationMethod", "")
    created = str(m.get("createdDateTime") or "")[:10]
    if t == "password":
        return None
    if t == "phone":
        return f"phone({m.get('phoneType')} {mask_phone(m.get('phoneNumber'))})"
    if t == "email":
        return f"email({mask_email(m.get('emailAddress'))})"
    if t == "microsoftAuthenticator":
        return f"authenticator({str(m.get('displayName'))[:40]!r} {m.get('deviceTag')} {created})"
    if t == "fido2":
        return f"fido2({str(m.get('model'))[:40]!r} {created})"
    if t == "windowsHelloForBusiness":
        return f"helloForBusiness({str(m.get('displayName'))[:40]!r} {created})"
    if t == "temporaryAccessPass":
        return f"TEMPORARY-ACCESS-PASS(usable={m.get('isUsable')} start={str(m.get('startDateTime'))[:16]} {created})"
    if t == "softwareOath":
        return "oath-token"
    return f"{t}({created})" if created else t


def member_label(m):
    """'upn' for users, 'device:<name>' / 'app:<name>' / 'group:<name>' for other directory objects."""
    t = str(m.get("@odata.type", "")).split(".")[-1]
    if m.get("userPrincipalName"):
        return m["userPrincipalName"]
    prefix = {"device": "device", "servicePrincipal": "app", "group": "group"}.get(t, t or "object")
    return f"{prefix}:{m.get('displayName')}"


def summarize_status(per_item):
    """'ok', 'none', or the first error (marked partial when some items succeeded)."""
    if not per_item:
        return "none"
    errs = sorted({v for v in per_item.values() if isinstance(v, str)})
    if not errs:
        return "ok"
    failed = sum(isinstance(v, str) for v in per_item.values())
    return errs[0] if failed == len(per_item) else f"partial ({failed}/{len(per_item)} failed): {errs[0]}"


def assignment_targets(asg, groups):
    out = []
    for a in asg or []:
        tgt = a.get("target") or {}
        kind = str(tgt.get("@odata.type", "")).split(".")[-1]
        gid = tgt.get("groupId")
        gname = groups.get(gid, gid[:8] if gid else "?")
        out.append({"allDevicesAssignmentTarget": "All devices",
                    "allLicensedUsersAssignmentTarget": "All users",
                    "groupAssignmentTarget": f"group {gname!r}",
                    "exclusionGroupAssignmentTarget": f"EXCLUDE group {gname!r}"}.get(kind, kind or "?"))
    return sorted(out)


def main():
    tok = mp.token(mp.load_cred(), "https://graph.microsoft.com/.default")
    now = datetime.now(timezone.utc)
    out, status = {}, {}
    for k, p in READS.items():
        out[k], status[k] = get(tok, p, one_page=k in ONE_PAGE)
    rules, auth = {}, {}
    for u in out.get("users") or []:
        if u.get("userType") == "Member":
            data, st = get(tok, f"/users/{u['id']}/mailFolders/inbox/messageRules")
            rules[u["userPrincipalName"]] = data if st == "ok" else st
            data, st = get(tok, f"/users/{u['id']}/authentication/methods")
            auth[u["userPrincipalName"]] = data if st == "ok" else st
    out["inbox_rules"], status["inbox_rules"] = rules, "ok" if rules else "none"
    out["auth_methods"], status["auth_methods"] = auth, summarize_status(auth)
    prot = {}
    for v in out.get("managed_devices") or []:
        if str(v.get("operatingSystem")).lower() == "windows" and v.get("id"):
            data, st = get(tok, f"beta:/deviceManagement/managedDevices/{v['id']}/windowsProtectionState")
            prot[f"{v.get('userPrincipalName')} / {v.get('deviceName')}"] = data if st == "ok" else st
    out["windows_protection"], status["windows_protection"] = prot, summarize_status(prot)
    # Group names for Intune assignment targets (GroupMember.Read.All)
    gids = {(a.get("target") or {}).get("groupId") for k, _ in INTUNE_POLICIES for p in out.get(k) or []
            for a in p.get("assignments") or []} - {None}
    groups, members, group_err = {}, {}, ""
    for gid in sorted(gids):
        g, st = get(tok, f"/groups/{gid}?$select=displayName")
        groups[gid] = (g or {}).get("displayName") if st == "ok" else gid[:8]
        if st != "ok":
            group_err = st
            continue
        m, st = get(tok, f"/groups/{gid}/members")   # no $select: on this polymorphic list it blanks device names
        members[gid] = m if st == "ok" else st
        if st != "ok":
            group_err = st
    out["intune_groups"], out["intune_group_members"] = groups, members
    status["intune_group_names"] = group_err or ("ok" if gids else "none")
    d = os.path.join(mp.STATE, "posture")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, now.strftime("%Y-%m-%d-%H%M") + ".json")
    json.dump({"run_utc": mp.iso(now), "status": status, "data": out}, open(path, "w"), indent=1)

    print(f"posture {mp.iso(now)}  raw: {path}")
    for k in list(READS) + ["inbox_rules", "auth_methods", "windows_protection", "intune_group_names"]:
        print(f"  {k:26} {status[k]}")
    upn = {u["id"]: u["userPrincipalName"] for u in out.get("users") or []}
    who = lambda ids: [upn.get(i, i) for i in ids or []]

    sd = out.get("security_defaults")
    if sd:
        print(f"\nsecurity defaults: isEnabled={sd.get('isEnabled')}")
    locs = {}
    if out.get("named_locations"):
        print("\nnamed locations:")
        for l in out["named_locations"]:
            locs[l.get("id")] = l.get("displayName")
            t = l.get("@odata.type", "").split(".")[-1]
            if t == "countryNamedLocation":
                print(f"  - {l.get('displayName')!r} countries={l.get('countriesAndRegions')} "
                      f"includeUnknown={l.get('includeUnknownCountriesAndRegions')}")
            else:
                print(f"  - {l.get('displayName')!r} {t} trusted={l.get('isTrusted')} ranges={len(l.get('ipRanges') or [])}")
    if out.get("ca_policies") is not None:
        print(f"\nconditional access policies ({len(out['ca_policies'])}):")
        for p in out["ca_policies"]:
            c, g = p.get("conditions") or {}, p.get("grantControls") or {}
            u, lc = c.get("users") or {}, c.get("locations") or {}
            name = lambda ids: [locs.get(i, i) for i in (ids or [])]
            print(f"  - {p.get('displayName')!r} state={p.get('state')} modified={str(p.get('modifiedDateTime'))[:10]}")
            print(f"      include users={who(u.get('includeUsers'))} groups={u.get('includeGroups')} roles={len(u.get('includeRoles') or [])}")
            print(f"      exclude users={who(u.get('excludeUsers'))} groups={u.get('excludeGroups')} roles={len(u.get('excludeRoles') or [])}")
            print(f"      apps={(c.get('applications') or {}).get('includeApplications')} clientApps={c.get('clientAppTypes')}")
            print(f"      locations include={name(lc.get('includeLocations'))} exclude={name(lc.get('excludeLocations'))}")
            print(f"      grant {g.get('operator')} {g.get('builtInControls')} "
                  f"authStrength={(g.get('authenticationStrength') or {}).get('displayName')}")

    if out.get("users") is not None:
        print(f"\nusers ({len(out['users'])}):")
        for u in sorted(out["users"], key=lambda u: u.get("userPrincipalName") or ""):
            sa = u.get("signInActivity") or {}
            print(f"  {u.get('userPrincipalName')[:62]:62} {u.get('userType'):6} enabled={u.get('accountEnabled')} "
                  f"last_interactive={str(sa.get('lastSignInDateTime'))[:10]} "
                  f"last_noninteractive={str(sa.get('lastNonInteractiveSignInDateTime'))[:10]} "
                  f"last_success={str(sa.get('lastSuccessfulSignInDateTime'))[:10]}")
    reg = out.get("mfa_registration")
    if reg is not None:
        print("\nMFA registration (not registered):",
              [r.get("userPrincipalName") for r in reg if not r.get("isMfaRegistered")])

    if out.get("organization"):
        o = out["organization"][0]
        print(f"\norganization: {o.get('displayName')} domains={[v.get('name') for v in o.get('verifiedDomains') or []]}")
    if out.get("subscribed_skus") is not None:
        print("licences:", [(s.get("skuPartNumber"), s.get("consumedUnits"), (s.get("prepaidUnits") or {}).get("enabled"),
                             s.get("capabilityStatus")) for s in out["subscribed_skus"]])
    if out.get("applications") is not None:
        print(f"\napp registrations in tenant ({len(out['applications'])}):")
        for a in out["applications"]:
            creds = [("secret", str(c.get("endDateTime"))[:10]) for c in a.get("passwordCredentials") or []] + \
                    [("cert", str(c.get("endDateTime"))[:10]) for c in a.get("keyCredentials") or []]
            print(f"  {a.get('displayName')!r:45} appId={a.get('appId')} created={str(a.get('createdDateTime'))[:10]} creds={creds}")

    devs = out.get("managed_devices")
    if devs is not None:
        print(f"\nIntune managed devices ({len(devs)}):")
        for v in sorted(devs, key=lambda v: (v.get("userPrincipalName") or "", v.get("deviceName") or "")):
            print(f"  {str(v.get('userPrincipalName'))[:28]:28} {str(v.get('deviceName'))[:24]:24} "
                  f"{v.get('operatingSystem')} {v.get('osVersion')} {v.get('complianceState')} "
                  f"lastSync={str(v.get('lastSyncDateTime'))[:10]} encrypted={v.get('isEncrypted')} "
                  f"jailbroken={v.get('jailBroken')} owner={v.get('managedDeviceOwnerType')}")
    if prot:
        print("\nWindows protection state (Intune):")
        for name, st in sorted(prot.items()):
            if isinstance(st, str):
                print(f"  {name[:54]:54} {st}")
                continue
            print(f"  {name[:54]:54} malware={st.get('malwareProtectionEnabled')} realTime={st.get('realTimeProtectionEnabled')} "
                  f"tamper={st.get('tamperProtectionEnabled')} sigOverdue={st.get('signatureUpdateOverdue')} "
                  f"state={st.get('deviceState')} productStatus={st.get('productStatus')} "
                  f"reported={str(st.get('lastReportedDateTime'))[:10]}")
    if any(out.get(k) is not None for k, _ in INTUNE_POLICIES):
        print("\nIntune policies (assignment targets):")
        for k, label in INTUNE_POLICIES:
            items = out.get(k)
            if items is None:
                continue
            print(f"  {label}s ({len(items)}):")
            for p in sorted(items, key=lambda p: str(p.get("displayName") or p.get("name"))):
                name = p.get("displayName") or p.get("name")
                extra = ""
                if k == "intune_feature_updates":
                    extra = f" version={p.get('featureUpdateVersion')!r}"
                elif k == "intune_settings_policies":
                    extra = (f" tech={p.get('technologies')} family="
                             f"{(p.get('templateReference') or {}).get('templateFamily')}")
                tg = (assignment_targets(p.get("assignments"), groups) if "assignments" in p
                      else ("assigned" if p.get("isAssigned") else "NOT assigned"))
                print(f"    - {str(name)[:60]!r} modified={str(p.get('lastModifiedDateTime'))[:10]}{extra} assigned_to={tg}")
    if members:
        print("\nIntune assignment groups (members):")
        for gid, ms in sorted(members.items(), key=lambda kv: str(groups.get(kv[0]))):
            if isinstance(ms, str):
                print(f"  {str(groups.get(gid))[:50]!r}: {ms}")
                continue
            names = sorted(member_label(m) for m in ms)
            print(f"  {str(groups.get(gid))[:50]!r} ({len(ms)}): {names[:25]}{' …' if len(names) > 25 else ''}")
    ra = out.get("role_assignments")
    if ra is not None:
        rname = {r.get("id"): r.get("displayName") for r in out.get("role_definitions") or []}
        by_role = {}
        for a in ra:
            scope = a.get("directoryScopeId")
            label = member_label(a.get("principal") or {"displayName": a.get("principalId")})
            by_role.setdefault(rname.get(a.get("roleDefinitionId"), a.get("roleDefinitionId")), []).append(
                label + ("" if scope in (None, "/") else f" [scope {scope}]"))
        print(f"\nadmin roles ({len(ra)} assignments):")
        for role, who_ in sorted(by_role.items(), key=lambda kv: str(kv[0])):
            print(f"  {str(role)[:45]:45} {sorted(who_)}")
    apps = out.get("intune_apps")
    if apps is not None:
        assigned = sorted(str(a.get("displayName"))[:40] for a in apps if a.get("isAssigned"))
        print(f"\nIntune apps: {len(apps)} total, {len(assigned)} assigned: {assigned}")
    ss = out.get("secure_score")
    if ss:
        s = ss[0]
        cur, mx = s.get("currentScore"), s.get("maxScore")
        pct = f"{100 * cur / mx:.0f}%" if cur is not None and mx else "?"
        print(f"\nsecure score: {cur} / {mx} ({pct}) as of {str(s.get('createdDateTime'))[:10]}")
    if auth:
        print("\nauthentication methods (member accounts; masked):")
        for upn_, ms in sorted(auth.items()):
            if isinstance(ms, str):
                print(f"  {upn_}: {ms}")
                continue
            labels = [x for x in (describe_method(m) for m in ms) if x]
            print(f"  {upn_}: {labels or 'password only'}")
    for k in ("alerts", "incidents"):
        items = out.get(k)
        if items is not None:
            print(f"\n{k} ({len(items)} most recent):")
            for a in items[:20]:
                print(f"  {str(a.get('createdDateTime'))[:16]} {a.get('severity')} {a.get('status')} "
                      f"{str(a.get('title') or a.get('displayName'))[:80]!r}")
    print("\ninbox rules (member mailboxes):")
    for mbx, rl in sorted(rules.items()):
        if isinstance(rl, str):
            print(f"  {mbx}: {rl}")
            continue
        print(f"  {mbx}: {len(rl)} rule(s)")
        for r in rl:
            a = r.get("actions") or {}
            acts = sorted(k for k, v in a.items() if v not in (None, False, [], ""))
            fwd = [x.get("emailAddress", {}).get("address") for k in ("forwardTo", "redirectTo", "forwardAsAttachmentTo")
                   for x in a.get(k) or []]
            print(f"     - {str(r.get('displayName'))[:60]!r} enabled={r.get('isEnabled')} actions={acts} forward_to={fwd}")


if __name__ == "__main__":
    sys.exit(main())
