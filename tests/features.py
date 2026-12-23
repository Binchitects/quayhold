"""SMB follows the access list, account state everywhere, permissions, shares, policy and audit."""
import re, subprocess, time, urllib.parse
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob", "carol", "dave", "eve")}
admin = admin_session()
OU = PEOPLE
for u in ("alice", "bob", "carol", "dave"):
    s, b = add_user(admin, u, PW[u])
    check(f"create {u}", s == 201, b)
STAFF = f"ou=staff,{OU}"
check("create OU", admin.ok("POST", "/admin/ous", {"name": "staff", "parent": OU}))
time.sleep(3)

# ---------- SMB follows the access list ----------
ok, out = smb_ok("home", "alice", PW["alice"], "put /files/a.txt private.txt; mkdir proj; put /files/a.txt proj/doc.txt; mkdir other; put /files/a.txt other/o.txt")
check("alice writes her folder over SMB", ok, out)
alice, bob, carol, dave = Web(), Web(), Web(), Web()
check("users sign in", alice.login("alice", PW["alice"]) and bob.login("bob", PW["bob"]) and carol.login("carol", PW["carol"]) and dave.login("dave", PW["dave"]))
s, b = alice.share("homes/alice/proj", "u:bob", "modify")
check("alice shares proj with bob", s == 204, b)
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/proj; get doc.txt /files/d1.txt")
check("bob reads proj over SMB", ok, out)
def shared_paths(who):
    return [x["path"] for x in who.get("/shared")[1]]
check("shared-with-me lists proj", "homes/alice/proj" in shared_paths(bob), bob.get("/shared"))

# rename of the shared folder over SMB: the grant must follow
ok, out = smb_ok("home", "alice", PW["alice"], "rename proj proj2")
check("alice renames proj over SMB", ok, out)
def renamed_ok():
    p = shared_paths(bob)
    return "homes/alice/proj2" in p and "homes/alice/proj" not in p
check("access list follows SMB rename", eventually(renamed_ok, 40), bob.get("/shared"))
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/proj2; get doc.txt /files/d2.txt")
check("bob still reads renamed folder", ok, out)

# move a file out over SMB: the grant must stop covering it
ok, out = smb_ok("home", "alice", PW["alice"], "rename proj2/doc.txt moved-out.txt")
check("alice moves file out of the shared folder", ok, out)
def gone():
    ok, out = smb_ok("users", "bob", PW["bob"], "cd alice; get moved-out.txt /files/x1.txt")
    return not ok
check("moved-out file is not readable by bob", eventually(gone, 40))
# move a file in: the grant must start covering it
ok, out = smb_ok("home", "alice", PW["alice"], "rename private.txt proj2/moved-in.txt")
check("alice moves file into the shared folder", ok, out)
def readable():
    ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/proj2; get moved-in.txt /files/x2.txt")
    return ok
check("moved-in file becomes readable by bob", eventually(readable, 40))

# manual drift on disk is found and corrected on demand
carol_id = re.search(r"uidNumber: (\d+)", ldap_admin("-b", BASE, "(uid=carol)", "uidNumber")[1]).group(1)
rc, out = dx("samba", f"setfacl -m u:{carol_id}:rx /data/homes/alice && setfacl -m u:{carol_id}:rwx /data/homes/alice/other && getfacl -pn /data/homes/alice/other | grep {carol_id}")
check("test drift planted", carol_id in out, out)
ok_before, _ = smb_ok("users", "carol", PW["carol"], "cd alice/other; ls")
s, b = admin.api("POST", "/admin/reconcile")
check("reconcile runs", s == 200, b)
s, b = admin.get("/admin/shares")
check("health page reports the correction", any("homes/alice" in f for f in (b["health"] or {}).get("fixed", [])), b.get("health"))
ok_after, out = smb_ok("users", "carol", PW["carol"], "cd alice/other; ls")
check("planted entry was removed", ok_before and not ok_after, (ok_before, out))

# revoking ends the live SMB session
live = holder("users", "bob", PW["bob"])
time.sleep(6)
rc, out = dx("samba", "smbstatus --json 2>/dev/null")
check("bob has a live SMB session", '"bob"' in out, out[-300:])
s, b = alice.share("homes/alice/proj2", "u:bob", "remove")
check("alice revokes bob", s == 204, b)
def ended():
    rc, out = dx("samba", "smbstatus --json 2>/dev/null")
    return '"username": "bob"' not in out and '"bob"' not in out
check("revoke ends bob's SMB session", eventually(ended, 20))
live.kill()

# SMB clients cannot rewrite permissions
rc, acl_before = dx("samba", "getfacl -pn /data/homes/alice/other")
rc, out = cli("smbcacls", f"//{HOST}/home", "other", "-p", str(SMBP), "-U", f"alice%{PW['alice']}", "--client-protection=encrypt", "-a", "ACL:S-1-1-0:ALLOWED/OI|CI/FULL")
rc, acl_after = dx("samba", "getfacl -pn /data/homes/alice/other")
check("smbcacls cannot change permissions", acl_before == acl_after, (out, acl_after))
rc, out = smb("home", "alice", PW["alice"], "chmod other 0777")
rc, acl_after = dx("samba", "getfacl -pn /data/homes/alice/other")
check("SMB chmod cannot change permissions", acl_before == acl_after, acl_after)
ok, out = smb_ok("users", "carol", PW["carol"], "cd alice/other; ls")
check("carol is still locked out of alice's folder", not ok, out)

# reconcile never takes access away from people who should keep it
dx("samba", "mkdir -p /data/homes/alice/big/d && cd /data/homes/alice/big/d && i=0; while [ $i -lt 2500 ]; do : > f$i; i=$((i+1)); done; chown -R alice:everyone /data/homes/alice/big; echo done")
s, b = alice.share("homes/alice/big", "u:bob", "read")
check("share a big folder", s == 204, b)
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/big/d; get f1 /files/big1")
check("bob reads the big folder", ok, out)
dx("samba", f"setfacl -m u:{carol_id}:rx /data/homes/alice/big && setfacl -m u:{carol_id}:rwx /data/homes/alice/big/d")
reader = subprocess.Popen(["docker", "run", "--rm", "--network", "host", "-v", f"{FILES}:/files", "qh-e2e-client", "smbclient", f"//{HOST}/users", "-p", str(SMBP), "-U", f"bob%{PW['bob']}", "-c",
                           "cd alice/big/d; " + "get f1 /files/big1; ls f12*; " * 45], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(3)
s, b = admin.api("POST", "/admin/reconcile")
check("reconcile during reads", s == 200, b)
out, _ = reader.communicate(timeout=120)
check("bob never loses access while permissions are rebuilt", "DENIED" not in out and "NT_STATUS" not in out, out[-400:])
ok_c, out = smb_ok("users", "carol", PW["carol"], "cd alice/big/d; ls f1")
check("rogue entry was removed meanwhile", not ok_c, out)
s, b = alice.share("homes/alice/big", "u:bob", "remove")

# ---------- account state holds on web, SMB and LDAPS ----------
def all_three(user):
    w = Web().login(user, PW[user])
    sm, _ = smb_ok("home", user, PW[user], "ls")
    rc, _ = ldap_bind(user, PW[user])
    return w, sm, rc == 0
check("dave works everywhere", all_three("dave") == (True, True, True), all_three("dave"))
s, b = admin.user("dave", disabled=True)
check("disable dave", s == 204, b)
check("disabled: web, SMB and LDAPS all refuse", all_three("dave") == (False, False, False), all_three("dave"))
s, b = admin.user("dave", disabled=False)
check("enabled again: works everywhere", all_three("dave") == (True, True, True), all_three("dave"))
s, b = admin.user("dave", expires=1577836800)
check("expired account is refused everywhere", s == 204 and all_three("dave") == (False, False, False), all_three("dave"))
s, b = admin.user("dave", expires=None)
check("clearing expiry restores access", s == 204 and all_three("dave") == (True, True, True), all_three("dave"))
s, b = admin.user("dave", mustChange=True)
d = Web(); logged = d.login("dave", PW["dave"])
s2, b2 = d.get("/fs", path="homes/dave")
s3, me = d.get("/me")
check("forced change: web only allows changing the password", logged and s2 == 403 and me["mustChange"], (s2, b2, me))
sm, out = smb_ok("home", "dave", PW["dave"], "ls")
check("forced change: SMB refuses until changed", not sm, out)
rc, out = ldap_bind("dave", PW["dave"])
check("forced change: LDAPS refuses until changed", rc != 0, out)
newpw = "Zq7-dave-changed-2"
s, b = d.api("POST", "/password", {"current": PW["dave"], "password": newpw})
PW["dave"] = newpw
check("dave changes password", s == 204, b)
check("after change: works everywhere", all_three("dave") == (True, True, True), all_three("dave"))

# lockout after failed sign-ins (LDAPS), unlock by admin
def policy(**change):
    _, p = admin.get("/admin/policy")
    return admin.api("PUT", "/admin/policy", {**p, **change})

s, b = policy(min_length=10, complexity=False, lockout_threshold=3, lockout_minutes=30, reconcile_minutes=1)
check("settings saved", s == 204, b)
rc, out = ldap_admin("-b", f"cn=default,ou=policies,{BASE}", "-s", "base", "pwdMaxFailure", "pwdLockout")
check("settings reach the LDAP password policy", "pwdMaxFailure: 3" in out and "pwdLockout: TRUE" in out, out)
for _ in range(4):
    ldap_bind("carol", "wrong-password-xyz")
rc, out = ldap_bind("carol", PW["carol"])
check("LDAPS refuses a locked account", rc != 0, out)
check("web refuses a locked account", not Web().login("carol", PW["carol"]))
def smb_refused():
    ok, out = smb_ok("home", "carol", PW["carol"], "ls")
    return not ok
check("LDAP lockout reaches SMB", eventually(smb_refused, 60))
def account(uid):
    return next(u for u in admin.get("/admin/directory")[1]["users"] if u["uid"] == uid)
check("directory shows Locked", account("carol")["locked"] and account("carol")["state"] == "locked", account("carol"))
s, b = admin.user("carol", unlock=True)
check("admin unlocks carol", s == 204, b)
rc, out = ldap_bind("carol", PW["carol"])
check("unlocked: LDAPS works", rc == 0, out)
check("unlocked: web works", Web().login("carol", PW["carol"]))
check("unlocked: SMB works", smb_ok("home", "carol", PW["carol"], "ls")[0])
# a lockout counted by Samba reaches LDAP and the web
for _ in range(5):
    smb("home", "dave", "wrong-password-xyz", "ls")
sm, out = smb_ok("home", "dave", PW["dave"], "ls")
check("SMB itself locks after failures", not sm, out)
def ldap_refused():
    return ldap_bind("dave", PW["dave"])[0] != 0
check("SMB lockout reaches LDAPS", eventually(ldap_refused, 60))
check("SMB lockout reaches the web", not Web().login("dave", PW["dave"]))
s, b = admin.user("dave", unlock=True)
check("unlock clears all three", Web().login("dave", PW["dave"]) and ldap_bind("dave", PW["dave"])[0] == 0 and smb_ok("home", "dave", PW["dave"], "ls")[0])

# ---------- directory features ----------
s, b = admin.user("bob", name="Bob Builder", mail="bob@example.org", phone="+1 555 0100", title="Engineer", department="R&D", office="HQ", description="test", manager="alice")
check("profile saved", s == 204, b)
rc, out = ldap_admin("-b", BASE, "(uid=bob)", "mail", "title", "manager", "departmentNumber")
check("profile attributes are in LDAP", "mail: bob@example.org" in out and "title: Engineer" in out and "manager: uid=alice" in out, out)
check("profile is returned", account("bob")["name"] == "Bob Builder" and account("bob")["manager"] == "alice", account("bob"))
s, b = admin.user("bob", ou=STAFF)
check("move user to another OU", s == 204, b)
rc, out = ldap_admin("-b", BASE, "(uid=bob)", "dn")
check("DN changed", f"uid=bob,{STAFF}" in out, out)
check("moved user still signs in", Web().login("bob", PW["bob"]) and ldap_bind("bob", PW["bob"], f"uid=bob,{STAFF}")[0] == 0)
s, b = admin.api("POST", "/admin/groups", {"name": "devs", "folder": True})
s, b = admin.api("PATCH", "/admin/groups/devs", {"description": "Developers"})
check("group description", s == 204, b)
s, b = admin.get("/admin/directory")
check("group description shown", any(g["name"] == "devs" and g["description"] == "Developers" for g in b["groups"]), b["groups"])
check("directory lists people and units", b["root"] == PEOPLE and any(o["dn"] == STAFF for o in b["ous"]), b["ous"])
s, b = admin.get("/admin/entry", dn=f"uid=alice,{OU}")
check("attribute editor hides secrets", s == 200 and "(hidden)" in str(b) and "{SSHA}" not in str(b), b)
s, b = admin.get("/admin/entry", dn="cn=config")
check("attribute editor stays inside the directory", s == 400, (s, b))
s, b = admin.get("/admin/directory.ldif")
check("LDIF export has users but no hashes", s == 200 and "dn: uid=alice" in b and not re.search(r"(?mi)^(userPassword|sambaNTPassword|sambaLMPassword)", b), b[:300])
s, b = admin.api("POST", "/admin/import", {"rows": "eve, Eve Example, eve@example.org\nbad name, x", "ou": STAFF, "mustChange": False})
check("CSV import creates users and reports failures", s == 200 and b["created"][0]["uid"] == "eve" and b["created"][0]["password"] and len(b["failed"]) == 1, b)
check("imported password works", Web().login("eve", b["created"][0]["password"]))
s, b = admin.get("/admin/users.csv")
check("users CSV export", s == 200 and "alice" in b and "eve@example.org" in b, b[:200])

# ---------- named SMB share ----------
def share_change(**change):
    base = {"comment": "Team projects", "enabled": True, "hidden": False, "readOnly": False, "hostsAllow": "", "maxConnections": 0}
    s, b = admin.api("PUT", "/admin/shares/projects", {**base, **change})
    time.sleep(6)
    return s

s, b = admin.api("POST", "/admin/shares", {"name": "projects", "comment": "Team projects"})
check("create SMB share", s == 201, b)
time.sleep(6)
ok, out = smb_ok("projects", "carol", PW["carol"], "ls")
check("no grant: carol cannot use the share", not ok, out)
s, b = admin.share("shares/projects", "u:carol", "modify")
check("grant carol modify on the share", s == 204, b)
ok, out = smb_ok("projects", "carol", PW["carol"], "put /files/a.txt hello.txt; mkdir sub; ls")
check("carol writes the named share over SMB", ok and "hello.txt" in out, out)
carol = Web()
carol.login("carol", PW["carol"])
s, names = carol.names("shares/projects")
check("carol sees it on the web too", s == 200 and "hello.txt" in names, (s, names))
share_change(hidden=True)
rc, out = cli("smbclient", "-L", HOST, "-p", str(SMBP), "-U", f"carol%{PW['carol']}")
check("hidden share is not listed", "projects" not in out, out)
ok, out = smb_ok("projects", "carol", PW["carol"], "ls")
check("hidden share is still reachable by name", ok, out)
share_change(readOnly=True)
ok, out = smb_ok("projects", "carol", PW["carol"], "put /files/a.txt blocked.txt")
check("read-only share refuses writes", not ok, out)
share_change(enabled=False)
ok, out = smb_ok("projects", "carol", PW["carol"], "ls")
check("disabled share is gone", not ok, out)

# expiring grants
s, b = alice.share("homes/alice/other", "u:bob", "read", days=1)
check("grant with end date", s == 204, b)
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/other; ls")
check("dated grant works now", ok, out)
rc, out = dx("api", "sed -i 's/\"expires\": [0-9][0-9]*/\"expires\": 1/' /state/shares.json && grep -c '\"expires\": 1' /state/shares.json")
def expired_gone():
    ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/other; ls")
    return not ok
check("expired grant is removed by the background sweep", eventually(expired_gone, 60))

# damaged access list is refused, not wiped
rc, out = dx("api", "cp /state/shares.json /state/shares.good && echo 'not json' > /state/shares.json")
s, b = alice.share("homes/alice/other", "u:bob", "read")
rc, still = dx("api", "cat /state/shares.json")
check("damaged access list is not overwritten", s == 500 and still.strip() == "not json", (s, still))
dx("api", "cp /state/shares.good /state/shares.json")

# ---------- audit, sessions, policy ----------
def events(**q):
    return admin.get("/admin/events", **q)[1]["events"]
e = events(action="login-failed")
check("failed sign-ins are audited with address", bool(e) and all(x["ip"] for x in e if x["source"] == "web"), e[:3])
check("policy change is audited", any("lockout_threshold" in x["detail"] for x in events(action="settings-change")))
check("permission changes are audited", any("homes/alice/proj" in x["detail"] for x in events(action="permission-change")))
s, b = admin.get("/admin/events.csv", action="user-")
check("audit CSV export", s == 200 and b.startswith("time_utc,source") and "user-create" in b, b[:200])
alice = Web()
alice.login("alice", PW["alice"])
s, b = admin.get("/admin/sessions")
mine = [x["id"] for x in b["web"] if x["uid"] == "alice"]
check("sessions page lists alice", bool(mine), b["web"])
for i in mine:
    s, b = admin.api("POST", "/admin/sessions", {"action": "revoke", "id": i})
check("revoke a web session", s == 204 and alice.get("/me")[0] == 401, s)
s, b = bob.get("/admin/policy")
check("non-admin cannot see policy", s in (401, 403), s)

s, b = policy(lockout_threshold=5, lockout_minutes=5, smb_audit="detailed", smb_min_protocol="SMB3_11", reconcile_minutes=30)
time.sleep(8)
rc, out = dx("samba", "testparm -s 2>/dev/null | grep -E 'min protocol|full_audit:success'")
check("SMB settings applied without restart", "min protocol = SMB3\n" in out and "fchmod" in out, out)
rc, out = smb("home", "alice", PW["alice"], "ls", "--option=client max protocol=SMB3_02")
check("minimum protocol enforced", rc != 0, out)
policy(smb_audit="basic", smb_min_protocol="SMB3_00")
s, b = policy(smb_hosts_allow="bad; value")
check("invalid setting is rejected", s == 400, (s, b))
policy(min_length=14, complexity=True)
s, b = add_user(admin, "frank", "abcdefghijklmnop")
check("password policy: complexity enforced", s == 400, (s, b))
s, b = add_user(admin, "frank", "Abcdefghij-klmn9")
check("password policy: strong password accepted", s == 201, b)
policy(min_length=10, complexity=False)

exec(open(__file__.replace("features.py", "permissions.py")).read())
finish()
