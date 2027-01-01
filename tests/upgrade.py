"""`seed` fills a stack through its API; `verify` checks the same data after the upgrade."""
import os, subprocess, sys, time
from common import *

PW = {"alice": "Zq7-alice-pass-1", "bob": "Zq7-bob-pass-1"}


def modern():
    for _ in range(90):
        try:
            status = Web().raw("GET", "/api/healthz")[0]
        except OSError:
            status = 0
        if status in (200, 404):
            return status == 200
        time.sleep(2)


if sys.argv[1] == "seed":
    check("before: the server is up", modern())
    admin = admin_session()
    admin.ok("PUT", "/admin/versions", {**admin.get("/admin/versions")[1]["config"], "minFreePercent": 1})
    for u in PW:
        check(f"before: create {u}", add_user(admin, u, PW[u])[0] == 201)
    check("before: group", admin.ok("POST", "/admin/groups", {"name": "devs", "folder": True}) and admin.ok("PUT", "/admin/groups/devs/members", {"add": ["bob"]}))
    s, b = admin.api("POST", "/admin/shares", {"name": "projects", "comment": "Team projects"})
    check("before: named share", 200 <= s < 300, b)
    check("before: share grant", admin.share("shares/projects", "g:devs", "modify")[0] == 204)
    time.sleep(6)
    ok, out = smb_ok("home", "alice", PW["alice"], "mkdir proj; put /files/a.txt proj/doc.txt")
    check("before: alice writes over SMB", ok, out)
    alice = Web()
    check("before: alice signs in", alice.login("alice", PW["alice"]))
    check("before: alice shares proj with bob", alice.share("homes/alice/proj", "u:bob", "read")[0] == 204)
    ok, out = smb_ok("projects", "bob", PW["bob"], "put /files/a.txt plan.txt")
    check("before: bob writes the named share", ok, out)
    check("before: a DNS record", admin.api("POST", "/admin/dns", {"name": "printer", "kind": "A", "value": "192.0.2.50"})[0] == 201)
    # Only 0.6.0 has these from the start.
    if eventually(lambda: any(g["name"] == "everyone-except-alice" for g in admin.get("/admin/directory")[1]["groups"]), 30):
        check("before: share with an automatic group", alice.share("homes/alice/proj", "g:everyone-except-alice", "read")[0] == 204)
        open(f"{STACK}/had-auto", "w").close()
    check("before: alice makes a link", alice.api("POST", "/links", {"path": "homes/alice/proj"})[0] == 200)
else:
    admin = admin_session()
    check("after: admin signs in with the same password", True)
    s, page, _ = Web().raw("GET", "/")
    check("after: the new web app is served without a manual restart", s == 200 and '<div id="root">' in page, page[:200])
    d = admin.get("/admin/directory")[1]
    check("after: users and group kept", {"alice", "bob"} <= {u["uid"] for u in d["users"]} and any(g["name"] == "devs" and "bob" in g["members"] for g in d["groups"]), d)
    shares = admin.get("/admin/shares")[1]
    check("after: named share kept", any(x["name"] == "projects" and x["path"] == "shares/projects" for x in shares["shares"]), shares["shares"])
    check("after: permissions kept", {("homes/alice/proj", "bob", "read"), ("shares/projects", "devs", "modify")} <= {(r["path"], r["name"], r["level"]) for r in shares["rules"]}, shares["rules"])
    time.sleep(5)
    alice, bob = Web(), Web()
    check("after: users sign in", alice.login("alice", PW["alice"]) and bob.login("bob", PW["bob"]))
    check("after: files kept", bob.download("homes/alice/proj/doc.txt") == (200, "alice data\n") and bob.download("shares/projects/plan.txt")[0] == 200)
    token = admin.get("/admin/links")[1][0]["url"][3:]
    check("after: the link still opens", Web().get(f"/public/{token}")[0] == 200)
    check("after: and takes no uploads", Web().raw("POST", f"/api/public/{token}/upload?name=x.txt", b"x")[0] == 404 and Web().get(f"/public/{token}/request")[0] == 404)
    ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/proj; get doc.txt /files/u.txt")
    check("after: SMB still follows the permissions", ok, out)
    ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/proj; put /files/a.txt no.txt")
    check("after: read access is still read-only", not ok, out)
    dig = lambda name: cli("dig", "@" + HOST, "-p", str(DNSP), "+short", name)[1].strip()
    check("after: the DNS record still resolves", eventually(lambda: dig(f"printer.{env['DOMAIN']}") == "192.0.2.50", 20))
    check("after: another domain can be added", admin.api("POST", "/admin/dns/zones", {"name": "new.test"})[0] == 201
          and admin.api("POST", "/admin/dns", {"zone": "new.test", "name": "@", "kind": "A", "value": "192.0.2.60"})[0] == 201
          and eventually(lambda: dig("new.test") == "192.0.2.60", 20))
    auto = lambda: {g["name"]: set(g["members"]) for g in admin.get("/admin/directory")[1]["groups"] if g.get("managed")}
    # From 0.6.0, which made one for everybody, only those in use stay.
    kept = {"everyone-except-alice"} if os.path.exists(f"{STACK}/had-auto") else set()
    check("after: unused automatic groups are gone and used ones stay", eventually(lambda: set(auto()) == kept, 60), auto())
    if not kept:
        check("after: one can be switched on", admin.api("PUT", "/admin/users/alice/except", {"on": True})[0] == 200 and auto().get("everyone-except-alice") == {"admin", "bob"}, auto())
    if kept:
        check("after: the kept one still gives access", ("homes/alice/proj", "everyone-except-alice", "read") in {(r["path"], r["name"], r["level"]) for r in admin.get("/admin/shares")[1]["rules"]})
    s, events = admin.get("/admin/events", action="user-create")
    check("after: audit history kept", events["total"] >= 2, events)
    st = admin.get("/admin/storage")[1]
    check("after: no limits until an administrator sets them", st["enforce"] and st["usersMayShare"] and all(f["limit"] == 0 for f in st["folders"]) and st["folders"], st)
    check("after: performance data is collected", eventually(lambda: admin.get("/admin/metrics")[1]["series"], 60))
    check("after: the object store is set up", eventually(lambda: admin.get("/admin/versions")[1]["store"]["status"] == "healthy", 90), admin.get("/admin/versions"))
    check("after: existing files get a first version", eventually(lambda: alice.get("/versions", path="homes/alice/proj/doc.txt")[1]["versions"], 90), alice.get("/versions", path="homes/alice/proj/doc.txt"))
    check("after: start a backup", admin.api("POST", "/admin/backups")[0] in (202, 409))
    done = eventually(lambda: (lambda b: b if not b["job"]["running"] and b["backups"] else None)(admin.get("/admin/backups")[1]), 120)
    check("after: the backup holds the existing data", bool(done) and done["backups"][0]["files"] >= 2 and done["backups"][0]["errors"] == 0, admin.get("/admin/backups"))
    name = f"probe.{env['DOMAIN']}"
    check("after: an app can be published", admin.api("POST", "/admin/apps", {"id": "probe", "name": "Probe", "upstream": "http://192.0.2.1:80", "protect": True, "everyone": True})[0] == 201)
    probe = lambda: cli("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/ca.crt", "--resolve", f"{name}:{WEB}:{HOST}", f"https://{name}:{WEB}/")[1]
    check("after: its route asks for sign-in", eventually(lambda: probe() == "302", 30), probe())
    check("after: existing files can be searched by their contents", eventually(lambda: any(r["path"] == "homes/alice/proj/doc.txt" for r in bob.api("POST", "/search", {"q": "alice data"})[1]["results"]), 90), bob.api("POST", "/search", {"q": "alice data"}))
    # The upgraded server must also survive a change of domain.
    new = "office.example.test"
    p = subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, "config", "set", f"DOMAIN={new}"], capture_output=True, text=True)
    check("after: the domain can be changed", p.returncode == 0, p.stdout + p.stderr)
    admin = admin_session()
    check("after the change: admin signs in", True)
    check("after the change: new names resolve", eventually(lambda: dig(f"printer.{new}") == "192.0.2.50" and dig(f"files.{new}") == env["LAN_IP"], 30))
    time.sleep(5)
    rc, out = ldap_bind("alice", PW["alice"])
    check("after the change: LDAP sign-in works", rc == 0, out)
    ok, out = smb_ok("users", "bob", PW["bob"], "cd alice/proj; get doc.txt /files/u2.txt")
    check("after the change: SMB reads", ok, out)
    bob = Web()
    check("after the change: web reads", bob.login("bob", PW["bob"]) and bob.download("homes/alice/proj/doc.txt") == (200, "alice data\n"))
finish()
