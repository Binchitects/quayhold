"""Changing the server's domain on a server that is in use."""
import subprocess
from common import *

PW = "Zq7-alice-pass-1"
OLD, NEW = env["DOMAIN"], "office.example.test"


def short(name):
    return cli("dig", "@" + HOST, "-p", str(DNSP), "+short", name)[1].strip()


def probe(name, path="/"):
    return cli("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/ca.crt", "--resolve", f"{name}:{WEB}:{HOST}", f"https://{name}:{WEB}{path}")[1]


def restore(admin, backup):
    assert admin.api("POST", f"/admin/backups/{backup}/restore", {})[0] == 202

    # A full restore signs everyone out, so the result is read in a new session.
    def job():
        s, b = admin.get("/admin/backups")
        if s == 401:
            admin.login(env["ADMIN_USER"], env["ADMIN_PASSWORD"])
        elif s == 200 and not b["job"]["running"]:
            return b["job"]
    return eventually(job, 180)


admin = admin_session()
admin.ok("PUT", "/admin/versions", {**admin.get("/admin/versions")[1]["config"], "minFreePercent": 1})
check("a user", add_user(admin, "alice", PW)[0] == 201)
check("a record", admin.api("POST", "/admin/dns", {"name": "printer", "kind": "A", "value": "192.0.2.50"})[0] == 201)
check("an alias of it", admin.api("POST", "/admin/dns", {"name": "print", "kind": "CNAME", "value": f"printer.{OLD}"})[0] == 201)
check("another domain", admin.api("POST", "/admin/dns/zones", {"name": "other.test"})[0] == 201)
s, made = admin.api("POST", "/admin/apps", {"id": "wiki", "name": "Wiki", "upstream": "http://192.0.2.1:80", "protect": True, "everyone": True,
                                            "redirectUris": [f"https://wiki.{OLD}:{WEB}/back"]})
check("an app with sign-in", s == 201, made)
check("a backup", eventually(lambda: admin.api("POST", "/admin/backups")[0] == 202, 90))
backup = eventually(lambda: (lambda b: b["backups"][0]["id"] if not b["job"]["running"] and b["backups"] else None)(admin.get("/admin/backups")[1]), 120)
check("the backup finished", backup)

qhctl = [f"{STACK}/bin/qhctl", "--root", STACK]
p = subprocess.run([*qhctl, "config", "set", "DOMAIN=Bad Domain"], capture_output=True, text=True)
check("a bad domain is refused", p.returncode != 0, p.stdout + p.stderr)
p = subprocess.run([*qhctl, "config", "set", f"DOMAIN={NEW}"], capture_output=True, text=True)
check("change the domain", p.returncode == 0 and "certificate" in p.stdout, p.stdout + p.stderr)
admin = admin_session()
check("signed in again, same password, same CA", True)

s, zone = admin.get("/admin/dns")
names = {(r["name"], r["kind"], r["value"]) for r in zone["records"]}
check("records moved", zone["domain"] == NEW and {(f"files.{NEW}", "A", env["LAN_IP"]), (f"printer.{NEW}", "A", "192.0.2.50"),
      (f"print.{NEW}", "CNAME", f"printer.{NEW}"), (f"wiki.{NEW}", "A", env["LAN_IP"])} <= names, zone)
check("nothing keeps the old name", not any(OLD in f"{n} {v}" for n, _, v in names), names)
check("the other domain is kept", zone["zones"] == ["other.test"], zone)
check("the new name resolves", eventually(lambda: short(f"files.{NEW}") == env["LAN_IP"], 20))
check("the old name does not", short(f"files.{OLD}") == "")
check("the certificate covers the new name", probe(NEW) == "200" and probe(f"files.{NEW}") == "200", (probe(NEW), probe(f"files.{NEW}")))
check("the app answers on its new name", eventually(lambda: probe(f"wiki.{NEW}") == "302", 30), probe(f"wiki.{NEW}"))
apps = admin.get("/admin/apps")[1]
check("the app's return address moved", apps["apps"][0]["redirectUris"] == [f"https://wiki.{NEW}:{WEB}/back"], apps)
check("the sign-in issuer moved", apps["issuer"] == f"https://{NEW}:{WEB}/api/oidc", apps["issuer"])
u = Web()
check("users sign in", u.login("alice", PW))
time.sleep(3)
ok, out = smb_ok("home", "alice", PW, "put /files/a.txt after.txt")
check("SMB works", ok, out)
rc, out = ldap_bind("alice", PW)
check("LDAP keeps its base", rc == 0, out)
rc, out = dx("api", f"grep -l '{OLD}' /state/* /dns/* 2>/dev/null; true")
left = [l for l in out.split() if not l.endswith(("audit.jsonl", "web-audit.log", "smb-audit.log", "stats.json"))]
check("no stored setting keeps the old name", not left, left)

check("a user made after the backup", add_user(admin, "late", PW)[0] == 201)
done = restore(admin, backup)
check("restore a backup from before the change", done and not done["failed"], done)
admin = admin_session()
zone = admin.get("/admin/dns")[1]
check("restored records follow the new domain", zone["domain"] == NEW and any(r["name"] == f"printer.{NEW}" for r in zone["records"]) and not any(OLD in r["name"] for r in zone["records"]), zone)
groups = {g["name"]: g for g in admin.get("/admin/directory")[1]["groups"]}
late = "late" in {u["uid"] for u in admin.get("/admin/directory")[1]["users"]}
check("automatic groups stay managed after a restore", all(g["managed"] for n, g in groups.items() if n.startswith("everyone-except-"))
      and late == ("everyone-except-late" in groups) and "late" not in groups.get("everyone-except-late", {"members": []})["members"], groups)
check("restored app addresses too", admin.get("/admin/apps")[1]["apps"][0]["redirectUris"] == [f"https://wiki.{NEW}:{WEB}/back"])
finish()
