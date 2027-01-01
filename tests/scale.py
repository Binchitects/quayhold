"""Times the automatic groups with many accounts. Run by hand: N=300 sh tests/run.sh scale"""
import time, subprocess
from common import *
N, G = int(os.environ.get("N", 300)), 40
admin = admin_session()
def timed(label, f):
    t = time.time(); r = f(); print(f"TIME {label}: {time.time()-t:.2f}s", flush=True); return r
def people():
    return {u["uid"] for u in admin.get("/admin/directory")[1]["users"]}
def groups():
    return {g["name"]: set(g["members"]) for g in admin.get("/admin/directory")[1]["groups"]}
def consistent():
    u, g = people(), groups()
    bad = [n for n in u if g.get(f"everyone-except-{n}") != u - {n}]
    bad += [n for n in g if n != "everyone" and not n.startswith(("everyone-except-", "except-")) and g.get(f"everyone-except-{n}", u - g[n]) != u - g[n]]
    extra = [n for n in g if n.startswith("everyone-except-") and n[16:] not in u and n[16:] not in g]
    return not bad and not extra, (bad[:5], extra[:5])
for i in range(G):
    admin.ok("POST", "/admin/groups", {"name": f"team{i}"})
rows = "".join(f"user{i},User {i},,Zq7-pass-{i:05d}-x\n" for i in range(N))
s, b = timed(f"import {N} users", lambda: admin.api("POST", "/admin/import", {"rows": rows, "ou": f"ou=people,{env['LDAP_BASE_DN']}", "mustChange": False}))
check("imported", s == 200 and len(b["created"]) == N, (s, str(b)[:500]))
timed("switch on for every user and group", lambda: [admin.ok("PUT", f"/admin/users/{u}/except", {"on": True}) for u in people()]
      + [admin.ok("PUT", f"/admin/groups/team{i}/except", {"on": True}) for i in range(G)])
check("consistent after import", *consistent())
s, b = timed("add one user", lambda: add_user(admin, "zed", "Zq7-zed-pass-1"))
admin.ok("PUT", "/admin/users/zed/except", {"on": True})
check("consistent after add", *consistent())
timed("add to group", lambda: admin.ok("PUT", "/admin/groups/team1/members", {"add": ["zed", "user1"]}))
check("consistent after join", *consistent())
timed("new group", lambda: admin.ok("POST", "/admin/groups", {"name": "late"}))
admin.ok("PUT", "/admin/groups/late/except", {"on": True})
check("consistent after new group", *consistent())
timed("delete group", lambda: admin.ok("DELETE", "/admin/groups/late"))
check("consistent after group delete", *consistent())
timed("delete user", lambda: admin.ok("DELETE", "/admin/users/user7"))
check("consistent after user delete", *consistent())
u = Web()
check("sign in", timed("sign in", lambda: u.login("user1", "Zq7-pass-00001-x")))
timed("20 signed-in requests", lambda: [u.get("/me") for _ in range(20)])
timed("share dialog list", lambda: u.get("/principals"))
timed("directory page", lambda: admin.get("/admin/directory"))
ok, out = timed("SMB list", lambda: smb_ok("home", "user1", "Zq7-pass-00001-x", "ls"))
check("SMB works for a user in hundreds of groups", ok, out)
alice = u
ok, out = smb_ok("home", "user1", "Zq7-pass-00001-x", "mkdir d; put /files/a.txt d/doc.txt")
check("write", ok, out)
timed("share", lambda: check("share", u.share("homes/user1/d", "g:everyone-except-user2", "read")[0] == 204))
check("reader", eventually(lambda: smb_ok("users", "user3", "Zq7-pass-00003-x", "cd user1/d; get doc.txt /files/g.txt")[0], 30))
check("left out", not smb_ok("users", "user2", "Zq7-pass-00002-x", "cd user1/d; get doc.txt /files/g2.txt")[0])
finish()
