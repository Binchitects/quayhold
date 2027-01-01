"""Automatic "everyone except …" groups, checked on the web and over SMB."""
import subprocess, time
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob", "carol", "dave")}
admin = admin_session()
for u in ("alice", "bob", "carol"):
    check(f"create {u}", add_user(admin, u, PW[u])[0] == 201)
check("a group", admin.ok("POST", "/admin/groups", {"name": "devs"}))


def auto(users=(), groups=()):
    return admin.api("POST", "/admin/groups", {"name": "", "except": {"users": list(users), "groups": list(groups)}})


def members(name):
    g = [g for g in admin.get("/admin/directory")[1]["groups"] if g["name"] == name]
    return set(g[0]["members"]) if g else None


def web(u):
    w = Web()
    assert w.login(u, PW[u])
    return w


def reads(u, folder):
    """Whether the web and SMB both let the user read; anything else counts as a mismatch."""
    on_web = web(u).download(f"homes/alice/{folder}/doc.txt")[0] == 200
    on_smb = smb_ok("users", u, PW[u], f"cd alice/{folder}; get doc.txt /files/got.txt")[0]
    return on_web if on_web == on_smb else f"web {on_web}, SMB {on_smb}"


no_carol = "everyone-except-carol"
check("none is made unasked", not [g for g in admin.get("/admin/directory")[1]["groups"] if g["managed"]])


def box(kind, name, on=True):
    return admin.api("PUT", f"/admin/{kind}/{name}/except", {"on": on})


for u in ("admin", "alice", "bob", "carol"):
    check(f"switch on for {u}", box("users", u)[0] == 200)
for g in ("devs", "admins"):
    check(f"switch on for group {g}", box("groups", g)[0] == 200)
check("not for the group of everyone", box("groups", "everyone")[0] == 400)
check("not for someone unknown", box("users", "nobody-here")[0] == 400)
check("switch one off", box("users", "admin", False)[0] == 200 and members("everyone-except-admin") is None)
check("and on again", box("users", "admin")[0] == 200)
check("every user has one", all(members(f"everyone-except-{u}") == {"admin", "alice", "bob", "carol"} - {u} for u in ("admin", "alice", "bob", "carol")))
check("every switched-on group has one", members("everyone-except-devs") == {"admin", "alice", "bob", "carol"} and members("everyone-except-admins") == {"alice", "bob", "carol"})
check("but not the group of everyone", members("everyone-except-everyone") is None)
dn = f"ou=groups,{env['LDAP_BASE_DN']}"
rc, out = cli("sh", "-c", f"LDAPTLS_CACERT=/ca.crt ldapsearch -LLL -H ldaps://{HOST}:{LDAPSP} -D uid=alice,ou=people,{env['LDAP_BASE_DN']} -w {PW['alice']} -b {dn} '(cn={no_carol})' memberUid")
check("another program reads it over LDAP", rc == 0 and "memberUid: bob" in out and "memberUid: carol" not in out, out)
s, b = auto(users=["carol"])
check("asking for it gives the server's group", s == 200 and b["name"] == no_carol, b)
s, b = auto(users=["alice", "carol"])
check("leaving out two makes one on request", s == 201 and b["name"] == "except-alice-carol" and members(b["name"]) == {"admin", "bob"}, b)
no_devs = "everyone-except-devs"
check("it holds everyone while the group is empty", members(no_devs) == {"admin", "alice", "bob", "carol"}, members(no_devs))
check("leaving nobody out is refused", auto()[0] == 400)
check("an unknown user is refused", auto(users=["nobody-here"])[0] == 400)
check("leaving out everyone is refused", auto(groups=["everyone"])[0] == 400)
check("leaving out an automatic group is refused", auto(groups=[no_carol])[0] == 400)
alice = web("alice")
check("users cannot create groups", alice.api("POST", "/admin/groups", {"name": "", "except": {"users": ["bob"]}})[0] == 403)
p = [p for p in alice.get("/principals")[1] if p["name"] == no_carol]
check("users can pick it", p and p[0]["display"] == "Everyone except carol", p)

time.sleep(3)
ok, out = smb_ok("home", "alice", PW["alice"], "mkdir one; put /files/a.txt one/doc.txt; mkdir two; put /files/a.txt two/doc.txt")
check("alice writes", ok, out)
check("share with everyone except carol", alice.share("homes/alice/one", f"g:{no_carol}", "read")[0] == 204)
check("share with everyone except devs", alice.share("homes/alice/two", f"g:{no_devs}", "read")[0] == 204)
check("bob reads", reads("bob", "one") is True and reads("bob", "two") is True, (reads("bob", "one"), reads("bob", "two")))
check("carol is left out", reads("carol", "one") is False, reads("carol", "one"))

check("add a new user", add_user(admin, "dave", PW["dave"])[0] == 201)
check("the new user is in both", "dave" in members(no_carol) and "dave" in members(no_devs), (members(no_carol), members(no_devs)))
check("and reads with nothing else done", eventually(lambda: reads("dave", "one") is True, 20), reads("dave", "one"))
check("join the left-out group", admin.ok("PUT", "/admin/groups/devs/members", {"add": ["bob"]}))
check("membership follows at once", "bob" not in members(no_devs), members(no_devs))
check("access ends", eventually(lambda: reads("bob", "two") is False, 20), reads("bob", "two"))
check("leave it again", admin.ok("PUT", "/admin/groups/devs/members", {"remove": ["bob"]}))
check("access returns", eventually(lambda: reads("bob", "two") is True, 20), reads("bob", "two"))

s, b = admin.api("PUT", f"/admin/groups/{no_carol}/members", {"add": ["carol"]})
check("its members cannot be edited", s == 400 and "carol" not in members(no_carol), (s, b))
s, b = auto(users=["carol"], groups=["devs"])
both = b["name"]
check("one that leaves out a group and a person", s == 201, b)
s, b = admin.api("DELETE", "/admin/groups/devs")
check("the left-out group cannot be deleted", s == 400 and members("devs") is not None, (s, b))
check("delete that one first", admin.ok("DELETE", f"/admin/groups/{both}"))


def mix(include=(), users=(), groups=()):
    return admin.api("POST", "/admin/groups", {"name": "", "except": {"include": list(include), "users": list(users), "groups": list(groups)}})


check("a second group", admin.ok("POST", "/admin/groups", {"name": "ops"}))
check("fill both", admin.ok("PUT", "/admin/groups/devs/members", {"add": ["alice", "bob"]}) and admin.ok("PUT", "/admin/groups/ops/members", {"add": ["bob", "carol"]}))
s, b = mix(include=["devs", "ops"])
check("two groups together", s == 201 and b["name"] == "devs-ops" and members(b["name"]) == {"alice", "bob", "carol"}, b)
s, b = mix(include=["devs", "ops"], users=["alice", "bob"])
check("two groups except two people", s == 201 and members(b["name"]) == {"carol"}, b)
rest = b["name"]
check("it follows a membership change", admin.ok("PUT", "/admin/groups/ops/members", {"add": ["admin"]}) and members(rest) == {"admin", "carol"}, members(rest))
check("one group alone is refused", mix(include=["devs"])[0] == 400)
check("a group it is made from cannot be deleted", admin.api("DELETE", "/admin/groups/ops")[0] == 400)
for name in (rest, "devs-ops"):
    check(f"delete {name}", admin.ok("DELETE", f"/admin/groups/{name}"))
check("then it can", admin.ok("DELETE", "/admin/groups/ops") and admin.ok("PUT", "/admin/groups/devs/members", {"remove": ["alice", "bob"]}))

# An SMB session that was open before the group was first given access must not be refused.
time.sleep(3)
ok, out = smb_ok("home", "alice", PW["alice"], "mkdir span; put /files/a.txt span/doc.txt")
old = subprocess.Popen(["docker", "run", "--rm", "-i", "--network", "host", "qh-e2e-client", "smbclient", f"//{HOST}/users", "-p", str(SMBP),
                        "-U", f"bob%{PW['bob']}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
old.stdin.write("ls\n")
old.stdin.flush()
time.sleep(4)
s, b = auto(users=["alice", "admin"])
check("a group made while bob is connected", s == 201, b)
check("shared with it", alice.share("homes/alice/span", f"g:{b['name']}", "read")[0] == 204)
time.sleep(8)
heard = old.communicate("ls alice/span/*\nexit\n", timeout=30)[0]
check("the open session is renewed, not refused", "ACCESS_DENIED" not in heard and ("doc.txt" in heard or "DISCONNECTED" in heard or "NT_STATUS_USER_SESSION_DELETED" in heard or "NT_STATUS_NETWORK_NAME_DELETED" in heard), heard)
check("and a new one reads", smb_ok("users", "bob", PW["bob"], "cd alice/span; get doc.txt /files/span.txt")[0])
s, b = admin.api("DELETE", f"/admin/groups/{no_devs}")
check("the server's groups cannot be deleted by hand", s == 400 and members(no_devs) is not None, (s, b))
check("the prefix is reserved", admin.api("POST", "/admin/groups", {"name": "everyone-except-zed"})[0] == 400)
check("a group cannot take a user's name", admin.api("POST", "/admin/groups", {"name": "bob"})[0] == 400)
check("a user cannot take a group's name", add_user(admin, "devs", PW["dave"])[0] == 400)
check("delete the group", admin.ok("DELETE", "/admin/groups/devs"))
check("its automatic group and that access go with it", members(no_devs) is None and eventually(lambda: reads("bob", "two") is False, 20)
      and not any(r["name"] == no_devs for r in admin.get("/admin/shares")[1]["rules"]))
check("delete the left-out user", admin.ok("DELETE", "/admin/users/carol"))
check("their automatic group goes too", members(no_carol) is None)
check("and a new account of that name starts without one", add_user(admin, "carol", PW["carol"])[0] == 201 and members(no_carol) is None)
long = "l" * 32
check("the longest name works too", add_user(admin, long, PW["dave"])[0] == 201 and box("users", long)[0] == 200 and long not in members(f"everyone-except-{long}"))
alice = web("alice")
check("share with the long one", alice.share("homes/alice/one", f"g:everyone-except-{long}", "read")[0] == 204)
check("and its members read over SMB", eventually(lambda: reads("dave", "one") is True, 20), reads("dave", "one"))
finish()
