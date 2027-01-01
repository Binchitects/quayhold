"""Automatic "everyone except …" groups, checked on the web and over SMB."""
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


s, b = auto(users=["carol"])
check("everyone except a user", s == 201 and b["name"] == "everyone-except-carol", b)
no_carol = b["name"]
check("it holds the others", members(no_carol) == {"admin", "alice", "bob"}, members(no_carol))
s, b = auto(users=["carol"])
check("asking again gives the same group", s == 200 and b["name"] == no_carol, b)
s, b = auto(groups=["devs"])
check("everyone except a group", s == 201, b)
no_devs = b["name"]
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
s, b = admin.api("DELETE", "/admin/groups/devs")
check("the left-out group cannot be deleted", s == 400 and members("devs") is not None, (s, b))
check("delete the automatic group", admin.ok("DELETE", f"/admin/groups/{no_devs}"))
check("its access goes with it", eventually(lambda: reads("bob", "two") is False, 20) and not any(r["name"] == no_devs for r in admin.get("/admin/shares")[1]["rules"]))
check("then the group can be deleted", admin.ok("DELETE", "/admin/groups/devs"))
check("delete the left-out user", admin.ok("DELETE", "/admin/users/carol"))
check("a new account with that name is not left out", add_user(admin, "carol", PW["carol"])[0] == 201 and "carol" in members(no_carol), members(no_carol))
finish()
