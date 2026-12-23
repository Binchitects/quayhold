"""Sharing single files with people, and links that work without signing in."""
import time, urllib.parse
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob")}
admin = admin_session()
for u in PW:
    check(f"create {u}", add_user(admin, u, PW[u])[0] == 201)
time.sleep(3)
alice, bob, anon = Web(), Web(), Web()
check("users sign in", alice.login("alice", PW["alice"]) and bob.login("bob", PW["bob"]))
H = "homes/alice"
ok, out = smb_ok("home", "alice", PW["alice"], "put /files/a.txt doc.txt; put /files/a.txt secret.txt; mkdir pack; cd pack; put /files/a.txt one.txt; mkdir deep; put /files/a.txt deep/two.txt")
check("alice writes files", ok, out)
TEXT = "alice data\n"
open(f"{FILES}/new.txt", "w").write("second version\n")


def reads(path):
    s, d = bob.download(path)
    return s == 200 and d


# ---------- one file for one person ----------
s, b = alice.share(f"{H}/doc.txt", "u:bob", "read")
check("share one file", s == 204, b)
check("full control is for folders", alice.share(f"{H}/doc.txt", "u:bob", "full")[0] == 400)
check("bob reads it on the web", reads(f"{H}/doc.txt") == TEXT, bob.download(f"{H}/doc.txt"))
check("bob cannot read its neighbour", not reads(f"{H}/secret.txt"))
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice; get doc.txt /files/got.txt")
check("bob reads it on the network drive", ok, out)
check("bob cannot read the neighbour there", not smb_ok("users", "bob", PW["bob"], "cd alice; get secret.txt /files/got.txt")[0])
check("bob cannot change it", not smb_ok("users", "bob", PW["bob"], "cd alice; put /files/new.txt doc.txt")[0] and reads(f"{H}/doc.txt") == TEXT)
items = bob.get("/shared")[1]
check("listed as a shared file", any(i["path"] == f"{H}/doc.txt" and i["dir"] is False for i in items), items)
s, b = alice.share(f"{H}/doc.txt", "u:bob", "modify")
check("allow changes", s == 204, b)
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice; put /files/new.txt doc.txt")
check("bob changes the contents", ok and reads(f"{H}/doc.txt") == "second version\n", out)

# Editors save by moving the old file aside and writing a new one.
ok, out = smb_ok("home", "alice", PW["alice"], "rename doc.txt doc.tmp; put /files/a.txt doc.txt; del doc.tmp")
check("alice saves like an editor does", ok, out)
check("the share stays with the file name", eventually(lambda: reads(f"{H}/doc.txt") == TEXT, 45), (bob.download(f"{H}/doc.txt"), admin.get("/admin/shares")[1]["rules"]))

check("alice deletes it on the web", alice.ok("POST", "/fs/delete", {"paths": [f"{H}/doc.txt"]}))
alice.upload(H, "doc.txt", b"unrelated")
time.sleep(8)
check("a new file of that name is private (web delete)", not reads(f"{H}/doc.txt"), bob.download(f"{H}/doc.txt"))
alice.share(f"{H}/doc.txt", "u:bob", "read")
smb("home", "alice", PW["alice"], "del doc.txt")
time.sleep(12)
alice.upload(H, "doc.txt", b"unrelated again")
time.sleep(8)
check("a new file of that name is private (network delete)", not reads(f"{H}/doc.txt"), bob.download(f"{H}/doc.txt"))


# ---------- links ----------
def make(who, path, **extra):
    return who.api("POST", "/links", {"path": path, **extra})


def see(url, sub=""):
    return anon.api("GET", "/public/" + url[3:], path=sub)


def fetch(url, sub=""):
    s, d, r = anon.raw("GET", f"/api/public/{url[3:]}/download?" + urllib.parse.urlencode({"path": sub}))
    return s, d, r


s, secret = make(alice, f"{H}/secret.txt")
check("link to a file", s == 200 and secret["url"].startswith("/s/") and secret["expires"], secret)
s, d, r = fetch(secret["url"])
check("downloads without signing in", (s, d) == (200, TEXT) and "attachment" in r.getheader("Content-Disposition", ""), (s, d))
check("a file link opens nothing else", fetch(secret["url"], "../doc.txt")[0] == 404)
check("the page itself is served", "<div id=\"root\">" in anon.raw("GET", secret["url"])[1])
check("unknown link", see("/s/" + "0" * 32)[0] == 404)
s, pack = make(alice, f"{H}/pack", days=3)
check("link to a folder", s == 200, pack)
s, v = see(pack["url"])
check("folder listing", s == 200 and [e["name"] for e in v["entries"]] == ["deep", "one.txt"], v)
check("download from a subfolder", fetch(pack["url"], "deep/two.txt")[:2] == (200, TEXT))
for bad in ("..", "../secret.txt", "deep/../../secret.txt", "/etc/passwd"):
    check(f"cannot leave the folder with {bad}", see(pack["url"], bad)[0] == 404 and fetch(pack["url"], bad)[0] == 404)
dx("samba", "ln -s ../secret.txt /data/homes/alice/pack/sneaky")
check("a planted symbolic link is not followed", fetch(pack["url"], "sneaky")[0] == 404 and "sneaky" not in str(see(pack["url"])[1]))
check("a reader cannot publish someone else's folder", alice.share(f"{H}/pack", "u:bob", "read")[0] == 204 and make(bob, f"{H}/pack")[0] == 403 and make(bob, f"{H}/pack/one.txt")[0] == 403)
check("nor delete the owner's link", bob.api("DELETE", f"/links/{pack['id']}")[0] == 404)
check("links are private to administrators", anon.get("/admin/links")[0] == 401 and bob.get("/admin/links")[0] == 403)
check("administrator sees every link", {l["path"] for l in admin.get("/admin/links")[1]} == {f"{H}/secret.txt", f"{H}/pack"})

ok, out = smb_ok("home", "alice", PW["alice"], "rename pack parcel")
check("rename the folder over SMB", ok, out)
check("the link follows", eventually(lambda: see(pack["url"])[0] == 200 and any(l["path"] == f"{H}/parcel" for l in admin.get("/admin/links")[1]), 40), admin.get("/admin/links")[1])


def rules(**change):
    d = admin.get("/admin/storage")[1]
    keys = ("enforce", "defaultUser", "defaultGroup", "usersMayShare", "maxSharesPerUser", "publicLinks", "linkMaxDays")
    return admin.api("PUT", "/admin/storage", {k: d[k] for k in keys} | change)


check("links off", rules(publicLinks=False)[0] == 204)
check("existing links stop", see(pack["url"])[0] == 404 and fetch(secret["url"])[0] == 404)
check("no new links", make(alice, f"{H}/secret.txt")[0] == 400)
check("links on", rules(publicLinks=True, linkMaxDays=5)[0] == 204 and see(pack["url"])[0] == 200)
check("longest lifetime is enforced", make(alice, f"{H}/secret.txt", days=30)[0] == 400)
check("sharing off stops users' links", rules(usersMayShare=False)[0] == 204 and see(pack["url"])[0] == 404)
check("sharing on", rules(usersMayShare=True, maxSharesPerUser=2)[0] == 204)
s, b = make(alice, f"{H}/doc.txt")
check("links count toward the sharing limit", s == 400 and "at most 2" in str(b), b)
rules(maxSharesPerUser=0)
check("disable alice", admin.user("alice", disabled=True)[0] == 204)
check("a disabled account's links stop", see(pack["url"])[0] == 404 and fetch(secret["url"])[0] == 404)
admin.user("alice", disabled=False)
check("and return when it is enabled", see(pack["url"])[0] == 200)
alice.login("alice", PW["alice"])
check("delete a link", alice.api("DELETE", f"/links/{secret['id']}")[0] == 204 and fetch(secret["url"])[0] == 404)
s, ev = admin.get("/admin/events", action="link-download")
check("downloads are audited", ev["total"] >= 2, ev)
check("the audit log holds no link address", pack["url"][3:] not in str(admin.get("/admin/events")[1]))
check("deleting the folder ends its link", alice.ok("POST", "/fs/delete", {"paths": [f"{H}/parcel"]}) and see(pack["url"])[0] == 404 and not admin.get("/admin/links")[1])

# ---------- everyone with an account ----------
alice.upload(H, "all.txt", b"for everyone\n")
s, b = alice.share(f"{H}/all.txt", "g:everyone", "read")
check("share with everyone who has an account", s == 204, b)
check("add someone afterwards", add_user(admin, "erin", "Zq7-erin-pass-1")[0] == 201)
time.sleep(5)
erin = Web()
check("they read it on the web", erin.login("erin", "Zq7-erin-pass-1") and erin.download(f"{H}/all.txt") == (200, "for everyone\n"), erin.download(f"{H}/all.txt"))
ok, out = smb_ok("users", "erin", "Zq7-erin-pass-1", "cd alice; get all.txt /files/all.txt")
check("and on the network drive", eventually(lambda: smb_ok("users", "erin", "Zq7-erin-pass-1", "cd alice; get all.txt /files/all.txt")[0], 30), out)
check("nobody without an account", anon.get("/fs/download", path=f"{H}/all.txt")[0] == 401)
# ---------- a link with a password ----------
alice.upload(H, "locked.txt", b"behind a password\n")
admin.ok("PUT", "/admin/policy", {**admin.get("/admin/policy")[1], "public_links": True, "users_may_share": True})
check("too short a password is refused", make(alice, f"{H}/locked.txt", password="abc")[0] == 400)
s, locked = make(alice, f"{H}/locked.txt", password="open-sesame")
check("a link can have a password", s == 200 and locked["protected"], (s, locked))
token = locked["url"][3:]
holder_ = Web()
check("without it nothing is shown", holder_.get(f"/public/{token}")[0] == 401)
check("or downloaded", holder_.raw("GET", f"/api/public/{token}/download")[0] == 401)
check("a wrong password is refused", holder_.api("POST", f"/public/{token}/unlock", {"password": "open-barley"})[0] == 403)
check("the right one opens it", holder_.api("POST", f"/public/{token}/unlock", {"password": "open-sesame"})[0] == 204)
check("and the file comes down", holder_.raw("GET", f"/api/public/{token}/download")[1] == "behind a password\n")
check("only for whoever gave it", Web().get(f"/public/{token}")[0] == 401)
results = [Web().api("POST", f"/public/{token}/unlock", {"password": "guess-again"})[0] for _ in range(11)]
check("guessing is stopped", results[-1] == 429, results)
check("the password is stored only as a hash", "open-sesame" not in dx("api", "cat /state/links.json")[1])
finish()
