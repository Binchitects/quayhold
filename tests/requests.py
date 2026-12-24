"""Upload requests, which take files from people without an account, and notifications."""
import json, socket, subprocess, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob", "carol")}
admin = admin_session()
for u in PW:
    check(f"create {u}", add_user(admin, u, PW[u])[0] == 201)
check("create a team with a folder", admin.ok("POST", "/admin/groups", {"name": "devs", "folder": True}) and admin.ok("PUT", "/admin/groups/devs/members", {"add": ["carol"]}))
# The throwaway stack must not depend on how full this machine's disk is.
config = admin.get("/admin/versions")[1]["config"]
check("lower the free space minimum", admin.ok("PUT", "/admin/versions", {**config, "minFreePercent": 1}))
time.sleep(3)
alice, bob, carol, anon = Web(), Web(), Web(), Web()
check("users sign in", all(w.login(u, PW[u]) for w, u in ((alice, "alice"), (bob, "bob"), (carol, "carol"))))
H = "homes/alice"
ok, out = smb_ok("home", "alice", PW["alice"], "mkdir inbox; put /files/a.txt inbox/kept.txt; mkdir team")
check("alice makes folders", ok, out)
INBOX = f"{H}/inbox"


def request(who, path=INBOX, password="", days=None, **rules):
    upload = {"title": "Signed forms", "maxFileMb": 1, "maxFiles": 10, "maxTotalMb": 4, **rules}
    s, b = who.api("POST", "/links", {"path": path, "password": password, "days": days, "upload": upload})
    return s, b, (b["url"][3:] if s == 200 else "")


def send(who, token, name, data=b"sent by a stranger\n"):
    s, body, _ = who.raw("POST", f"/api/public/{token}/upload?" + urllib.parse.urlencode({"name": name}), data)
    return s, body


def listing():
    return sorted(alice.names(INBOX)[1])


def notices(who):
    return who.get("/notices")[1]


def hears(who, part, secs=60):
    return eventually(lambda: any(part in n["text"] for n in notices(who)["items"]), secs)


# ---------- who may ask ----------
check("someone else cannot ask for files into a folder", request(bob)[0] == 403)
check("a file cannot take uploads", request(alice, f"{INBOX}/kept.txt")[0] == 400)
check("limits are checked", request(alice, maxFiles=0)[0] == 400 and request(alice, maxTotalMb=0)[0] == 400)
s, made, token = request(alice)
check("alice asks for files", s == 200 and made["url"].startswith("/u/"), made)
check("a request always ends", made["expires"] is not None, made)
check("it does not count as a read link: listing", anon.get(f"/public/{token}")[0] == 404)
check("nor download", anon.raw("GET", f"/api/public/{token}/download?path=kept.txt")[0] == 404)
s, info = anon.get(f"/public/{token}/request")
check("the holder is told the title and nothing about the folder", s == 200 and info["title"] == "Signed forms" and "inbox" not in json.dumps(info) and "kept" not in json.dumps(info), info)
check("the page itself is served", '<div id="root">' in anon.raw("GET", made["url"])[1])
s, read = alice.api("POST", "/links", {"path": INBOX})
check("a read link takes no uploads", send(anon, read["url"][3:], "x.txt")[0] == 404 and anon.get(f"/public/{read['url'][3:]}/request")[0] == 404)
alice.api("DELETE", f"/links/{read['id']}")

# ---------- sending ----------
s, body = send(anon, token, "form.txt", b"first\n")
check("a stranger sends a file", s == 204 and body == "", (s, body))
check("alice has it", alice.download(f"{INBOX}/form.txt") == (200, "first\n"))
ok, out = smb_ok("home", "alice", PW["alice"], "cd inbox; get form.txt /files/got.txt; put /files/a.txt form2.txt; del form2.txt")
check("and on the network drive, as her own", ok, out)
check("it belongs to her", dx("api", f"stat -c %u /data/{INBOX}/form.txt")[1] == dx("api", f"stat -c %u /data/{INBOX}/kept.txt")[1])
s, body = send(anon, token, "kept.txt", b"overwrite attempt\n")
check("an existing name is accepted", s == 204 and body == "", (s, body))
check("and the file that was there is untouched", alice.download(f"{INBOX}/kept.txt")[1] == "alice data\n")
check("the new one sits beside it", alice.download(f"{INBOX}/kept (2).txt") == (200, "overwrite attempt\n"), listing())
for bad in ("../up.txt", "a/b.txt", ".hidden", "desktop.ini", "x.lnk", "..", ""):
    check(f"refused name {bad!r}", send(anon, token, bad)[0] == 400, listing())
check("a file over the size limit is refused", send(anon, token, "huge.bin", b"x" * ((1 << 20) + 1))[0] == 413)
check("nothing is left of refused files", listing() == ["form.txt", "kept (2).txt", "kept.txt"], listing())

# An upload that stops half way leaves nothing and gives its place back.
before = anon.get(f"/public/{token}/request")[1]
sock = ctx.wrap_socket(socket.create_connection((HOST, WEB)), server_hostname=HOST)
sock.sendall(f"POST /api/public/{token}/upload?name=half.bin HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1000000\r\n\r\n".encode() + b"x" * 300000)
time.sleep(3)
sock.close()
check("an interrupted upload leaves no file", eventually(lambda: listing() == ["form.txt", "kept (2).txt", "kept.txt"] and dx("api", f"ls -A /data/{INBOX}")[1].count(".part") == 0, 30), dx("api", f"ls -A /data/{INBOX}"))
check("and its room is free again", eventually(lambda: anon.get(f"/public/{token}/request")[1] == before, 30), (before, anon.get(f"/public/{token}/request")[1]))

# ---------- the limits hold when uploads run at once ----------
_, _, few = request(alice, maxFiles=3)
with ThreadPoolExecutor(8) as pool:
    codes = sorted(pool.map(lambda i: send(Web(), few, f"many{i}.txt")[0], range(8)))
check("only as many as allowed get through", codes.count(204) == 3 and codes.count(507) == 5 and sum(n.startswith("many") for n in listing()) == 3, (codes, listing()))
_, _, small = request(alice, maxTotalMb=1)
check("the total size is limited", send(anon, small, "a.bin", b"x" * 700000)[0] == 204 and send(anon, small, "b.bin", b"x" * 700000)[0] == 507)

admin.ok("PUT", "/admin/versions", {**config, "minFreePercent": 90})
check("nothing is taken while the disk is short of space", send(anon, token, "full.txt")[0] == 507 and "full.txt" not in listing())
admin.ok("PUT", "/admin/versions", {**config, "minFreePercent": 1})

# ---------- a storage limit is not explained to strangers ----------
check("limit the folder", admin.ok("PUT", "/admin/storage/folder", {"path": H, "limit": {"limit": 3 << 20, "warn": 0}}))
time.sleep(3)
_, _, big = request(alice, maxFileMb=10, maxTotalMb=40)
s, body = send(anon, big, "over.bin", b"x" * (4 << 20))
check("the folder's limit applies", s == 507 and "alice" not in body and "homes" not in body, (s, body))
admin.ok("PUT", "/admin/storage/folder", {"path": H, "limit": None})

# ---------- password, ending, revoking ----------
_, _, locked = request(alice, password="open-sesame")
holder_ = Web()
check("a password is asked for", holder_.get(f"/public/{locked}/request")[0] == 401 and send(holder_, locked, "no.txt")[0] == 401)
check("the right one opens it", holder_.api("POST", f"/public/{locked}/unlock", {"password": "open-sesame"})[0] == 204 and send(holder_, locked, "yes.txt")[0] == 204)
s, made3, gone = request(alice)
check("alice deletes a request", alice.ok("DELETE", f"/links/{made3['id']}") and send(anon, gone, "late.txt")[0] == 404)
_, _, team = request(admin, "groups/devs")
check("an administrator asks for files into a group folder", send(anon, team, "team.txt")[0] == 204 and carol.download("groups/devs/team.txt") == (200, "sent by a stranger\n"))
admin.user("alice", disabled=True)
check("a disabled maker's request stops", send(anon, token, "after.txt")[0] == 404)
admin.user("alice", disabled=False)
check("and works again", eventually(lambda: send(anon, token, "after.txt")[0] == 204, 30))
alice = Web()
alice.login("alice", PW["alice"])
check("kept in its own file", "upload" not in dx("api", "cat /state/links.json")[1] and '"upload"' in dx("api", "cat /state/requests.json")[1])
events = admin.get("/admin/events", action="upload-request-file")[1]
check("uploads are audited", events["total"] >= 5, events)

# ---------- notifications ----------
check("alice hears that files arrived", hears(alice, "received for “Signed forms”"), notices(alice))
mine = [n for n in notices(alice)["items"] if "received" in n["text"]]
keys = [n["key"] for n in mine]
check("many arrivals are one line per request", len(keys) == len(set(keys)) and any(n["text"].startswith("3 files received") for n in mine), mine)
check("nobody else sees them", notices(bob)["items"] == [] and anon.get("/notices")[0] == 401)
check("marking read needs the token", bob.api("POST", "/notices/read", None, "wrong")[0] == 403)
alice.api("POST", "/notices/read")
check("read", notices(alice)["unread"] == 0 and notices(alice)["items"])
alice.api("DELETE", "/notices")
check("cleared", notices(alice)["items"] == [])
check("alice shares with bob", alice.share(f"{H}/team", "u:bob", "read")[0] == 204)
check("bob is told", hears(bob, "alice shared “team” with you", 10), notices(bob))
alice.share(f"{H}/team", "u:bob", "modify")
check("changing the level does not tell him again", sum("shared" in n["text"] for n in notices(bob)["items"]) == 1, notices(bob))
alice.share(f"{H}/inbox/kept.txt", "g:devs", "read")
check("members of a group are told", hears(carol, "alice shared “kept.txt” with you", 10), notices(carol))

check("alice denies bob one folder", alice.ok("POST", "/fs/mkdir", {"path": H, "name": "secretplans"}) and alice.share(f"{H}/secretplans", "u:bob", "none")[0] == 204)
check("and gives it to a group he is in", admin.ok("PUT", "/admin/groups/devs/members", {"add": ["bob"]}) and alice.share(f"{H}/secretplans", "g:devs", "read")[0] == 204)
check("the others in the group hear of it", hears(carol, "“secretplans”", 10), notices(carol))
check("he is not told its name", "secretplans" not in json.dumps(notices(bob)), notices(bob))

# ---------- storage ----------
check("warn about a folder inside a home", admin.ok("PUT", "/admin/storage/folder", {"path": INBOX, "limit": {"limit": 50 << 20, "warn": 1}}))
check("its owner hears", hears(alice, "“homes/alice/inbox” is nearly full"), notices(alice))
admin.ok("PUT", "/admin/storage/folder", {"path": INBOX, "limit": None})

# ---------- watching a folder ----------
check("an administrator cannot watch what only the console opens to them", admin.api("PUT", "/watch", {"path": f"{H}/team", "on": True})[0] == 403)
check("a folder that cannot be opened cannot be watched", bob.api("PUT", "/watch", {"path": f"{H}/secretplans", "on": True})[0] >= 400)
# inbox is open to bob only as the way to the one file his group was given.
check("bob watches a folder that holds one file of his", bob.api("PUT", "/watch", {"path": INBOX, "on": True})[0] == 204)
bob.api("DELETE", "/notices")
time.sleep(14)
alice.upload(INBOX, "unseen.txt", b"not for bob\n")
time.sleep(25)
check("files he cannot open are not counted", notices(bob)["items"] == [], notices(bob))
alice.upload(INBOX, "kept.txt", b"alice data, changed\n")
check("a change to his file is", hears(bob, "1 changed"), notices(bob))
bob.api("PUT", "/watch", {"path": INBOX, "on": False})
check("bob watches the shared folder", bob.api("PUT", "/watch", {"path": f"{H}/team", "on": True})[0] == 204 and notices(bob)["watches"] == [f"{H}/team"])
time.sleep(14)
ok, out = smb_ok("home", "alice", PW["alice"], "put /files/a.txt team/plan.txt")
check("alice adds a file over the network", ok, out)
check("bob hears of it", hears(bob, "1 added"), notices(bob))
check("no file names are in it", not any("plan.txt" in n["text"] for n in notices(bob)["items"]))
alice.share(f"{H}/team", "u:bob", "remove")
alice.api("DELETE", "/notices")
bob.api("DELETE", "/notices")
alice.upload(f"{H}/team", "private.txt", b"not for bob\n")
time.sleep(25)
check("after access ends nothing more is heard", notices(bob)["items"] == [], notices(bob))
check("stop watching", bob.api("PUT", "/watch", {"path": f"{H}/team", "on": False})[0] == 204 and notices(bob)["watches"] == [])
check("a deleted user's notices go", admin.ok("DELETE", "/admin/users/carol") and '"carol"' not in dx("api", "cat /state/notices.json")[1])

# ---------- deleted while a file is on its way ----------
_, ending, ended = request(admin, "groups/devs")
sock = ctx.wrap_socket(socket.create_connection((HOST, WEB)), server_hostname=HOST)
sock.sendall(f"POST /api/public/{ended}/upload?name=too-late.bin HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 2000\r\n\r\n".encode() + b"x" * 1000)
time.sleep(3)
check("delete a request with an upload under way", admin.ok("DELETE", f"/links/{ending['id']}"))
sock.sendall(b"x" * 1000)
reply = sock.recv(200)
sock.close()
check("the file is not taken", b" 404 " in reply and "too-late" not in dx("api", "ls -A /data/groups/devs")[1], (reply, dx("api", "ls -A /data/groups/devs")))

# ---------- a restart in the middle of an upload ----------
_, _, last = request(admin, "groups/devs", maxFiles=2)
held = anon.get(f"/public/{last}/request")[1]
sock = ctx.wrap_socket(socket.create_connection((HOST, WEB)), server_hostname=HOST)
sock.sendall(f"POST /api/public/{last}/upload?name=cut.bin HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1000000\r\n\r\n".encode() + b"x" * 300000)
check("an upload is under way", eventually(lambda: anon.get(f"/public/{last}/request")[1]["filesLeft"] == 1, 15))
subprocess.run(["docker", "kill", f"{env['COMPOSE_PROJECT_NAME']}-api-1"], capture_output=True)
subprocess.run(["docker", "start", f"{env['COMPOSE_PROJECT_NAME']}-api-1"], capture_output=True)
sock.close()
check("after a restart the request has lost nothing", eventually(lambda: anon.get(f"/public/{last}/request") == (200, held), 90), anon.get(f"/public/{last}/request"))
check("and the partial file is removed", eventually(lambda: ".part" not in dx("api", "ls -A /data/groups/devs")[1], 30), dx("api", "ls -A /data/groups/devs"))
finish()
