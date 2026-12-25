"""Version history, restoring deleted files, backups, and restoring a backup here and on a new installation."""
import hashlib, os, subprocess, time, urllib.parse
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob", "carol", "dave")}
# A new installation gets a new administrator password; restoring puts this one back.
FIRST_ADMIN = env["ADMIN_PASSWORD"]
H = "homes/alice"


def versions(who, path):
    s, b = who.get("/versions", path=path)
    return b["versions"] if s == 200 else []


def old(who, path, vid):
    s, d, _ = who.raw("GET", "/api/versions/download?" + urllib.parse.urlencode({"path": path, "id": vid}))
    return s, d


def contents(who, path):
    return [old(who, path, v["id"])[1] for v in versions(who, path)]


def saved(who, path, count):
    return eventually(lambda: len(versions(who, path)) >= count, 60)


def current(who, path):
    s, d = who.download(path)
    return d if s == 200 else None


def job(admin):
    def done():
        s, b = admin.get("/admin/backups")
        if s == 401:
            # Restoring everything signs everyone out.
            admin.login(env["ADMIN_USER"], env["ADMIN_PASSWORD"]) or admin.login(env["ADMIN_USER"], FIRST_ADMIN)
            return None
        j = b["job"] if s == 200 else {"running": True}
        return j if not j["running"] else None
    return eventually(done, 240) or {"failed": True, "result": "timed out"}


def backups(admin):
    return admin.get("/admin/backups")[1]["backups"]


def take(admin):
    time.sleep(1)  # Backups are named by the second.
    s, b = admin.api("POST", "/admin/backups")
    assert s == 202, b
    j = job(admin)
    check("backup finishes", not j["failed"], j["result"])
    return backups(admin)[0]["id"]


def restore(admin, bid, path=""):
    s, b = admin.api("POST", f"/admin/backups/{bid}/restore", {"path": path})
    assert s == 202, b
    return job(admin)


admin = admin_session()
for u in PW:
    check(f"create {u}", add_user(admin, u, PW[u])[0] == 201)
time.sleep(3)
# Keep the low-disk pause out of the way on a test machine whose disk is nearly full.
assert admin.ok("PUT", "/admin/versions", {**admin.get("/admin/versions")[1]["config"], "minFreePercent": 1})
alice, bob = Web(), Web()
check("users sign in", alice.login("alice", PW["alice"]) and bob.login("bob", PW["bob"]))

# ---------- the object store ----------
status = eventually(lambda: (lambda b: b if b["store"]["status"] == "healthy" else None)(admin.get("/admin/versions")[1]), 60)
check("the object store is healthy", bool(status), admin.get("/admin/versions"))
check("only administrators see it", alice.get("/admin/versions")[0] == 403 and alice.get("/admin/backups")[0] == 403)
check("the store is not published", subprocess.run(["docker", "port", "qh-e2e-store-1"], capture_output=True, text=True).stdout.strip() == "")
config = status["config"]
check("bad settings are refused", admin.api("PUT", "/admin/versions", {**config, "maxVersions": 0})[0] == 400)
check("every change is kept for the test", admin.ok("PUT", "/admin/versions", {**config, "minMinutes": 0}))

# ---------- versions ----------
DOC = f"{H}/doc.txt"
check("alice uploads", alice.upload(H, "doc.txt", b"one\n") == 204)
check("the first version is saved", saved(alice, DOC, 1), admin.get("/admin/versions")[1]["progress"])
open(f"{FILES}/two.txt", "w").write("two\n")
ok, out = smb_ok("home", "alice", PW["alice"], "put /files/two.txt doc.txt")
check("alice overwrites it on the network drive", ok, out)
check("that change is saved too", saved(alice, DOC, 2), versions(alice, DOC))
check("alice uploads a third", alice.upload(H, "doc.txt", b"three\n") == 204)
check("three versions", saved(alice, DOC, 3), versions(alice, DOC))
v = versions(alice, DOC)
check("newest first and marked current", v[0]["current"] and not v[1]["current"], v)
check("old contents can be downloaded", contents(alice, DOC) == ["three\n", "two\n", "one\n"], contents(alice, DOC))
s, b = alice.api("POST", "/versions/restore", {"path": DOC, "id": v[-1]["id"]})
check("restore the first version", s == 204 and current(alice, DOC) == "one\n", (s, b))
check("what was replaced is still there", "three\n" in contents(alice, DOC), contents(alice, DOC))
ok, out = smb_ok("home", "alice", PW["alice"], "get doc.txt /files/got.txt")
check("the restored file reads over SMB", ok and open(f"{FILES}/got.txt").read() == "one\n", out)

check("strangers see no versions", bob.get("/versions", path=DOC)[0] in (403, 404))
alice.share(DOC, "u:bob", "read")
check("a reader sees them", len(versions(bob, DOC)) >= 3, bob.get("/versions", path=DOC))
check("a reader cannot restore", bob.api("POST", "/versions/restore", {"path": DOC, "id": v[1]["id"]})[0] == 403 and current(alice, DOC) == "one\n")
check("a reader cannot list deleted files", bob.get("/versions/deleted", path=H)[0] == 403)
check("a bad version id", alice.api("POST", "/versions/restore", {"path": DOC, "id": 999})[0] == 404)
check("paths cannot leave the data folder", alice.get("/versions", path="homes/alice/../bob/x")[0] == 400)

# ---------- unusual files ----------
check("empty file", alice.upload(H, "empty.txt", b"") == 204 and saved(alice, f"{H}/empty.txt", 1), versions(alice, f"{H}/empty.txt"))
big = b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(1_500_000))  # 48 MB that does not compress
check("large file", alice.upload(H, "big.bin", big) == 204 and saved(alice, f"{H}/big.bin", 1), admin.get("/admin/versions")[1]["progress"])
BIG = hashlib.sha256(big).hexdigest()


def sha_of(service, path):
    return dx(service, f"sha256sum '/data/{path}' | cut -d' ' -f1")[1].strip()


alice.upload(H, "big.bin", b"small now")
s, b = alice.api("POST", "/versions/restore", {"path": f"{H}/big.bin", "id": versions(alice, f"{H}/big.bin")[-1]["id"]})
check("large file restored exactly", s == 204 and sha_of("api", f"{H}/big.bin") == BIG, (s, b, sha_of("api", f"{H}/big.bin")))
smb("home", "alice", PW["alice"], "put /files/a.txt ~$doc.txt; put /files/a.txt junk.tmp")

# ---------- rename ----------
check("rename on the web", alice.ok("POST", "/fs/rename", {"path": DOC, "name": "moved.txt"}))
check("the history moves along", "three\n" in contents(alice, f"{H}/moved.txt"), contents(alice, f"{H}/moved.txt"))
ok, out = smb_ok("home", "alice", PW["alice"], "rename moved.txt smb-moved.txt")
check("and over SMB", ok and eventually(lambda: "three\n" in contents(alice, f"{H}/smb-moved.txt"), 45), (out, contents(alice, f"{H}/smb-moved.txt")))
ok, out = smb_ok("home", "alice", PW["alice"], "rename smb-moved.txt tmp.bak; put /files/two.txt smb-moved.txt; del tmp.bak")
check("an editor-style save keeps the history", ok and eventually(lambda: {"two\n", "three\n"} <= set(contents(alice, f"{H}/smb-moved.txt")), 45), contents(alice, f"{H}/smb-moved.txt"))
check("no history for scratch files", not versions(alice, f"{H}/junk.tmp") and not versions(alice, f"{H}/~$doc.txt"))

# ---------- deleted files ----------
def deleted(who, path=H):
    s, b = who.get("/versions/deleted", path=path)
    return {d["path"]: d for d in b} if s == 200 else {}


alice.ok("POST", "/fs/mkdir", {"path": H, "name": "folder"})
alice.upload(f"{H}/folder", "inside.txt", b"kept inside\n")
alice.upload(H, "gone.txt", b"gone from the web\n")
check("delete a folder and a file", alice.ok("POST", "/fs/delete", {"paths": [f"{H}/folder", f"{H}/gone.txt"]}))
d = eventually(lambda: (lambda x: x if {f"{H}/gone.txt", f"{H}/folder/inside.txt"} <= set(x) else None)(deleted(alice)), 45) or deleted(alice)
check("both are listed as deleted, though never scanned", {f"{H}/gone.txt", f"{H}/folder/inside.txt"} <= set(d), d)
s, b = alice.api("POST", "/versions/restore", {"path": f"{H}/folder/inside.txt", "id": d[f"{H}/folder/inside.txt"]["id"]})
check("restore recreates the folder", s == 204 and current(alice, f"{H}/folder/inside.txt") == "kept inside\n", (s, b))
ok, out = smb_ok("home", "alice", PW["alice"], "get folder/inside.txt /files/got.txt")
check("and it opens over SMB", ok, out)
alice.upload(H, "net.txt", b"deleted on the network drive\n")
saved(alice, f"{H}/net.txt", 1)
smb("home", "alice", PW["alice"], "del net.txt")
check("a network delete is listed", eventually(lambda: f"{H}/net.txt" in deleted(alice), 45), deleted(alice))
check("others cannot restore it", bob.api("POST", "/versions/restore", {"path": f"{H}/net.txt", "id": 1})[0] in (403, 404))
check("administrators can", f"{H}/net.txt" in deleted(admin))
# Longer than the time within which a returning file counts as the same file.
time.sleep(125)
alice.upload(H, "net.txt", b"a different file\n")
saved(alice, f"{H}/net.txt", 2)
alice.share(f"{H}/net.txt", "u:bob", "read")
check("a new file of that name does not reveal the old one", contents(bob, f"{H}/net.txt") == ["a different file\n"], contents(bob, f"{H}/net.txt"))
check("the owner still sees both", len(versions(alice, f"{H}/net.txt")) == 2, versions(alice, f"{H}/net.txt"))

check("remove history", admin.ok("DELETE", "/admin/versions", path=f"{H}/net.txt") and not versions(alice, f"{H}/net.txt"))
check("the file itself stays", current(alice, f"{H}/net.txt") == "a different file\n")

# ---------- backups ----------
alice.share(f"{H}/smb-moved.txt", "u:bob", "read")
check("disable carol", admin.user("carol", disabled=True)[0] in (200, 204), admin.user("carol", disabled=True))
check("dave must change the password", admin.user("dave", mustChange=True)[0] in (200, 204), admin.user("dave", mustChange=True))
admin.ok("POST", "/admin/groups", {"name": "devs", "folder": True})
admin.ok("PUT", "/admin/groups/devs/members", {"add": ["bob"]})
time.sleep(6)
# More objects than one listing of the store returns.
rc, out = dx("api", "mkdir /data/homes/alice/many && cd /data/homes/alice/many && for i in $(seq 1100); do echo file-$i > $i; done && chown -R --reference=/data/homes/alice /data/homes/alice/many")
check("many files", rc == 0, out)
policy = admin.get("/admin/backups")[1]["config"]
check("mirroring on", admin.ok("PUT", "/admin/backups", {**policy, "mirror": True, "auto": False}))
first = take(admin)
info = backups(admin)[0]
check("kept in the store and the backup folder", info["stored"] and info["mirrored"] and info["files"] > 1100 and info["errors"] == 0, info)
rc, out = dx("api", f"ls /backup/backups; stat -c %a /backup")
check("the backup folder is private", f"{first}.json" in out and "700" in out, out)
s, tree = admin.get(f"/admin/backups/{first}", path=H)
check("contents can be browsed", s == 200 and "many" in tree["folders"] and any(f["name"] == "smb-moved.txt" for f in tree["files"]), tree)
second = take(admin)
check("a second backup", second != first and {first, second} <= {b["id"] for b in backups(admin)}, backups(admin))

# Damage, then restore one folder.
dx("api", "rm /data/homes/alice/many/7 /data/homes/alice/many/1100; echo changed > /data/homes/alice/many/8")
alice.upload(H, "later.txt", b"added after the backup\n")
j = restore(admin, first, f"{H}/many")
check("restore one folder", not j["failed"] and current(alice, f"{H}/many/7") == "file-7\n" and current(alice, f"{H}/many/1100") == "file-1100\n" and current(alice, f"{H}/many/8") == "file-8\n", j)
check("what restoring replaced is a version", "changed\n" in contents(alice, f"{H}/many/8"), contents(alice, f"{H}/many/8"))

# Damage a lot, then restore everything.
admin.ok("DELETE", "/admin/users/bob")
admin.api("POST", "/admin/users/alice/password", {"password": "Zq7-changed-pass-9", "mustChange": False})
admin.share(f"{H}/smb-moved.txt", "u:alice", "remove")
alice.ok("POST", "/fs/delete", {"paths": [f"{H}/smb-moved.txt"]})
admin.user("carol", disabled=False)
j = restore(admin, first)
check("restore everything", not j["failed"], j["result"])
admin = admin_session()
users = {u["uid"]: u for u in admin.get("/admin/directory")[1]["users"]}
check("the deleted account is back", "bob" in users, list(users))
bob, alice = Web(), Web()
check("old passwords work on the web", eventually(lambda: bob.login("bob", PW["bob"]), 30) and alice.login("alice", PW["alice"]))
check("disabled stays disabled", not Web().login("carol", PW["carol"]), users.get("carol"))
s, b = Web().api("POST", "/login", {"username": "dave", "password": PW["dave"]})
check("must change stays", s == 200 and Web().login("dave", PW["dave"]) and users["dave"].get("state") != "ok", (s, b, users.get("dave")))
check("files are back", current(alice, f"{H}/smb-moved.txt") == "two\n" and current(alice, f"{H}/later.txt") == "added after the backup\n")
check("and shared as before", eventually(lambda: current(bob, f"{H}/smb-moved.txt") == "two\n", 30), bob.download(f"{H}/smb-moved.txt"))
# Samba restarts to adopt the restored directory.
check("old passwords work over SMB", eventually(lambda: smb_ok("home", "alice", PW["alice"], "get smb-moved.txt /files/got.txt")[0], 60), smb("home", "alice", PW["alice"], "ls"))
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice; get smb-moved.txt /files/got.txt")
check("the restored account reads its share over SMB", ok, out)
ok, out = smb_ok("groups", "bob", PW["bob"], "cd devs; put /files/a.txt after.txt")
check("group folders work after the restore", ok, out)
check("delete a backup", admin.ok("DELETE", f"/admin/backups/{second}") and second not in {b["id"] for b in backups(admin)} and first in {b["id"] for b in backups(admin)}, backups(admin))

# ---------- cleaning up content nothing needs ----------
def tidy():
    time.sleep(3)
    assert admin.ok("PUT", "/admin/versions", admin.get("/admin/versions")[1]["config"])
    time.sleep(20)


def objects():
    return admin.get("/admin/versions")[1]["store"]["objects"]


def totals():
    return admin.get("/admin/versions")[1]["totals"]


policy = admin.get("/admin/backups")[1]["config"]
admin.ok("PUT", "/admin/backups", {**policy, "mirror": False})
dx("api", "mkdir /data/homes/alice/gc && cd /data/homes/alice/gc && for i in $(seq 1100); do echo gc-$i > $i; done && chown -R --reference=/data/homes/alice /data/homes/alice/gc")
time.sleep(12)
store_only = take(admin)
dx("api", "rm -r /data/homes/alice/gc")
time.sleep(30)
admin.ok("DELETE", "/admin/versions", path=f"{H}/gc")
tidy()
kept = objects()
j = restore(admin, store_only, f"{H}/gc")
check("cleanup keeps what a backup needs", not j["failed"] and current(alice, f"{H}/gc/1") == "gc-1\n" and current(alice, f"{H}/gc/1100") == "gc-1100\n", (j, kept))
rc, out = dx("api", "cat /data/homes/alice/gc/* | sort | md5sum; for i in $(seq 1100); do echo gc-$i; done | sort | md5sum")
check("every one of those files is intact", len(set(out.split()[::2])) == 1, out)
dx("api", "rm -r /data/homes/alice/gc")
time.sleep(30)
admin.ok("DELETE", "/admin/versions", path=f"{H}/gc")
check("delete the only backup of them", admin.ok("DELETE", f"/admin/backups/{store_only}"))
before = objects()
tidy()
check("cleanup removes what nothing needs", eventually(lambda: objects() <= before - 1100, 90), (before, objects()))
admin.ok("PUT", "/admin/backups", {**policy, "mirror": True})

# ---------- the object store being down ----------
alice.upload(H, "outage.txt", b"before the outage\n")
saved(alice, f"{H}/outage.txt", 1)
alice.ok("POST", "/fs/mkdir", {"path": H, "name": "bulk"})
dx("api", "cd /data/homes/alice/bulk && for i in $(seq 300); do echo bulk-$i > $i; done && chown -R --reference=/data/homes/alice /data/homes/alice/bulk")
subprocess.run(["docker", "stop", "qh-e2e-store-1"], check=True, capture_output=True)
start = time.time()
check("files can still be replaced on the web", alice.upload(H, "outage.txt", b"during\n") == 204 and current(alice, f"{H}/outage.txt") == "during\n")
open(f"{FILES}/smb.txt", "w").write("written over smb\n")
ok, out = smb_ok("home", "alice", PW["alice"], "put /files/smb.txt outage.txt")
check("and on the network drive", ok, out)
check("and deleted, a whole folder too", alice.ok("POST", "/fs/delete", {"paths": [f"{H}/outage.txt", f"{H}/bulk"]}))
check("none of it waits long for the store", time.time() - start < 60, time.time() - start)
check("the administrator is told", admin.get("/admin/versions")[1]["store"]["status"] == "unreachable", admin.get("/admin/versions")[1]["store"])
subprocess.run(["docker", "start", "qh-e2e-store-1"], check=True, capture_output=True)
alice.upload(H, "outage.txt", b"after\n")
check("versions resume when it returns", eventually(lambda: "after\n" in contents(alice, f"{H}/outage.txt"), 90), contents(alice, f"{H}/outage.txt"))

# ---------- a full disk ----------
config = admin.get("/admin/versions")[1]["config"]
admin.ok("PUT", "/admin/versions", {**config, "minFreePercent": 90})
alice.upload(H, "low.txt", b"no room for a copy\n")
check("saving versions pauses", eventually(lambda: admin.get("/admin/versions")[1]["progress"]["paused"], 60) and not versions(alice, f"{H}/low.txt"), admin.get("/admin/versions")[1]["progress"])
time.sleep(1)
admin.api("POST", "/admin/backups")
j = job(admin)
check("a backup refuses to fill the disk", j["failed"] and "backup stopped" in j["result"], j)
admin.ok("PUT", "/admin/versions", config)
check("and versions resume", saved(alice, f"{H}/low.txt", 1), admin.get("/admin/versions")[1]["progress"])

# ---------- a new machine ----------
sums = dx("api", "cd /data && find homes groups shares -type f -exec sha256sum {} + | sort -k2")[1]
kept = f"{STACK}-mirror"


def as_root(script):
    subprocess.run(["docker", "run", "--rm", "-v", f"{os.path.dirname(STACK)}:/t", "debian:trixie-slim", "sh", "-c", script], check=True, capture_output=True)


as_root(f"rm -rf /t/{os.path.basename(kept)} && cp -a /t/{os.path.basename(STACK)}/backup /t/{os.path.basename(kept)} && rm -rf /t/{os.path.basename(STACK)}/backup")
installer = os.environ["INSTALLER"]
p = subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, "backup-key"], capture_output=True, text=True)
RECOVERY_KEY = p.stdout.strip()
check("the recovery key can be shown", p.returncode == 0 and len(RECOVERY_KEY) == 64, p.stderr)
p = subprocess.run(["docker", "run", "--rm", "-v", f"{os.path.dirname(STACK)}:/t", "debian:trixie-slim", "sh", "-c",
                    f"cd /t/{os.path.basename(kept)} && grep -rlE 'userPassword|sambaNTPassword|alice data' . | head; find . -type f | wc -l; head -qc4 backups/*.json"], capture_output=True, text=True)
lines = p.stdout.split()
check("nothing readable in the backup folder", len(lines) == 2 and int(lines[0]) > 1000 and set(lines[1].split("QHE1")) == {""}, p.stdout[:500])
subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, "uninstall", "--purge", "--yes"], check=True, capture_output=True)
subprocess.run(["sh", f"{os.path.dirname(os.path.abspath(__file__))}/networks.sh", "qh-e2e", "201"], check=True)
ports = f"--http-port {os.environ.get('E2E_HTTP_PORT', 18080)} --https-port 18443 --ldaps-port 10636 --dot-port 10853 --smb-port 10445 --dns-port 15353".split()
p = subprocess.run([installer, "install", "--prefix", STACK, "--project", "qh-e2e", "--no-service", "--yes", "--lan-ip", "127.0.0.1", "--bind-ip", "127.0.0.1", *ports], capture_output=True, text=True)
check("a fresh installation", p.returncode == 0, p.stdout + p.stderr)
p = subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, "config", "set", f"BACKUP_DIR={kept}"], capture_output=True, text=True)
check("point it at the old backup folder", p.returncode == 0, p.stdout + p.stderr)
env.update(dict(l.split("=", 1) for l in open(f"{STACK}/.env").read().splitlines() if "=" in l and not l.startswith("#")))
ctx.load_verify_locations(f"{STACK}/certs/ca.crt")
os.makedirs(FILES, exist_ok=True)
os.chmod(FILES, 0o777)
open(f"{FILES}/a.txt", "w").write("alice data\n")
admin = admin_session()
locked = eventually(lambda: admin.get("/admin/backups")[1]["mirrorLocked"], 60)
check("a new installation cannot open them without the recovery key", locked and not backups(admin), admin.get("/admin/backups"))
p = subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, "config", "set", f"BACKUP_KEY={RECOVERY_KEY}"], capture_output=True, text=True)
check("set the recovery key", p.returncode == 0 and RECOVERY_KEY not in p.stdout, p.stdout + p.stderr)
admin = admin_session()  # changing a setting restarts the server, which signs everyone out
found = eventually(lambda: [b for b in backups(admin) if b["id"] == first], 40)
check("the old backup is listed", bool(found) and found[0]["mirrored"] and not found[0]["stored"], backups(admin))
j = restore(admin, first)
check("restore on the new installation", not j["failed"], j["result"])
alice, bob = Web(), Web()
check("the administrator's password is that of the backup", Web().login(env["ADMIN_USER"], FIRST_ADMIN) and not Web().login(env["ADMIN_USER"], env["ADMIN_PASSWORD"]))
check("people sign in with their passwords", eventually(lambda: alice.login("alice", PW["alice"]), 40) and bob.login("bob", PW["bob"]))
now = dx("api", "cd /data && find homes groups shares -type f -exec sha256sum {} + | sort -k2")[1]
missing = set(sums.splitlines()) - set(now.splitlines())
# The mirror holds the first backup, so only what was added or changed after it may differ.
missing = {m for m in missing if not m.endswith(("later.txt", "after.txt", "outage.txt", "low.txt"))}
check("every file is identical", not missing, sorted(missing)[:10])
check("sharing is back", eventually(lambda: current(bob, f"{H}/smb-moved.txt") == "two\n", 30), bob.download(f"{H}/smb-moved.txt"))
check("SMB sign-in works on the new installation", eventually(lambda: smb_ok("home", "alice", PW["alice"], "ls")[0], 60), smb("home", "alice", PW["alice"], "ls"))
ok, out = smb_ok("users", "bob", PW["bob"], "cd alice; get smb-moved.txt /files/got.txt")
check("and so does the shared file there", ok, out)
rc, out = dx("api", f"ls /backup/backups")
check("the old backups were not trimmed", f"{first}.json" in out, out)
# A backup folder on the files' own disk is pointed out.
disk = "/var/tmp/qh-e2e-backup"
os.makedirs(disk, exist_ok=True)
p = subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, "config", "set", f"BACKUP_DIR={disk}"], capture_output=True, text=True)
admin = Web()
check("a backup folder on the same disk is flagged", p.returncode == 0 and eventually(lambda: admin.login(env["ADMIN_USER"], FIRST_ADMIN), 60) and admin.get("/admin/backups")[1]["mirrorSameDisk"], (p.stdout + p.stderr, admin.get("/admin/backups")))
os.rmdir(disk)
as_root(f"rm -rf /t/{os.path.basename(kept)}")
finish()
