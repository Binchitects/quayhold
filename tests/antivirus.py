"""Virus scanning. No real signatures are used: the test writes one for the harmless EICAR test file."""
import hashlib, os, subprocess, urllib.parse
from common import *

# The industry's test file, put together here so that no scanner flags the source tree.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
PW = "Zq7-alice-pass-1"
H = "homes/alice"

def qhctl(*args):
    p = subprocess.run([f"{STACK}/bin/qhctl", "--root", STACK, *args], capture_output=True, text=True, timeout=400)
    return p.returncode, p.stdout + p.stderr

rc, out = qhctl("antivirus", "status")
check("scanning is off after installing", rc == 0 and "off" in out, out)
rc, out = qhctl("config", "set", "ANTIVIRUS=on")
check("it can be turned on", rc == 0, out)

admin = admin_session()
config = admin.get("/admin/versions")[1]["config"]
check("lower the free space minimum", admin.ok("PUT", "/admin/versions", {**config, "minFreePercent": 1}))
check("create alice", add_user(admin, "alice", PW)[0] == 201)
alice, anon = Web(), Web()
check("alice signs in", alice.login("alice", PW))
ok, out = smb_ok("home", "alice", PW, "mkdir inbox")
check("alice makes a folder", ok, out)

def scanner():
    return admin.get("/admin/antivirus")[1]

def exists(path):
    return dx("api", f"test -e '/data/{path}'")[0] == 0

def told(who, part):
    return any(part in n["text"] for n in who.get("/notices")[1]["items"])

# ---------- without signatures nothing gets in ----------
check("on, but not ready without signatures", scanner()["enabled"] and not scanner()["ready"], scanner())
check("only administrators see the scanner", alice.get("/admin/antivirus")[0] == 403)
check("an upload is refused while it is not ready", alice.upload(H, "early.txt", b"hello") == 503)
check("and leaves nothing", not exists(f"{H}/early.txt"))
rc, out = qhctl("antivirus", "status")
check("qhctl says it is not ready", rc == 0 and "not ready" in out, out)

os.makedirs(f"{STACK}/files/bad", exist_ok=True)
open(f"{STACK}/files/bad/daily.cvd", "w").write("ClamAV-VDB:01 Jan 2030:999999:1:90:x:x:x:0" + " " * 600)
rc, out = qhctl("antivirus", "import", f"{STACK}/files/bad")
check("unsigned signature files are refused", rc != 0 and "signature" in out, out)

line = f"{hashlib.md5(EICAR).hexdigest()}:{len(EICAR)}:Quayhold-Test"
check("load the test signature", dx("scanner", f"echo '{line}' > /var/lib/clamav/test.hdb")[0] == 0)
check("the scanner becomes ready", eventually(lambda: admin.get("/admin/antivirus")[1]["ready"] or None, 90))
check("and answers uploads", eventually(lambda: alice.upload(H, "first.txt", b"hello\n") == 204, 90))

rc, out = qhctl("antivirus", "status")
check("qhctl says it is scanning", rc == 0 and "is on: ClamAV" in out, out)

# ---------- web ----------
check("a clean file arrives whole", alice.download(f"{H}/first.txt") == (200, "hello\n"))
check("and belongs to its owner", dx("api", f"stat -c %u /data/{H}/first.txt")[1] == dx("api", f"stat -c %u /data/{H}/inbox")[1])
check("a large clean file arrives whole", alice.upload(H, "big.bin", b"z" * (3 << 20)) == 204 and dx("api", f"stat -c %s /data/{H}/big.bin")[1].strip() == str(3 << 20))
s, body, _ = alice.raw("POST", "/api/fs/upload?" + urllib.parse.urlencode({"path": H, "name": "bad.com"}), EICAR, {"x-csrf": alice.csrf})
check("an infected file is refused and named", s == 422 and "Quayhold-Test" in body, (s, body))
check("and is not saved", not exists(f"{H}/bad.com"))
check("an infected file does not replace a good one", alice.upload(H, "first.txt", EICAR) == 422 and alice.download(f"{H}/first.txt")[1] == "hello\n")
check("alice is told", eventually(lambda: told(alice, "was not saved") or None, 30))
check("so are administrators", told(admin, "was not saved"))

# ---------- people who may not write there ----------
# They are turned away before the file is looked at, so it raises no alarm in anyone's name.
check("create bob", add_user(admin, "bob", PW)[0] == 201)
bob = Web()
check("bob signs in", bob.login("bob", PW))

def refused_quietly(name):
    got = bob.upload(f"{H}/inbox", name, EICAR)
    check(f"{name}: refused as not allowed", got == 403, got)
    check(f"{name}: nothing is saved", not exists(f"{H}/inbox/{name}"))
    check(f"{name}: nobody gets a virus notice", not eventually(lambda: told(admin, name) or told(bob, name) or None, 5))

refused_quietly("stranger.com")
alice.share(f"{H}/inbox", "u:bob", "read")
check("bob can read the folder", bob.get("/fs", path=f"{H}/inbox")[0] == 200)
refused_quietly("reader.com")
check("a reader cannot overwrite either", alice.upload(f"{H}/inbox", "keep.txt", b"mine\n") == 204 and bob.upload(f"{H}/inbox", "keep.txt", EICAR) == 403 and alice.download(f"{H}/inbox/keep.txt")[1] == "mine\n")
alice.share(f"{H}/inbox", "u:bob", "modify")
check("someone who may write is still scanned", bob.upload(f"{H}/inbox", "writer.com", EICAR) == 422)
alice.share(f"{H}/inbox", "u:bob", "remove")
check("remove keep.txt", dx("api", f"rm /data/{H}/inbox/keep.txt")[0] == 0)

# ---------- upload requests ----------
rules = {"title": "Forms", "maxFileMb": 10, "maxFiles": 10, "maxTotalMb": 40}
s, made = alice.api("POST", "/links", {"path": f"{H}/inbox", "upload": rules})
check("alice asks for files", s == 200, made)
token = made["url"][3:]

def send(name, data):
    s, body, _ = anon.raw("POST", f"/api/public/{token}/upload?" + urllib.parse.urlencode({"name": name}), data)
    return s, body

check("a stranger's clean file is taken", send("form.txt", b"signed\n")[0] == 204 and alice.download(f"{H}/inbox/form.txt")[1] == "signed\n")
s, body = send("virus.exe", EICAR)
check("an infected one is refused", s == 422 and "virus scanner" in body and "Quayhold" not in body, (s, body))
check("and nothing of it is left", dx("api", f"ls -A /data/{H}/inbox")[1].split() == ["form.txt"], dx("api", f"ls -A /data/{H}/inbox"))
check("the person who asked is told", eventually(lambda: told(alice, "was refused") or None, 30))
send("virus.exe", EICAR)
check("sending it again adds no second notice", eventually(lambda: told(alice, "2 files sent") or None, 30) and sum("refused" in n["text"] for n in alice.get("/notices")[1]["items"]) == 1, alice.get("/notices")[1])

# ---------- network drive ----------
open(f"{FILES}/eicar.com", "wb").write(EICAR)
ok, out = smb_ok("home", "alice", PW, "put /files/a.txt inbox/clean.txt")
check("a clean file is saved over the network drive", ok and exists(f"{H}/inbox/clean.txt"), out)
smb("home", "alice", PW, "put /files/eicar.com inbox/eicar.com")
check("an infected one is taken away", eventually(lambda: not exists(f"{H}/inbox/eicar.com") or None, 30), dx("samba", f"ls -la /data/{H}/inbox"))
check("and kept in quarantine", dx("samba", "ls -A /data/.quarantine")[1].strip() != "")
check("which only root can open", dx("api", "stat -c %a /data/.quarantine")[1].strip() == "700")

check("alice is told about it too", eventually(lambda: told(alice, "moved to quarantine") or None, 40), alice.get("/notices")[1])
audit = admin.get("/admin/events")[1]
check("both ways are in the audit log", json.dumps(audit).count("virus-found") >= 3, audit)
check("nothing is left in staging", dx("api", "ls -A /data/.scan")[1].strip() == "")

# ---------- off again ----------
rc, out = qhctl("config", "set", "ANTIVIRUS=off")
check("it can be turned off", rc == 0, out)
check("the scanner is gone", subprocess.run(["docker", "inspect", "qh-e2e-scanner-1"], capture_output=True).returncode != 0)
admin = admin_session()
alice = Web()
check("alice signs in again", alice.login("alice", PW))
check("uploads work without it", alice.upload(H, "after.txt", b"after\n") == 204)
finish()
