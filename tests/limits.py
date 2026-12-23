"""Storage and sharing limits (web and network drives), and the data behind the performance page."""
import os, socket, struct, time
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("sam", "tina")}
MB = 1 << 20
admin = admin_session()
for u in PW:
    s, b = add_user(admin, u, PW[u])
    check(f"create {u}", s == 201, b)
check("create group", admin.ok("POST", "/admin/groups", {"name": "crew", "folder": True}))
check("add member", admin.ok("PUT", "/admin/groups/crew/members", {"add": ["sam"]}))
time.sleep(3)
for name, size in (("one", MB), ("five", 5 * MB)):
    open(f"{FILES}/{name}.bin", "wb").write(os.urandom(size))
sam, tina = Web(), Web()
check("users sign in", sam.login("sam", PW["sam"]) and tina.login("tina", PW["tina"]))
HOME = "homes/sam"


def folder(path):
    return next((f for f in admin.get("/admin/storage")[1]["folders"] if f["path"] == path), None)


def used_is(path, low, high):
    return eventually(lambda: (f := folder(path)) and low <= f["used"] <= high and f, 30)


def set_limit(path, limit, warn=0):
    return admin.api("PUT", "/admin/storage/folder", {"path": path, "limit": None if limit is None else {"limit": limit, "warn": warn}})


def rules(**change):
    d = admin.get("/admin/storage")[1]
    body = {k: d[k] for k in ("enforce", "defaultUser", "defaultGroup", "usersMayShare", "maxSharesPerUser", "publicLinks", "linkMaxDays")}
    return admin.api("PUT", "/admin/storage", body | change)


# ---------- access ----------
check("users cannot read limits of others", sam.get("/admin/storage")[0] == 403 and sam.get("/admin/metrics")[0] == 403)
check("users cannot set limits", sam.api("PUT", "/admin/storage/folder", {"path": HOME, "limit": None})[0] == 403)
check("warning above the limit is refused", set_limit(HOME, MB, 2 * MB)[0] == 400)
check("limits only on folders inside an area", set_limit("homes", MB)[0] == 400 and set_limit("homes/nobody", MB)[0] == 400)

# ---------- web uploads ----------
s, b = set_limit(HOME, 3 * MB, 2 * MB)
check("set a folder limit", s == 204, b)
check("upload within the limit", sam.upload(HOME, "keep.bin", os.urandom(MB)) == 204)
check("upload past the limit is refused", sam.upload(HOME, "big.bin", os.urandom(5 * MB)) == 507)
check("refused upload leaves no file", sam.names(HOME)[1] == ["keep.bin"], sam.names(HOME))
before = sam.download(f"{HOME}/keep.bin")
check("refused overwrite", sam.upload(HOME, "keep.bin", os.urandom(5 * MB)) == 507)
check("refused overwrite keeps the old content", sam.download(f"{HOME}/keep.bin") == before)
check("replacing with the same size is allowed", sam.upload(HOME, "keep.bin", os.urandom(MB)) == 204)
mine = sam.get("/storage")[1]
check("user sees own usage and limit", any(f["path"] == HOME and f["limit"] == 3 * MB and f["used"] >= MB for f in mine), mine)
check("user sees group folder too", any(f["path"] == "groups/crew" for f in mine), mine)

# ---------- network drives ----------
check("measured", used_is(HOME, MB, MB + 65536), folder(HOME))
time.sleep(1)
rc, out = smb("home", "sam", PW["sam"], "put /files/five.bin big.bin")
check("SMB refuses a file past the limit", "NT_STATUS_DISK_FULL" in out, out)
ok, out = smb_ok("home", "sam", PW["sam"], "del big.bin; ls")
check("SMB can delete while limited", ok or "NT_STATUS_NO_SUCH_FILE" in out, out)
check("drive size is the limit", "3072 blocks of size 1024" in out, out[-200:])
check("measured after delete", used_is(HOME, MB, MB + 65536), folder(HOME))
time.sleep(1)
ok, out = smb_ok("home", "sam", PW["sam"], "put /files/one.bin two.bin")
check("SMB allows a file that fits", ok, out)
check("warning state", eventually(lambda: folder(HOME)["state"] == "warning", 30), folder(HOME))
rc, out = smb("home", "sam", PW["sam"], "put /files/five.bin big.bin; del big.bin")
check("second big file still refused", "NT_STATUS_DISK_FULL" in out, out)
time.sleep(7)
# Several files in one session: the server counts them without waiting for the next measurement.
rc, out = smb("home", "sam", PW["sam"], "put /files/one.bin x1; put /files/one.bin x2; put /files/one.bin x3")
total = int(dx("samba", "du -cb /data/homes/sam/* | tail -1 | cut -f1")[1])
check("one session cannot run past the limit", "NT_STATUS_DISK_FULL" in out and total <= 3 * MB, (total, out))
smb("home", "sam", PW["sam"], "del x1; del x2; del x3")
# A mapped drive stays connected for hours: writing the same file again must not use up the room.
check("space is back after deleting", used_is(HOME, 2 * MB, 2 * MB + 65536), folder(HOME))
time.sleep(1)
rc, out = smb("home", "sam", PW["sam"], "; ".join(["put /files/one.bin t"] * 4) + "; del t")
check("overwriting in one session is not counted twice", "NT_STATUS" not in out, out)
check("measured again", used_is(HOME, 2 * MB, 2 * MB + 65536), folder(HOME))
time.sleep(1)
rc, out = smb("home", "sam", PW["sam"], "; ".join(["put /files/one.bin t; del t"] * 3))
check("write and delete in one session", "NT_STATUS" not in out, out)
for kind, limit_action in (("storage-warning", "warning"), ("storage-limit-reached", "limit")):
    if kind == "storage-limit-reached":
        set_limit(HOME, MB, 0)
    s, ev = admin.get("/admin/events", action=kind)
    check(f"event recorded: {limit_action}", ev["total"] >= 1, ev)
check("over state", folder(HOME)["state"] == "over", folder(HOME))
rc, out = smb("home", "sam", PW["sam"], "put /files/a.txt tiny.txt; del tiny.txt")
check("a full folder takes nothing more over SMB", "NT_STATUS_DISK_FULL" in out, (out, folder(HOME), dx("samba", "ls -l /data/homes/sam; cat /state/usage.json")[1]))
check("nor on the web", sam.upload(HOME, "tiny.txt", b"x") == 507)
check("turn enforcement off", rules(enforce=False)[0] == 204)
time.sleep(2)
ok, out = smb_ok("home", "sam", PW["sam"], "put /files/one.bin free.bin")
check("not enforced: SMB write accepted", ok, out)
check("not enforced: web upload accepted", sam.upload(HOME, "free2.bin", b"x") == 204)
check("turn enforcement on", rules(enforce=True)[0] == 204)
check("back to the default", set_limit(HOME, None)[0] == 204 and folder(HOME)["limit"] == 0, folder(HOME))

# ---------- defaults and group folders ----------
check("default for personal folders", rules(defaultUser={"limit": 2 * MB, "warn": 0})[0] == 204 and folder("homes/tina")["limit"] == 2 * MB, folder("homes/tina"))
check("default refuses", tina.upload("homes/tina", "big.bin", os.urandom(5 * MB)) == 507)
check("default for group folders", rules(defaultUser={"limit": 0, "warn": 0}, defaultGroup={"limit": 2 * MB, "warn": 0})[0] == 204 and folder("groups/crew")["limit"] == 2 * MB, folder("groups/crew"))
time.sleep(1)
rc, out = smb("groups", "sam", PW["sam"], "cd crew; put /files/five.bin big.bin; del big.bin")
check("group folder limit holds over SMB", "NT_STATUS_DISK_FULL" in out, out)
rules(defaultGroup={"limit": 0, "warn": 0})

# ---------- a limit follows a rename ----------
smb("home", "sam", PW["sam"], "mkdir proj")
check("limit on a subfolder", set_limit(f"{HOME}/proj", MB)[0] == 204)
ok, out = smb_ok("home", "sam", PW["sam"], "rename proj renamed")
check("rename over SMB", ok, out)
check("limit follows the rename", eventually(lambda: (f := folder(f"{HOME}/renamed")) and f["limit"] == MB, 40), admin.get("/admin/storage")[1]["folders"])

# ---------- sharing limits ----------
for d in ("s1", "s2"):
    check(f"make {d}", sam.ok("POST", "/fs/mkdir", {"path": HOME, "name": d}))
check("sharing limit set", rules(maxSharesPerUser=1)[0] == 204)
check("first share", sam.share(f"{HOME}/s1", "u:tina", "read")[0] == 204)
check("same folder to another principal", sam.share(f"{HOME}/s1", "g:crew", "read")[0] == 204)
s, b = sam.share(f"{HOME}/s2", "u:tina", "read")
check("second shared folder refused", s == 400 and "at most 1" in str(b), b)
check("administrator is not limited", admin.share(f"{HOME}/s2", "u:tina", "read")[0] == 204)
check("sharing off", rules(usersMayShare=False, maxSharesPerUser=0)[0] == 204)
check("new shares refused", sam.share(f"{HOME}/s2", "g:crew", "read")[0] == 400)
check("stopping a share still works", sam.share(f"{HOME}/s1", "g:crew", "remove")[0] == 204)
rules(usersMayShare=True)

# ---------- performance page ----------
sam.upload(HOME, "popular.txt", b"popular")
for _ in range(2):
    sam.download(f"{HOME}/popular.txt")
ok, out = smb_ok("home", "sam", PW["sam"], "get popular.txt /files/p.txt; ls keep.bin")
check("SMB download", ok, out)


def top():
    return {f["path"]: f for f in admin.get("/admin/metrics")[1]["files"]}


check("most used files counts web and network", eventually(lambda: (f := top().get(f"{HOME}/popular.txt")) and f["web"] == 2 and f["network"] == 1, 30), top())
check("looking at a file is not using it", top().get(f"{HOME}/keep.bin", {}).get("network", 0) == 0, top().get(f"{HOME}/keep.bin"))

# Explorer opens files to show their dates and icons (0x100080); only reading the content counts.
for access in ("0x100080", "0x120089"):
    name = "looked.bin" if access == "0x100080" else "read.bin"
    sam.upload(HOME, name, b"x")
    dx("samba", f"echo '2026/01/01 00:00:00|sam|10.0.0.9|home|create_file|ok|{access}|file|open|/data/{HOME}/{name}' >> /state/smb-audit.log")
check("opening for reading counts", eventually(lambda: top().get(f"{HOME}/read.bin", {}).get("network") == 1, 30), top())
check("opening for attributes does not", f"{HOME}/looked.bin" not in top(), top())


def dns_query(name):
    q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(q, (HOST, DNSP))
    return s.recv(512)


time.sleep(12)
for round_ in range(3):
    for _ in range(20):
        dns_query(f"files.{env.get('DOMAIN', 'quayhold.home.arpa')}")
    sam.upload(HOME, f"load{round_}.bin", os.urandom(4 * MB))
    smb("home", "sam", PW["sam"], f"put /files/five.bin net{round_}.bin; get net{round_}.bin /files/back.bin")
    time.sleep(11)
time.sleep(12)
m = admin.get("/admin/metrics")[1]
series = m["series"]
peak = {k: max(p[k] for p in series) for k in series[0]} if series else {}
check("samples are collected", len(series) >= 4, len(series))
check("percentages are sane", series and all(0 <= p[k] <= 100 for p in series for k in ("cpu", "memory", "disk_busy")), peak)
for key in ("cpu", "memory", "disk_used", "disk_write", "disk_iops", "smb_in", "smb_out", "web_in", "web_out", "web_requests", "dns_queries", "dns_in", "dns_out"):
    check(f"measured: {key}", peak.get(key, 0) > 0, peak)
check("DNS top names", any(n.startswith("files.") for n, _ in m["dns"].get("top_names", [])), m["dns"])
check("DNS top clients", m["dns"].get("top_clients"), m["dns"])
for r in ("24h", "7d", "30d"):
    check(f"range {r}", admin.get("/admin/metrics", range=r)[0] == 200)
finish()
