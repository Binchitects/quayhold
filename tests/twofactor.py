"""Two-step sign-in: setting it up, signing in with it, recovery, reset and the policy that requires it."""
import base64, hashlib, hmac, struct, time
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob")}


def code(secret, ahead=0):
    """What an authenticator app would show, `ahead` half-minutes from now."""
    key = base64.b32decode(secret)
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + ahead), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)


def signin(user, given=None):
    w = Web()
    body = {"username": user, "password": PW[user]}
    if given is not None:
        body["code"] = given
    s, b = w.api("POST", "/login", body)
    if s == 200:
        w.csrf = b["csrf"]
    return s, b, w


admin = admin_session()
for u in PW:
    add_user(admin, u, PW[u])
time.sleep(5)

alice = Web()
check("signs in with the password alone before setting it up", alice.login("alice", PW["alice"]))
check("setup asks for the password", alice.api("POST", "/me/two-factor/start", {"password": "nope"})[0] == 400)
s, setup = alice.api("POST", "/me/two-factor/start", {"password": PW["alice"]})
check("setup gives a key and a picture", s == 200 and len(setup["secret"]) == 32 and "<svg" in setup["qr"] and setup["secret"] in setup["uri"], (s, setup))
secret = setup["secret"]
check("a wrong code does not turn it on", alice.api("POST", "/me/two-factor/confirm", {"code": "000000" if code(secret) != "000000" else "111111"})[0] == 400)
s, b = alice.api("POST", "/me/two-factor/confirm", {"code": code(secret)})
check("the right code turns it on and gives ten recovery codes", s == 200 and len(set(b["recoveryCodes"])) == 10, (s, b))
recovery = b["recoveryCodes"]

s, b, _ = signin("alice")
check("the password alone now asks for a code", s == 401 and b.get("needCode"), (s, b))
s, b, _ = signin("alice", code(secret))
check("a code that was already used is refused", s == 401 and b.get("needCode"), (s, b))
s, b, _ = signin("alice", code(secret, 1))
check("the next code signs in", s == 200, (s, b))
s, b, _ = signin("alice", recovery[0].lower().replace("-", " "))
check("a recovery code signs in, however it is typed", s == 200, (s, b))
check("but only once", signin("alice", recovery[0])[0] == 401)
check("nine are left", alice.get("/me/two-factor")[1]["recoveryLeft"] == 9)
ok, out = smb_ok("home", "alice", PW["alice"], "ls")
check("network drives still use the password", ok, out)

check("an ordinary user cannot reset another's", Web().api("DELETE", "/admin/users/alice/two-factor")[0] == 401)
check("the directory shows who has it on", admin.get("/admin/directory")[1]["twoFactor"] == ["alice"])
check("an administrator can reset it", admin.ok("DELETE", "/admin/users/alice/two-factor"))
check("which ends that user's sessions", alice.get("/me")[0] == 401)
check("and the password alone works again", signin("alice")[0] == 200)

# ---------- required by policy ----------
policy = admin.get("/admin/policy")[1]
check("policy: require it for everyone", admin.ok("PUT", "/admin/policy", {**policy, "two_factor": "everyone"}))
s, b, bob = signin("bob")
check("a user without it may sign in", s == 200, (s, b))
check("and is told to set it up", bob.get("/me")[1]["mustEnrol"])
check("and can reach nothing else until then", bob.get("/fs", path="homes/bob")[0] == 403)
s, setup = bob.api("POST", "/me/two-factor/start", {"password": PW["bob"]})
check("sets it up", s == 200 and bob.ok("POST", "/me/two-factor/confirm", {"code": code(setup["secret"])}), (s, setup))
check("and then has the files", bob.get("/fs", path="homes/bob")[0] == 200)
check("it cannot be turned off while required", bob.api("DELETE", "/me/two-factor", {"password": PW["bob"]})[0] == 400)
check("the administrator is held to it too", admin.get("/admin/policy")[0] == 403)
s, setup = admin.api("POST", "/me/two-factor/start", {"password": env["ADMIN_PASSWORD"]})
check("the administrator sets it up", s == 200 and admin.ok("POST", "/me/two-factor/confirm", {"code": code(setup["secret"])}), (s, setup))
check("policy: back to optional", admin.ok("PUT", "/admin/policy", {**policy, "two_factor": "optional"}))
check("now it can be turned off", bob.ok("DELETE", "/me/two-factor", {"password": PW["bob"]}))

# ---------- guessing codes ----------
s, setup = alice.api("POST", "/login", {"username": "alice", "password": PW["alice"]})
alice.csrf = setup["csrf"]
s, setup = alice.api("POST", "/me/two-factor/start", {"password": PW["alice"]})
alice.ok("POST", "/me/two-factor/confirm", {"code": code(setup["secret"])})
results = [signin("alice", "000000")[0] for _ in range(policy["lockout_threshold"] + 1)]
check("wrong codes lock the account like wrong passwords", results[-1] == 429, results)
finish()
