"""The app portal: published tools, sign-in at the proxy, and OpenID Connect."""
import base64, hashlib, http.client, json, secrets, socket, subprocess, time, urllib.parse
from common import *

DOMAIN = env["DOMAIN"]
ORIGIN = f"https://{DOMAIN}:{WEB}"
APP = f"wiki.{DOMAIN}"
ECHO = """
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
http.server.ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
"""


class Named(http.client.HTTPSConnection):
    """Connects to the test stack while asking for another host name, and checks its certificate."""

    def __init__(self, name):
        super().__init__(name, WEB, context=ctx, timeout=30)

    def connect(self):
        self.sock = ctx.wrap_socket(socket.create_connection((HOST, WEB), 30), server_hostname=self.host)


def visit(path, cookie="", host=APP, method="GET", headers=None):
    c = Named(host)
    c.request(method, path, headers={**(headers or {}), **({"Cookie": cookie} if cookie else {})})
    r = c.getresponse()
    return r.status, r.read().decode("utf-8", "replace"), r


def cookie_of(response, name):
    return next((c.split(";")[0] for c in response.headers.get_all("Set-Cookie") or [] if c.startswith(name + "=") and "Max-Age=0" not in c), "")


def query(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


def sign_in_to_app(who, path="/"):
    """What a browser does: visit, hand over on the main address, come back. Returns the app cookie."""
    s, _, r = visit(path)
    if s != 302:
        return "", ("visit", s)
    q, state = query(r.headers["Location"]), cookie_of(r, "__Host-qhstate")
    s, b = who.api("POST", "/sso/authorize", {"app": q["app"], "state": q["state"], "rd": q["rd"]})
    if s != 200:
        return "", ("authorize", s, b)
    u = urllib.parse.urlsplit(b["location"])
    s, body, r = visit(f"{u.path}?{u.query}", state)
    return cookie_of(r, "__Host-qhapp"), (s, body, r.headers.get("Location"), b["location"], state)


def seen(cookie, path="/", **kw):
    s, body, _ = visit(path, cookie, **kw)
    return json.loads(body)["headers"] if s == 200 else {"status": s}


PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob")}
admin = admin_session()
for u in PW:
    check(f"create {u}", add_user(admin, u, PW[u], mail=f"{u}@example.test")[0] == 201)
check("create the team", admin.ok("POST", "/admin/groups", {"name": "team"}) and admin.ok("PUT", "/admin/groups/team/members", {"add": ["alice"]}))
time.sleep(2)
alice, bob = Web(), Web()
check("users sign in", alice.login("alice", PW["alice"]) and bob.login("bob", PW["bob"]))

name = f"{env['COMPOSE_PROJECT_NAME']}-echo"
subprocess.run(["docker", "rm", "-f", name], capture_output=True)
subprocess.run(["docker", "run", "-d", "--name", name, "--network", f"{env['COMPOSE_PROJECT_NAME']}_front", "--network-alias", "echo.test", "qh-e2e-client", "python3", "-c", ECHO], check=True, capture_output=True)
try:
    wiki = {"id": "wiki", "name": "Team wiki", "upstream": "http://echo.test:8000", "protect": True, "everyone": False, "groups": ["team"]}
    check("only administrators register apps", alice.api("POST", "/admin/apps", wiki)[0] == 403 and alice.get("/admin/apps")[0] == 403)
    for bad in ("http://store:3900", "http://api:8080", "http://127.0.0.1:80", "http://store.qh-e2e_backend:3900"):
        check(f"refuses to publish {bad}", admin.api("POST", "/admin/apps", {**wiki, "upstream": bad})[0] == 400)
    check("refuses the server's own names", admin.api("POST", "/admin/apps", {**wiki, "id": "files"})[0] == 400)
    s, b = admin.api("POST", "/admin/apps", wiki)
    check("register an app", s == 201 and b["app"]["address"] == f"https://{APP}:{WEB}/" and b["secret"] is None, b)
    check("its name resolves", cli("dig", "+short", "-p", str(DNSP), f"@{HOST}", APP)[1].strip() == HOST or eventually(lambda: cli("dig", "+short", "-p", str(DNSP), f"@{HOST}", APP)[1].strip() == HOST, 20))
    check("it is in the portal for the team", [a["id"] for a in alice.get("/apps")[1]] == ["wiki"])
    check("and not for others", bob.get("/apps")[1] == [])
    check("Traefik picks up the route", eventually(lambda: visit("/")[0] == 302))

    s, _, r = visit("/page?x=1")
    to = r.headers.get("Location", "")
    check("a visitor is sent to sign in", s == 302 and to.startswith(f"{ORIGIN}/sso?") and query(to)["rd"] == "/page?x=1", (s, to))
    check("a write without a session is refused", visit("/", method="POST")[0] == 401)
    check("a forged identity does not get in", visit("/", headers={"Remote-User": "admin"})[0] == 302)

    check("the handover needs the page's token", alice.api("POST", "/sso/authorize", {"app": "wiki", "state": "x"}, "wrong")[0] == 403)
    cookie, detail = sign_in_to_app(alice, "/page?x=1")
    check("alice signs in to the app", cookie and detail[0] == 302 and detail[2] == "/page?x=1", detail)
    callback = urllib.parse.urlsplit(detail[3])
    check("the code works once", visit(f"{callback.path}?{callback.query}", detail[4])[0] == 400)
    _, b = alice.api("POST", "/sso/authorize", {"app": "wiki", "state": "a" * 64, "rd": "//evil.example/"})
    u = urllib.parse.urlsplit(b["location"])
    check("the way back stays on the app", query(b["location"])["rd"] == "/" and u.hostname == APP, b)
    check("a code is useless in another browser", visit(f"{u.path}?{u.query}")[0] == 400)

    h = seen(cookie, headers={"Remote-User": "admin", "Remote-Groups": "admins"})
    check("the tool is told who it is", h.get("remote-user") == "alice" and h.get("remote-email") == "alice@example.test" and h.get("remote-name") == "Alice Example", h)
    check("and their groups, not what the browser claims", "team" in h.get("remote-groups", "") and "admins" not in h.get("remote-groups", ""), h)
    # Many tools fold "-" and "_" in header names together.
    FORGED = {"Remote_User": "admin", "Remote_Groups": "admins", "remote_name": "x", "Remote_Email": "x@x"}
    h = seen(cookie, headers=FORGED)
    check("underscore spellings are removed too", h.get("remote-user") == "alice" and not [k for k in h if k.startswith("remote_")], h)
    ip = subprocess.run(["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "%s_backend").IPAddress}}' % env["COMPOSE_PROJECT_NAME"], f"{env['COMPOSE_PROJECT_NAME']}-store-1"], capture_output=True, text=True).stdout.strip()
    for bad in (f"http://{ip}:3900", f"http://[::ffff:{ip}]:3900"):
        s, b = admin.api("POST", "/admin/apps", {**wiki, "id": "sneak", "upstream": bad})
        check(f"refuses a container by address {bad}", ip and s == 400, (s, b))
        admin.api("DELETE", "/admin/apps/sneak")
    check("someone outside the team is refused", sign_in_to_app(bob)[1][:2] == ("authorize", 403))
    check("the main cookie is not an app session", visit("/", alice.cookie)[0] == 302)
    check("routes and checks are not served outside", "routers" not in visit("/internal/routes", host=DOMAIN)[1] and "remote-user" not in str(visit("/sso/forward/wiki", cookie, host=DOMAIN)[2].headers).lower())

    check("remove alice from the team", admin.ok("PUT", "/admin/groups/team/members", {"remove": ["alice"]}))
    check("the app is closed to them", eventually(lambda: visit("/", cookie)[0] == 403, 30))
    admin.ok("PUT", "/admin/groups/team/members", {"add": ["alice"]})
    check("and open again", eventually(lambda: visit("/", cookie)[0] == 200, 30))
    check("signing out closes the app", alice.ok("POST", "/logout") and visit("/", cookie)[0] == 302)
    check("sign in again", alice.login("alice", PW["alice"]))
    cookie = sign_in_to_app(alice)[0]
    mine = [s["id"] for s in admin.get("/admin/sessions")[1]["web"] if s["uid"] == "alice"]
    check("an administrator ending the session closes it", visit("/", cookie)[0] == 200 and all(admin.ok("POST", "/admin/sessions", {"action": "revoke", "id": i}) for i in mine) and visit("/", cookie)[0] == 302)
    check("alice returns", alice.login("alice", PW["alice"]))
    cookie = sign_in_to_app(alice)[0]
    check("disabling the account closes it", alice.cookie and admin.user("alice", disabled=True)[0] in (200, 204) and eventually(lambda: visit("/", cookie)[0] != 200, 30))
    admin.user("alice", disabled=False)
    time.sleep(11)
    check("alice is back", alice.login("alice", PW["alice"]))

    check("turn off sign-in at the proxy", admin.ok("PUT", "/admin/apps/wiki", {**wiki, "protect": False}))
    check("the tool is open", eventually(lambda: visit("/")[0] == 200))
    h = seen("", headers={"Remote-User": "admin", "Remote-Groups": "admins"})
    check("but forged identities never reach it", "remote-user" not in h and "remote-groups" not in h, h)
    h = seen("", headers=FORGED)
    check("in either spelling", not [k for k in h if k.startswith("remote")], h)

    # ---------- OpenID Connect ----------
    back = "https://tracker.example.test/callback"
    s, b = admin.api("POST", "/admin/apps", {"id": "tracker", "name": "Tracker", "url": "https://tracker.example.test", "everyone": True, "redirectUris": [back]})
    check("register an OpenID Connect app", s == 201 and len(b["secret"]) == 64 and "secret" not in b["app"], b)
    secret = b["secret"]
    check("the secret is not readable later", secret not in json.dumps(admin.get("/admin/apps")[1]))
    conf = bob.get("/oidc/.well-known/openid-configuration")[1]
    check("discovery names this server", conf["issuer"] == f"{ORIGIN}/api/oidc" and conf["token_endpoint"] == f"{ORIGIN}/api/oidc/token", conf)

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    ask = {"client_id": "tracker", "redirect_uri": back, "response_type": "code", "scope": "openid profile email", "state": "s 1&x", "nonce": "n-1", "code_challenge": challenge, "code_challenge_method": "S256"}
    s, _, r = Web().raw("GET", "/api/oidc/authorize?" + urllib.parse.urlencode(ask))
    to = r.headers.get("Location", "")
    check("authorize goes to the sign-in screen", s == 302 and to.startswith(f"{ORIGIN}/sso?oidc="), (s, to))
    wanted = query(to)["oidc"]
    s, _, r = Web().raw("GET", "/api/oidc/authorize?" + urllib.parse.urlencode({**ask, "redirect_uri": "https://evil.example/"}))
    check("an unregistered return address is never redirected to", s == 400 and not r.headers.get("Location"), (s, r.headers.get("Location")))

    def code():
        s, b = alice.api("POST", "/oidc/continue", {"query": wanted})
        return query(b["location"]) if s == 200 else {"error": (s, b)}

    def token(fields, basic=secret):
        head = {"Content-Type": "application/x-www-form-urlencoded"}
        if basic:
            head["Authorization"] = "Basic " + base64.b64encode(f"tracker:{basic}".encode()).decode()
        s, data, _ = Web().raw("POST", "/api/oidc/token", urllib.parse.urlencode(fields), head)
        return s, json.loads(data)

    def exchange(c, **change):
        return {"grant_type": "authorization_code", "code": c, "redirect_uri": back, "code_verifier": verifier, **change}

    got = code()
    check("a signed-in user gets a code", got.get("state") == "s 1&x" and got.get("code"), got)
    check("a wrong secret is refused", token(exchange(got["code"]), basic="0" * 64)[0] == 401)
    s, t = token(exchange(got["code"]))
    check("the code buys tokens", s == 200 and t["token_type"] == "Bearer", (s, t))
    check("only once", token(exchange(got["code"]))[1].get("error") == "invalid_grant")
    check("the verifier is checked", token(exchange(code()["code"], code_verifier="x" * 50))[1].get("error") == "invalid_grant")
    s, t2 = token(exchange(code()["code"], client_id="tracker", client_secret=secret), basic=None)
    check("the secret may be in the form", s == 200, t2)

    def unb64(x):
        return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))

    head, claims, sig = t["id_token"].split(".")
    key = bob.get("/oidc/jwks")[1]["keys"][0]
    n, e = (int.from_bytes(unb64(key[k]), "big") for k in ("n", "e"))
    size = (n.bit_length() + 7) // 8
    info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(f"{head}.{claims}".encode()).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
    check("the signature verifies against the published key", json.loads(unb64(head))["kid"] == key["kid"] and pow(int.from_bytes(unb64(sig), "big"), e, n).to_bytes(size, "big") == expected)
    c = json.loads(unb64(claims))
    check("the claims are right", c["iss"] == f"{ORIGIN}/api/oidc" and c["aud"] == "tracker" and c["nonce"] == "n-1" and c["sub"] == "alice" and c["email"] == "alice@example.test" and "team" in c["groups"] and c["exp"] > time.time(), c)

    def userinfo():
        s, data, _ = Web().raw("GET", "/api/oidc/userinfo", headers={"Authorization": f"Bearer {t['access_token']}"})
        return s, data

    check("userinfo answers", userinfo()[0] == 200 and json.loads(userinfo()[1])["preferred_username"] == "alice")
    check("signing out ends the access token", alice.ok("POST", "/logout") and userinfo()[0] == 401)

    check("sign-ins are recorded", any(e.get("action") == "app-sign-in" for e in admin.get("/admin/events")[1]["events"]))
    check("remove the app", admin.ok("DELETE", "/admin/apps/wiki"))
    check("its route goes", eventually(lambda: "Team wiki" not in visit("/")[1] and '"headers"' not in visit("/")[1]))
    check("and its name", eventually(lambda: cli("dig", "+short", "-p", str(DNSP), f"@{HOST}", APP)[1].strip() == "", 20))
finally:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
finish()
