"""Shared helpers for the end-to-end tests. They only ever talk to the throwaway qh-e2e stack."""
import http.client, json, os, ssl, subprocess, sys, time, urllib.parse

STACK = os.environ.get("STACK", "/tmp/qh-e2e")
env = dict(l.split("=", 1) for l in open(f"{STACK}/.env").read().splitlines() if "=" in l and not l.startswith("#"))
assert env["COMPOSE_PROJECT_NAME"] in ("qh-e2e", "qh-up"), "refusing to run against any other stack"
HOST = "127.0.0.1"
WEB, HTTP, SMBP, LDAPSP, DNSP, DOTP = (int(env[k]) for k in ("HTTPS_PORT", "HTTP_PORT", "SMB_PORT", "LDAPS_PORT", "DNS_PORT", "DOT_PORT"))
BASE = env["LDAP_BASE_DN"]
PEOPLE = f"ou=people,{BASE}"
CA = f"{STACK}/certs/ca.crt"
FILES = f"{STACK}/files"
ctx = ssl.create_default_context(cafile=CA)
fails, passes = [], []
os.makedirs(FILES, exist_ok=True)
os.chmod(FILES, 0o777)
open(f"{FILES}/a.txt", "w").write("alice data\n")


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  [{str(detail)[-1500:]}]"), flush=True)
    (passes if cond else fails).append(name)


def finish():
    print(f"\n{len(passes)} passed, {len(fails)} failed: {fails}" if fails else f"\nALL {len(passes)} PASSED")
    sys.exit(1 if fails else 0)


def cli(*cmd):
    p = subprocess.run(["docker", "run", "--rm", "--network", "host", "-v", f"{CA}:/ca.crt:ro", "-v", f"{FILES}:/files",
                        "-e", "LDAPTLS_CACERT=/ca.crt", "qh-e2e-client", *cmd], capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def dx(service, script):
    p = subprocess.run(["docker", "exec", f"{env['COMPOSE_PROJECT_NAME']}-{service}-1", "sh", "-c", script], capture_output=True, text=True, timeout=90)
    return p.returncode, p.stdout + p.stderr


def smb(share, user, pw, command, *extra):
    return cli("smbclient", f"//{HOST}/{share}", "-p", str(SMBP), "-U", f"{user}%{pw}", *extra, "-c", command)


def smb_ok(share, user, pw, command):
    rc, out = smb(share, user, pw, command)
    return rc == 0 and "NT_STATUS" not in out, out


def holder(share, user, pw):
    """An SMB session that stays open."""
    p = subprocess.Popen(["docker", "run", "--rm", "-i", "--network", "host", "qh-e2e-client", "smbclient", f"//{HOST}/{share}",
                          "-p", str(SMBP), "-U", f"{user}%{pw}"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p.stdin.write(b"ls\n")
    p.stdin.flush()
    return p


def ldap_bind(user, pw, dn=None):
    return cli("ldapsearch", "-x", "-H", f"ldaps://{HOST}:{LDAPSP}", "-D", dn or f"uid={user},{PEOPLE}", "-w", pw, "-b", BASE, "-s", "base", "dn")


def ldap_admin(*args):
    return cli("ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-H", f"ldaps://{HOST}:{LDAPSP}", "-D", f"cn=admin,{BASE}", "-w", env["LDAP_ADMIN_PASSWORD"], *args)


class Web:
    """One browser session against the JSON API, through Traefik."""

    def __init__(self):
        self.cookie, self.csrf = "", ""

    def raw(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection(HOST, WEB, context=ctx, timeout=90)
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        if r.getheader("Set-Cookie"):
            self.cookie = r.getheader("Set-Cookie").split(";")[0]
        return r.status, data, r

    def api(self, method, route, body=None, csrf=None, /, **query):
        """Returns (status, parsed JSON or text)."""
        url = "/api" + route + ("?" + urllib.parse.urlencode(query) if query else "")
        h = {"x-csrf": self.csrf if csrf is None else csrf}
        if body is not None:
            h["Content-Type"] = "application/json"
        s, data, _ = self.raw(method, url, None if body is None else json.dumps(body), h)
        try:
            return s, json.loads(data) if data else None
        except ValueError:
            return s, data

    def get(self, route, /, **query):
        return self.api("GET", route, **query)

    def ok(self, method, route, body=None, /, **query):
        s, _ = self.api(method, route, body, **query)
        return 200 <= s < 300

    def login(self, user, pw):
        s, data = self.api("POST", "/login", {"username": user, "password": pw})
        if s != 200:
            return False
        self.csrf = data["csrf"]
        return True

    def names(self, path):
        s, data = self.get("/fs", path=path)
        return (s, [e["name"] for e in data["entries"]]) if s == 200 else (s, [])

    def download(self, path):
        s, data, _ = self.raw("GET", "/api/fs/download?" + urllib.parse.urlencode({"path": path}))
        return s, data

    def upload(self, path, name, content):
        s, _, _ = self.raw("POST", "/api/fs/upload?" + urllib.parse.urlencode({"path": path, "name": name}), content, {"x-csrf": self.csrf})
        return s

    def share(self, path, principal, level, days=None):
        """level: read, modify, full, none (deny) or remove."""
        kind, name = principal.split(":")
        return self.api("PUT", "/fs/security", {"path": path, "kind": kind, "name": name, "level": level, "days": days})

    def user(self, uid, **change):
        return self.api("PATCH", f"/admin/users/{uid}", change)


def admin_session():
    for _ in range(90):
        a = Web()
        try:
            if a.login(env["ADMIN_USER"], env["ADMIN_PASSWORD"]):
                return a
        except OSError:
            pass
        time.sleep(2)
    sys.exit("admin login never succeeded")


def add_user(admin, uid, pw, ou=PEOPLE, name=None, **extra):
    return admin.api("POST", "/admin/users", {"uid": uid, "name": name or uid.title() + " Example", "password": pw, "ou": ou, **extra})


def eventually(fn, secs=40):
    end = time.time() + secs
    while time.time() < end:
        r = fn()
        if r:
            return r
        time.sleep(2)
    return fn()
