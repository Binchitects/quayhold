"""Further domains and their records, as a DNS client sees them."""
from common import *


def dig(name, kind="A", *extra):
    return cli("dig", "@" + HOST, "-p", str(DNSP), *extra, name, kind)[1]


def short(name, kind="A", *extra):
    return dig(name, kind, "+short", *extra).strip()


admin = admin_session()


def add(zone, name, kind, value, **more):
    return admin.api("POST", "/admin/dns", {"zone": zone, "name": name, "kind": kind, "value": value, **more})


s, b = admin.api("POST", "/admin/dns/zones", {"name": "Example.Test."})
check("add a domain", s == 201, b)
check("the same domain again is refused", admin.api("POST", "/admin/dns/zones", {"name": "example.test"})[0] == 400)
check("a domain inside the server's own is refused", admin.api("POST", "/admin/dns/zones", {"name": f"x.{env['DOMAIN']}"})[0] == 400)
check("an invalid domain is refused", admin.api("POST", "/admin/dns/zones", {"name": "bad domain!"})[0] == 400)
for name, kind, value, more in [
    ("@", "A", "192.0.2.10", {}), ("web", "A", "192.0.2.11", {"ttl": 300}), ("www", "CNAME", "web.example.test", {}),
    ("*.apps", "A", "192.0.2.12", {}), ("", "MX", "10 web.example.test", {}), ("_sip._tcp", "SRV", "10 5 5060 web.example.test", {}),
    ("@", "TXT", "k=" + "a" * 600, {}), ("@", "NS", "ns." + env["DOMAIN"], {}),
]:
    s, b = add("example.test", name, kind, value, **more)
    check(f"add {kind} {name or '(domain)'}", s == 201, b)
check("a CNAME beside other records is refused", add("example.test", "web", "CNAME", "x.example.test")[0] == 400)
check("a record beside a CNAME is refused", add("example.test", "www", "A", "192.0.2.13")[0] == 400)
check("a bad SRV value is refused", add("example.test", "s", "SRV", "10 web.example.test")[0] == 400)
check("a TTL out of range is refused", add("example.test", "t", "A", "192.0.2.1", ttl=0)[0] == 400)
check("an unknown zone is refused", add("nothing.test", "a", "A", "192.0.2.1")[0] == 404)
user = add_user(admin, "alice", "Zq7-alice-pass-1")
u = Web()
check("users cannot touch DNS", user[0] == 201 and u.login("alice", "Zq7-alice-pass-1") and u.api("POST", "/admin/dns/zones", {"name": "mine.test"})[0] == 403)

check("the domain itself resolves", eventually(lambda: short("example.test") == "192.0.2.10", 20), dig("example.test"))
check("a CNAME is followed", short("www.example.test").split() == ["web.example.test.", "192.0.2.11"], short("www.example.test"))
check("the TTL is served", "\t300\tIN\tA" in dig("web.example.test", "A", "+noall", "+answer"), dig("web.example.test"))
check("a wildcard answers", short("anything.apps.example.test") == "192.0.2.12", dig("anything.apps.example.test"))
check("MX", short("example.test", "MX") == "10 web.example.test.", short("example.test", "MX"))
check("SRV", short("_sip._tcp.example.test", "SRV") == "10 5 5060 web.example.test.", short("_sip._tcp.example.test", "SRV"))
check("NS", short("example.test", "NS") == f"ns.{env['DOMAIN']}.", short("example.test", "NS"))
check("SOA", short("example.test", "SOA").startswith(f"ns.{env['DOMAIN']}. hostmaster.example.test."), short("example.test", "SOA"))
long = short("example.test", "TXT")
check("long text over EDNS", long.replace('" "', "").strip('"') == "k=" + "a" * 600, long)
check("long text over TCP", "aaaa" in short("example.test", "TXT", "+noedns", "+tcp"))
check("a truncated answer is retried over TCP", "aaaa" in short("example.test", "TXT", "+noedns"), short("example.test", "TXT", "+noedns"))
out = dig("missing.example.test")
check("a missing name is NXDOMAIN with the SOA", "NXDOMAIN" in out and "SOA" in out, out)
out = dig("web.example.test", "AAAA")
check("a missing type is not NXDOMAIN", "NOERROR" in out and "ANSWER: 0" in out, out)
check("over TLS too", cli("dig", "@" + HOST, "-p", str(DOTP), "+tls", "+short", "example.test")[1].strip() == "192.0.2.10")
check("the server's own domain still resolves", short(f"files.{env['DOMAIN']}") == env["LAN_IP"])

s, zone = admin.get("/admin/dns")
check("the list names the domains", zone["zones"] == ["example.test"] and zone["domain"] == env["DOMAIN"], zone)
check("delete a domain", admin.api("DELETE", "/admin/dns/zones/example.test")[0] == 204)
zone = admin.get("/admin/dns")[1]
check("its records are gone", not zone["zones"] and not any(r["name"].endswith("example.test") for r in zone["records"]), zone)
check("it is no longer answered", eventually(lambda: "REFUSED" in dig("web.example.test"), 20), dig("web.example.test"))
finish()
