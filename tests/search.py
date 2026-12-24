"""Search across names and contents, and that it never shows what someone may not open."""
import time, zipfile
from common import *

PW = {u: f"Zq7-{u}-pass-1" for u in ("alice", "bob", "carol")}
admin = admin_session()
for u in PW:
    check(f"create {u}", add_user(admin, u, PW[u])[0] == 201)
check("create a team with a folder", admin.ok("POST", "/admin/groups", {"name": "devs", "folder": True}) and admin.ok("PUT", "/admin/groups/devs/members", {"add": ["carol"]}))
time.sleep(3)
alice, bob, carol = Web(), Web(), Web()
check("users sign in", all(w.login(u, PW[u]) for w, u in ((alice, "alice"), (bob, "bob"), (carol, "carol"))))
# Search must not depend on version history.
check("turn version history off", admin.ok("PUT", "/admin/versions", {**admin.get("/admin/versions")[1]["config"], "enabled": False, "minFreePercent": 1}))
H = "homes/alice"


def find(who, q, **more):
    s, b = who.api("POST", "/search", {"q": q, **more})
    return b if s == 200 else {"status": s, "body": b, "results": []}


def paths(who, q, **more):
    return sorted(r["path"] for r in find(who, q, **more)["results"])


def appears(who, q, expected, secs=60):
    return eventually(lambda: paths(who, q) == sorted(expected), secs)


def write(name, data):
    open(f"{FILES}/{name}", "wb").write(data)


def archive(name, member, xml):
    with zipfile.ZipFile(f"{FILES}/{name}", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, xml)


def pdf(word):
    stream = f"BT /F1 12 Tf 72 720 Td ({word}) Tj ET".encode()
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
               b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream", b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, at = b"%PDF-1.4\n", []
    for i, o in enumerate(objects):
        at.append(len(out))
        out += b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n"
    table = b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % a for a in at)
    return out + table + b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % len(out)


write("diary.txt", b"Dear diary, the password of the heart is marmalade.\n")
write("unicode.txt", "Réunion à Zürich — naïve façade\n".encode())
write("binary.bin", b"\0\0hiddenbinaryword\0")
write("big.txt", b"oversizedword\n" + b"x" * (26 << 20))
write("paper.pdf", pdf("pterodactyl"))
write("broken.pdf", b"%PDF-1.4 garbage")
write("broken.docx", b"not a zip at all")
archive("letter.docx", "word/document.xml", "<w:document><w:p><w:r><w:t>wom</w:t></w:r><w:r><w:t>bat</w:t></w:r></w:p></w:document>")
archive("sheet.xlsx", "xl/sharedStrings.xml", "<sst><si><t>axolotl</t></si></sst>")
archive("talk.pptx", "ppt/slides/slide1.xml", "<p:sld><a:p><a:r><a:t>narwhal</a:t></a:r></a:p></p:sld>")
archive("note.odt", "content.xml", "<office:document-content><text:p>quokka</text:p></office:document-content>")
NAMES = ["diary.txt", "unicode.txt", "binary.bin", "big.txt", "paper.pdf", "broken.pdf", "broken.docx", "letter.docx", "sheet.xlsx", "talk.pptx", "note.odt"]
ok, out = smb_ok("home", "alice", PW["alice"], "mkdir Reports; " + "; ".join(f"put /files/{n} {n}" for n in NAMES) + "; put /files/a.txt Reports/Quarterly-report.txt")
check("alice writes files over the network", ok, out)

check("a word inside a file is found", appears(alice, "marmalade", [f"{H}/diary.txt"]), find(alice, "marmalade"))
hit = find(alice, "marmal")["results"][0]
check("by its beginning, with the words around it", "".join(p["text"] for p in hit["snippet"] if p["hit"]) == "marmalade" and "password of the heart" in "".join(p["text"] for p in hit["snippet"]), hit)
check("all words must be there", paths(alice, "diary marmalade password") == [f"{H}/diary.txt"] and paths(alice, "marmalade walrus") == [])
check("part of a name is enough", f"{H}/Reports/Quarterly-report.txt" in paths(alice, "arterly") and f"{H}/Reports" in paths(alice, "report"), paths(alice, "report"))
check("accents do not matter", paths(alice, "zurich facade") == [f"{H}/unicode.txt"], find(alice, "zurich facade"))
for word, name in (("pterodactyl", "paper.pdf"), ("wombat", "letter.docx"), ("axolotl", "sheet.xlsx"), ("narwhal", "talk.pptx"), ("quokka", "note.odt")):
    check(f"text inside {name}", appears(alice, word, [f"{H}/{name}"], 30), find(alice, word))
check("binary and oversized files are found by name only", paths(alice, "hiddenbinaryword") == [] and paths(alice, "oversizedword") == [] and paths(alice, "big.txt") == [f"{H}/big.txt"])
check("damaged files do no harm", paths(alice, "broken") == [f"{H}/broken.docx", f"{H}/broken.pdf"])
check("within one folder", paths(alice, "report", **{"in": f"{H}/Reports"}) == [f"{H}/Reports/Quarterly-report.txt"])
check("too short is refused", alice.api("POST", "/search", {"q": "a"})[0] == 400)
check("punctuation is harmless", find(alice, '")(*:^~ AND OR')["results"] == [] and "status" not in find(alice, '")(*:^~'))
check("signed out, nothing", Web().api("POST", "/search", {"q": "marmalade"})[0] == 401)

# ---------- permissions ----------
nothing = find(bob, "zzzznotthere")
check("someone else finds nothing in a private folder", find(bob, "marmalade") == nothing and find(bob, "diary") == nothing and find(bob, "quarterly") == nothing, find(bob, "marmalade"))
# A private file is replaced and shared at once: its old words must not lead to the new one.
for i in range(4):
    name, secret = f"swap{i}.txt", f"zanzibar{i}"
    alice.upload(H, name, f"private: {secret}\n".encode())
    check(f"the private text of {name} is indexed", appears(alice, secret, [f"{H}/{name}"]))
    alice.upload(H, name, b"public text\n")
    check(f"share {name} right after replacing it", alice.share(f"{H}/{name}", "u:bob", "read")[0] == 204)
    check(f"the old words of {name} find nothing", find(bob, secret)["results"] == [] and find(alice, secret)["results"] == [], (find(bob, secret), find(alice, secret)))
check("share one file", alice.share(f"{H}/diary.txt", "u:bob", "read")[0] == 204)
check("it can then be found", paths(bob, "marmalade") == [f"{H}/diary.txt"] and paths(bob, "diary") == [f"{H}/diary.txt"], find(bob, "marmalade"))
check("and nothing beside it", paths(bob, "wombat") == [] and paths(bob, "quarterly") == [])
check("unshare", alice.share(f"{H}/diary.txt", "u:bob", "remove")[0] == 204)
check("gone at once", find(bob, "marmalade") == nothing)
check("share the folder", alice.share(f"{H}/Reports", "u:bob", "read")[0] == 204)
check("found through the folder", paths(bob, "quarterly") == [f"{H}/Reports/Quarterly-report.txt"], find(bob, "quarterly"))
check("deny it again", alice.share(f"{H}/Reports", "u:bob", "none")[0] == 204 and paths(bob, "quarterly") == [])
write("team.txt", b"the deploy key is in the blue kettle\n")
ok, out = smb_ok("groups", "carol", PW["carol"], "cd devs; put /files/team.txt team.txt")
check("a member writes to the team folder", ok, out)
check("members find it", appears(carol, "kettle", ["groups/devs/team.txt"]), find(carol, "kettle"))
check("others do not", find(bob, "kettle") == nothing and find(alice, "kettle") == nothing)
check("an administrator finds everything", paths(admin, "marmalade") == [f"{H}/diary.txt"] and paths(admin, "kettle") == ["groups/devs/team.txt"])
events = admin.get("/admin/events", action="admin-search")[1]
check("and looking into personal folders is recorded", any(e.get("action") == "admin-search" for e in events["events"]), events)

# ---------- freshness ----------
write("diary2.txt", b"Now it is all about gooseberries.\n")
ok, out = smb_ok("home", "alice", PW["alice"], "put /files/diary2.txt diary.txt")
check("alice rewrites a file", ok, out)
check("the old words go", appears(alice, "marmalade", []), find(alice, "marmalade"))
check("the new ones are found", appears(alice, "gooseberries", [f"{H}/diary.txt"]))
check("rename", alice.ok("POST", "/fs/rename", {"path": f"{H}/diary.txt", "name": "fruit.txt"}))
check("a renamed file is found under its new name only", appears(alice, "gooseberries", [f"{H}/fruit.txt"]) and paths(alice, "diary.txt") == [])
check("delete", alice.ok("POST", "/fs/delete", {"paths": [f"{H}/fruit.txt"]}))
check("a deleted file is gone", appears(alice, "gooseberries", []))
rc, out = dx("api", "stat -c '%a %U' /state/search-v1")
check("only the server can read the index", out.strip() == "700 root", out)
rc, out = dx("api", "rm -rf /state/search-v1/*.store")
subprocess.run(["docker", "restart", f"{env['COMPOSE_PROJECT_NAME']}-api-1"], capture_output=True)
carol = Web()
check("after a damaged index and a restart it is rebuilt", eventually(lambda: carol.login("carol", PW["carol"]) and paths(carol, "kettle") == ["groups/devs/team.txt"], 90), find(carol, "kettle"))
finish()
