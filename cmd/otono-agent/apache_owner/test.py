#!/usr/bin/python3
"""Race test of mod_otono_owner: a separate Apache on a loopback port, with and without the module.

    python3 test.py mod_otono_owner.so [seconds]      as root, on a server with httpd

It uses its own folder and two user ids that no account has, and removes the folder at the end."""
import http.client, os, shutil, socket, subprocess, sys, tempfile, threading, time

ME, OTHER, SECRET, PORT = 61001, 61002, b"SECRET-OF-THE-OTHER-ACCOUNT", 18099
module, seconds = os.path.abspath(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) > 2 else 12
base = tempfile.mkdtemp(prefix="zz-owner-", dir="/var/tmp")
os.chmod(base, 0o755)
os.umask(0o022)


def put(path, data, uid, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)
    os.chown(path, uid, uid)


web, other = base + "/home/me/public_html", base + "/home/other/public_html"
put(web + "/own.txt", b"own", ME)
put(web + "/big.bin", b"x" * (40 << 20), ME)
put(web + "/ssi.shtml", b'before<!--#include virtual="/foreign.txt" -->after', ME)
put(web + "/ssi-own.shtml", b'before<!--#include virtual="/own.txt" -->after', ME)
put(web + "/root.txt", b"root", 0)
put(web + "/foreign.txt", SECRET, OTHER)
put(web + "/err/foreign.txt", SECRET, OTHER)
put(web + "/err/.htaccess", b"ErrorDocument 403 /err/foreign.txt\n", ME)
put(other + "/secret.txt", SECRET, OTHER)
# Folder listings: the header is plain text, by its extension or by ForceType.
put(web + "/list/.htaccess", b"Options +Indexes\nHeaderName /own.txt\nReadmeName a.html\n", ME)
put(web + "/list/a.html", b"<p>own-html", ME)
put(web + "/list/entry.txt", b"x", ME)
put(web + "/list2/.htaccess", b"Options +Indexes\nHeaderName /foreign.txt\nReadmeName /foreign.txt\n", ME)
put(web + "/list3/.htaccess", b"Options +Indexes\nReadmeName README.html\n<Files README.html>\nForceType text/plain\n</Files>\n", ME)
put(web + "/list3/README.html", SECRET, OTHER)
put(web + "/race/.htaccess", b"Options +Indexes\nHeaderName /a\n<Files a>\nForceType text/plain\n</Files>\n", ME)
put(web + "/.htaccess", b"<Files a>\nForceType text/plain\n</Files>\n", ME)
put(base + "/plain/foreign.txt", b"plain host", OTHER)
put(base + "/hidden.txt", SECRET, 0, 0o640)
os.link(base + "/hidden.txt", web + "/hidden.txt")
os.chown(base + "/hidden.txt", 0, int(subprocess.check_output(["id", "-g", "apache"])))
for d, uid in ((base + "/home/me", ME), (web, ME), (web + "/err", ME), *((web + d, ME) for d in ("/list", "/list2", "/list3", "/race")), (base + "/home/other", OTHER), (other, OTHER)):
    os.chown(d, uid, uid)

conf = f"""ServerRoot /etc/httpd
Include conf.modules.d/*.conf
Listen 127.0.0.1:{PORT}
User apache
Group apache
PidFile {base}/pid
ErrorLog {base}/error.log
ServerName test
TypesConfig /etc/mime.types
AddOutputFilter INCLUDES .shtml
AddOutputFilterByType DEFLATE text/plain
EnableSendfile on
<Directory />
    Require all denied
</Directory>
<VirtualHost 127.0.0.1:{PORT}>
    ServerName site.test
    DocumentRoot {web}
    <Directory {web}>
        Options +SymLinksIfOwnerMatch +IncludesNOEXEC
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
<VirtualHost 127.0.0.1:{PORT}>
    ServerName plain.test
    DocumentRoot {base}/plain
    <Directory {base}/plain>
        Require all granted
    </Directory>
</VirtualHost>
"""


def get(path, host="site.test", headers={}, method="GET"):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    c.request(method, path, headers={"Host": host, **headers})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


def start(with_module):
    text = conf + (f"LoadModule otono_owner_module {module}\nOtonoOwnerCheck {base}/home\n" if with_module else "")
    with open(base + "/httpd.conf", "w") as f:
        f.write(text)
    p = subprocess.Popen(["httpd", "-f", base + "/httpd.conf", "-DFOREGROUND"])
    for _ in range(100):
        if p.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", PORT), 1).close()
            return p
        except OSError:
            time.sleep(0.1)
    p.terminate()
    raise SystemExit(open(base + "/error.log").read())


SWAP = """
import ctypes, os, sys
os.setgid(%d); os.setuid(%d); os.chdir(sys.argv[1])
[os.unlink(n) for n in "ab" if os.path.lexists(n)]
open("a", "w").write("own"); os.symlink(sys.argv[2], "b")
rename = ctypes.CDLL(None).renameat2
while True: rename(-100, b"a", -100, b"b", 2)
""" % (ME, ME)


def race(path):
    """The account swaps its own file and a link to the other's; visitors ask for it all the time."""
    count, stop = {"leaks": 0, "requests": 0, "own": 0}, time.time() + seconds
    lock = threading.Lock()
    swapper = subprocess.Popen([sys.executable, "-c", SWAP, web, other + "/secret.txt"])

    def visit():
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        while time.time() < stop:
            try:
                c.request("GET", path, headers={"Host": "site.test"})
                body = c.getresponse().read()
            except (http.client.HTTPException, OSError):
                c.close()
                continue
            with lock:
                count["requests"] += 1
                # The length was read before the swap: only the first bytes may arrive.
                count["leaks"] += SECRET[:3] in body
                count["own"] += b"own" in body

    threads = [threading.Thread(target=visit) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    check("the swap ran all the time", swapper.poll(), None)
    swapper.kill()
    swapper.wait()
    return count


failed = []


def check(name, got, want):
    ok = want(got) if callable(want) else got == want
    print("ok  " if ok else "FAIL", name, "" if ok else repr(got)[:200])
    ok or failed.append(name)


try:
    for with_module in (False, True):
        print("--- with the module" if with_module else "--- without the module")
        p = start(with_module)
        try:
            check("own file", get("/own.txt"), (200, b"own"))
            check("own file, compressed", get("/own.txt", headers={"Accept-Encoding": "gzip"})[0], 200)
            check("large file", get("/big.bin"), lambda r: r[0] == 200 and len(r[1]) == 40 << 20)
            check("part of a large file", get("/big.bin", headers={"Range": "bytes=5-9"}), (206, b"xxxxx"))
            check("public file of root", get("/root.txt"), (200, b"root"))
            check("SSI with an own file", get("/ssi-own.shtml"), (200, b"beforeownafter"))
            check("a host outside the homes", get("/foreign.txt", "plain.test"), (200, b"plain host"))
            check("listing with own texts", get("/list/")[1], lambda b: b"own" in b and b"own-html" in b and b"entry.txt" in b)
            if with_module:
                check("listing hides a foreign header", get("/list2/"), lambda r: r[0] == 200 and SECRET not in r[1])
                check("listing hides a foreign readme", get("/list3/"), lambda r: r[0] == 200 and SECRET not in r[1])
                for path in ("/foreign.txt", "/hidden.txt", "/err/foreign.txt"):
                    for headers in ({}, {"Accept-Encoding": "gzip"}, {"Range": "bytes=0-3"}):
                        check(f"refused {path} {headers}", get(path, headers=headers), lambda r: r[0] == 403 and SECRET[:4] not in r[1])
                check("refused HEAD", get("/foreign.txt", method="HEAD")[0], 403)
                check("SSI with a foreign file shows nothing", get("/ssi.shtml")[1], lambda b: SECRET not in b)
            else:
                check("listing shows a foreign header", get("/list2/")[1], lambda b: SECRET in b)
                check("listing shows a foreign readme", get("/list3/")[1], lambda b: SECRET in b)
                check("the foreign file goes out", get("/foreign.txt")[1], SECRET)
                check("the hidden file goes out", get("/hidden.txt")[1], SECRET)
            for path in ("/a", "/race/"):
                got = race(path)
                print("    race:", path, got)
                check("race " + path, got["leaks"], 0 if with_module else (lambda n: n > 0))
                check("own file served during the race", got["own"], lambda n: n > 0)
            check("still answers", get("/own.txt"), (200, b"own"))
        finally:
            p.terminate()
            p.wait()
        log = open(base + "/error.log").read()
        check("no crash", "exit signal" in log, False)
finally:
    shutil.rmtree(base)
print("FAILED: " + ", ".join(failed) if failed else "PASS")
sys.exit(bool(failed))
