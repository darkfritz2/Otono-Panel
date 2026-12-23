package main

// Shared calendars and address books, with the sharing Radicale has built in (3.6 and later,
// "[sharing] type = files"): one small file per share says which collection of one login another
// login sees in its own list, read-only or with changes. Radicale reads the files at every
// request, so a share starts and ends without a restart.
//
// The files are Python pickles, so Python writes them, in the one format version it was checked
// with. They belong to root in a folder Radicale can only read: a customer cannot make or change
// a share through Radicale, only through the panel, which knows whose mailbox is whose.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	radicaleConfig = "/etc/radicale/config"
	radicaleShares = "/etc/radicale/shares"
)

var radicaleSharingRE = regexp.MustCompile(`(?m)^\[sharing\][ \t]*$`)

// radicaleSharingText is the same as in deploy/radicale.sh. The customers' own ways to share
// (tokens, maps made over the API) stay off.
const radicaleSharingText = `[sharing]
type = files
database_path = ` + radicaleShares + `
collection_by_map = true
collection_by_token = false
permit_create_map = false
permit_create_token = false
`

// radicaleShareScript reads one JSON request from stdin and prints one JSON answer.
const radicaleShareScript = `
import hashlib, json, os, pickle, sys, time, urllib.parse
q = json.load(sys.stdin)
maps = os.path.join(q["shares"], "map")

def rows():
    for e in os.scandir(maps):
        if e.is_file(follow_symlinks=False):
            with open(e.path, "rb") as f:
                version, row = pickle.load(f)
            if version == "1":
                yield e.path, row

def name(path):
    return path.strip("/").split("/", 1)[-1]

out = {}
if q["op"] == "check":
    from radicale import sharing
    from radicale.sharing import files
    row = ("ShareType", "PathOrToken", "PathMapped", "Conversion", "Owner", "User", "Permissions", "EnabledByOwner",
           "EnabledByUser", "HiddenByOwner", "HiddenByUser", "TimestampCreated", "TimestampUpdated", "Properties", "Actions")
    out["ok"] = files.DB_VERSION == "1" and "map" in sharing.SHARE_TYPES_V1 and sorted(sharing.DB_FIELDS_V1) == sorted(row)
elif q["op"] == "list":
    out["collections"], out["given"], out["received"] = [], [], []
    home = os.path.join(q["root"], q["email"])
    for e in os.scandir(home) if os.path.isdir(home) else []:
        try:
            with open(os.path.join(e.path, ".Radicale.props"), encoding="utf-8") as f:
                props = json.load(f)
        except (OSError, ValueError):
            continue
        if props.get("tag") in ("VCALENDAR", "VADDRESSBOOK"):
            out["collections"].append({"name": e.name, "title": str(props.get("D:displayname") or e.name)[:200],
                                       "contacts": props["tag"] == "VADDRESSBOOK"})
    out["collections"].sort(key=lambda c: c["title"].lower())
    for _, r in rows():
        share = {"collection": name(r["PathMapped"]), "owner": r["Owner"], "with": r["User"], "write": "w" in r["Permissions"],
                 "title": r["Properties"].get("D:displayname", "")}
        if r["Owner"] == q["email"]:
            out["given"].append(share)
        elif r["User"] == q["email"]:
            out["received"].append(share)
elif q["op"] == "set":
    mapped = "/%s/%s/" % (q["email"], q["collection"])
    path = "/%s/shared-%s/" % (q["with"], hashlib.sha256(mapped.encode()).hexdigest()[:20])
    target = os.path.join(maps, urllib.parse.quote(path, safe=""))
    if not q["access"]:
        if os.path.exists(target):
            os.remove(target)
    else:
        now = int(time.time())
        row = {"ShareType": "map", "PathOrToken": path, "PathMapped": mapped, "Owner": q["email"], "User": q["with"],
               "Permissions": "rw" if q["access"] == "write" else "r", "EnabledByOwner": True, "EnabledByUser": True,
               "HiddenByOwner": False, "HiddenByUser": False, "TimestampCreated": now, "TimestampUpdated": now,
               "Properties": {"D:displayname": "%s (%s)" % (q["title"], q["email"])}, "Conversion": "none", "Actions": {}}
        # Made beside the folder Radicale scans and then moved in: it must never read half a file.
        temp = os.path.join(q["shares"], ".new")
        with open(temp, "wb") as f:
            pickle.dump(("1", row), f)
            f.flush()
            os.fsync(f.fileno())
        os.chown(temp, -1, os.stat(maps).st_gid)
        os.chmod(temp, 0o640)
        os.replace(temp, target)
elif q["op"] == "drop":
    gone = lambda login: login == q["email"] or q["email"].startswith("@") and login.endswith(q["email"])
    out["dropped"] = 0
    for path, r in list(rows()):
        if gone(r["Owner"]) or gone(r["User"]):
            os.remove(path)
            out["dropped"] += 1
elif q["op"] == "split":
    moved = lambda login: login.split("@")[-1] in q["domains"]
    out["dropped"] = 0
    for path, r in list(rows()):
        if moved(r["Owner"]) != moved(r["User"]):
            os.remove(path)
            out["dropped"] += 1
print(json.dumps(out))
`

// radicaleShareMu serialises changes to the share files and to Radicale's config.
var radicaleShareMu sync.Mutex

// radicaleSharingOn: Radicale's config has the panel's own sharing section.
func radicaleSharingOn() bool {
	raw, _ := os.ReadFile(radicaleConfig)
	return radicaleSharingRE.Match(raw) && strings.Contains(string(raw), "database_path = "+radicaleShares+"\n")
}

// radicaleScript runs the script. Reading customers' calendars is done as the radicale user, who
// owns those folders and could have put a link there; only the share files are written as root.
func radicaleScript(asRoot bool, request map[string]any) (map[string]any, error) {
	if request["shares"] == nil {
		request["shares"], request["root"] = radicaleShares, radicaleCollections
	}
	args := []string{"/usr/bin/python3", "-c", radicaleShareScript}
	if !asRoot {
		args = append([]string{"/usr/sbin/runuser", "-u", "radicale", "--"}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = "/" // python looks here for modules too
	// Not python3 -I or -s: they also leave out /usr/local, where Radicale is. The empty home does
	// their job: no modules from a user's own folder.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "HOME=/var/empty"}
	cmd.Stdin = bytes.NewReader(mustJSON(request))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("calendar sharing: %s", lastLines(stderr.String(), 1))
	}
	result := map[string]any{}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		return nil, errors.New("calendar sharing: unreadable answer")
	}
	return result, nil
}

// radicaleSharingSupported: the installed Radicale has the sharing this file writes for.
func radicaleSharingSupported() error {
	if !fileExists(radicaleUsers) {
		return errors.New("calendars (Radicale) are not installed on this server")
	}
	if result, err := radicaleScript(false, map[string]any{"op": "check"}); err != nil || result["ok"] != true {
		return errors.New("the installed version of Radicale cannot share calendars in the way the panel knows: update it with deploy/radicale.sh, or wait for a panel update if it is newer")
	}
	return nil
}

func validCollectionName(name string) bool {
	return name != "" && len(name) <= 255 && !strings.HasPrefix(name, ".") && !strings.Contains(name, "/") && !strings.ContainsFunc(name, unicode.IsControl)
}

// calendarShare is the calendar.share op: {action:"list", email}, {action:"set", email,
// collection, with, access:"read"|"write"|""}, for the administrator {action:"enable"}, and from
// the worker {action:"split", domains}: these domains moved to another account, so shares between
// them and the domains that stayed end.
func calendarShare(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "enable" {
		return nil, radicaleSharingEnable()
	}
	if str(payload, "action") == "split" {
		if !fileExists(filepath.Join(radicaleShares, "map")) {
			return nil, nil
		}
		radicaleShareMu.Lock()
		defer radicaleShareMu.Unlock()
		return radicaleScript(true, map[string]any{"op": "split", "domains": payload["domains"]})
	}
	email := strings.ToLower(str(payload, "email"))
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox address")
	}
	if !radicaleSharingOn() {
		reason := ""
		if err := radicaleSharingSupported(); err != nil {
			reason = err.Error()
		}
		return map[string]any{"on": false, "reason": reason}, nil
	}
	if err := radicaleSharingSupported(); err != nil { // an update may have changed the format
		return nil, err
	}
	list, err := radicaleScript(false, map[string]any{"op": "list", "email": email})
	if err != nil || str(payload, "action") != "set" {
		if list != nil {
			list["on"] = true
		}
		return list, err
	}
	with, name, access := strings.ToLower(str(payload, "with")), str(payload, "collection"), str(payload, "access")
	if !validMailAddress(with) || with == email || !validCollectionName(name) || access != "" && access != "read" && access != "write" {
		return nil, errors.New("invalid share")
	}
	title := ""
	if access != "" {
		if err := sameMailOwner(email, with); err != nil {
			return nil, err
		}
		known, _ := list["collections"].([]any)
		for _, c := range known {
			if c, ok := c.(map[string]any); ok && str(c, "name") == name {
				title = str(c, "title")
			}
		}
		if title == "" {
			return nil, errors.New("this calendar no longer exists")
		}
	}
	radicaleShareMu.Lock()
	defer radicaleShareMu.Unlock()
	if _, err := radicaleScript(true, map[string]any{"op": "set", "email": email, "with": with, "collection": name, "access": access, "title": title}); err != nil {
		return nil, err
	}
	return map[string]any{"on": true}, nil
}

// sameMailOwner checks once more what the panel already checked: both mailboxes exist here and
// belong to one account. A mailbox still in /var/vmail does not say whose it is.
func sameMailOwner(a, b string) error {
	_, uidA, dirA, _, okA := mailUserFields(mailUserLine(a))
	_, uidB, dirB, _, okB := mailUserFields(mailUserLine(b))
	if !okA || !okB {
		return errors.New("mailbox not found")
	}
	if mailInHome(dirA) && mailInHome(dirB) && uidA != uidB {
		return errors.New("the two mailboxes belong to different accounts")
	}
	return nil
}

// radicaleDropShares ends every share from or with a deleted mailbox ("@domain": all of a
// domain): a mailbox made later with the same address must not find them.
func radicaleDropShares(target string) {
	if !fileExists(filepath.Join(radicaleShares, "map")) {
		return
	}
	radicaleShareMu.Lock()
	defer radicaleShareMu.Unlock()
	if _, err := radicaleScript(true, map[string]any{"op": "drop", "email": target}); err != nil {
		log.Printf("radicale: shares of %s not removed: %v", target, err)
	}
}

// radicaleSharingEnable adds the sharing section to Radicale's config and restarts Radicale once.
// A config Radicale refuses is never put in place, and one it does not start with is taken back.
func radicaleSharingEnable() error {
	if radicaleSharingOn() {
		return nil
	}
	if err := radicaleSharingSupported(); err != nil {
		return err
	}
	radicaleShareMu.Lock()
	defer radicaleShareMu.Unlock()
	old, err := os.ReadFile(radicaleConfig)
	if err != nil {
		return err
	}
	if radicaleSharingRE.Match(old) {
		return errors.New("/etc/radicale/config has a [sharing] section made by hand: remove it first")
	}
	for _, dir := range []string{radicaleShares, filepath.Join(radicaleShares, "map"), filepath.Join(radicaleShares, "token")} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return err
		}
		if out, err := exec.Command("chown", "root:radicale", dir).CombinedOutput(); err != nil {
			return fmt.Errorf("chown: %s", lastLines(string(out), 1))
		}
		if err := os.Chmod(dir, 0750); err != nil { // the agent's umask is 0077
			return err
		}
	}
	next := radicaleConfig + ".otono-new"
	defer os.Remove(next)
	if err := writeFileAtomic(next, []byte(strings.TrimRight(string(old), "\n")+"\n"+radicaleSharingText), 0644); err != nil {
		return err
	}
	if err := os.Chmod(next, 0644); err != nil {
		return err
	}
	if out, err := runFor(2*time.Minute, "runuser", "-u", "radicale", "--", "/usr/local/bin/radicale", "--config", next, "--verify-sharing"); err != nil {
		return fmt.Errorf("Radicale refuses the new settings, nothing changed: %s", lastLines(out, 2))
	}
	if err := renameSynced(next, radicaleConfig); err != nil {
		return err
	}
	restart := func() error {
		if err := exec.Command("systemctl", "restart", "radicale").Run(); err != nil {
			return err
		}
		time.Sleep(3 * time.Second) // it loads its config and opens its port after systemd calls it started
		return exec.Command("systemctl", "is-active", "--quiet", "radicale").Run()
	}
	if err := restart(); err != nil {
		if werr := writeFileAtomic(radicaleConfig, old, 0644); werr != nil {
			return fmt.Errorf("Radicale did not start, and its old settings could not be put back: %w", werr)
		}
		_ = os.Chmod(radicaleConfig, 0644)
		if restart() != nil {
			return errors.New("Radicale does not start, also not with its old settings: see journalctl -u radicale")
		}
		return errors.New("Radicale did not start with sharing on; its old settings are back")
	}
	return nil
}
