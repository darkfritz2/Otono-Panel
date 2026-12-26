package main

// The OWASP Core Rule Set straight from its project, instead of the distribution's older
// package. Each version lies in a folder of its own and one small file says which is loaded,
// so an update, or the way back, is a change of that file. See docs/SECURITY_TOOLS.md.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	crsReleases = "https://api.github.com/repos/coreruleset/coreruleset/releases?per_page=100"
	crsDownload = "https://github.com/coreruleset/coreruleset/releases/download/v%s/coreruleset-%s-minimal.tar.gz"
	// The project's release key, from https://coreruleset.org/security.asc. A file is used only
	// when this key signed it, whoever serves it.
	crsKeyFingerprint = "36006F0E0BA167832158821138EEACA1AB8A6E72"
	modSecurityModule = "/usr/lib64/httpd/modules/mod_security2.so"

	crsBase    = crsDir + "/otono-crs"      // <version>/, custom/, state.json; no *.conf directly in it
	crsInclude = crsDir + "/otono-crs.conf" // present = the rules are on
)

//go:embed crs-release-key.gpg
var crsReleaseKey []byte

// shortcut: major version 4 only, look at the new engine requirements when 5 comes.
var crsVersionRE = regexp.MustCompile(`^4\.(\d{1,3})\.(\d{1,3})$`)

type crsState struct {
	Version  string `json:"version"`
	Previous string `json:"previous"`
}

func crsReadState() crsState {
	raw, _ := os.ReadFile(crsBase + "/state.json")
	include, _ := os.ReadFile(crsInclude)
	return crsParseState(raw, string(include))
}

var crsLoadedRE = regexp.MustCompile(`(?m)^Include ` + crsBase + `/(4\.\d{1,3}\.\d{1,3})/rules/`)

// crsParseState: the include file says which version is loaded; state.json, written a moment
// later, may be behind when the agent was stopped in between.
func crsParseState(raw []byte, include string) (st crsState) {
	if json.Unmarshal(raw, &st) != nil || !crsVersionRE.MatchString(st.Version) {
		st = crsState{}
	}
	if m := crsLoadedRE.FindStringSubmatch(include); m != nil && m[1] != st.Version {
		st = crsState{Version: m[1], Previous: st.Version}
	}
	if !crsVersionRE.MatchString(st.Previous) || !fileExists(filepath.Join(crsBase, st.Previous, "rules")) {
		st.Previous = ""
	}
	return st
}

func crsWriteState(st crsState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(crsBase+"/state.json", raw, 0644)
}

type crsRelease struct {
	Tag        string `json:"tag_name"`
	Name       string `json:"name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// crsNewer compares two versions; anything is newer than a text that is no version.
func crsNewer(a, b string) bool {
	x, y := crsVersionRE.FindStringSubmatch(a), crsVersionRE.FindStringSubmatch(b)
	if x == nil || y == nil {
		return x != nil
	}
	if x[1] != y[1] {
		return atoiOr(x[1]) > atoiOr(y[1])
	}
	return atoiOr(x[2]) > atoiOr(y[2])
}

// crsPick is the newest version of a channel. "lts" takes only releases the project calls LTS
// and stays on the installed line (4.25.x) while that line is an LTS one; a newer LTS line is
// returned apart, because its new rules may block visitors and a person should decide.
func crsPick(releases []crsRelease, channel, installed string) (version, newLine string) {
	inLine := ""
	have := crsVersionRE.FindStringSubmatch(installed)
	for _, r := range releases {
		v := strings.TrimPrefix(r.Tag, "v")
		m := crsVersionRE.FindStringSubmatch(v)
		if m == nil || r.Draft || r.Prerelease || channel == "lts" && !strings.Contains(r.Name, "LTS") {
			continue
		}
		if crsNewer(v, version) {
			version = v
		}
		if channel == "lts" && have != nil && m[1] == have[1] && crsNewer(v, inLine) {
			inLine = v
		}
	}
	if inLine != "" && inLine != version {
		return inLine, version
	}
	return version, ""
}

// crsHostOK: GitHub's own hosts over https only, also after a redirect.
func crsHostOK(u *url.URL) bool {
	host := u.Hostname()
	return u.Scheme == "https" && (host == "github.com" || host == "api.github.com" || strings.HasSuffix(host, ".githubusercontent.com"))
}

// crsGet downloads one file of at most limit bytes.
func crsGet(address string, limit int64) ([]byte, error) {
	client := &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 || !crsHostOK(r.URL) {
			return errors.New("redirect to an unexpected address")
		}
		return nil
	}}
	res, err := client.Get(address)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("download: %s answered %d", res.Request.URL.Hostname(), res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, errors.New("download: the file is larger than expected")
	}
	return body, nil
}

// crsLatest asks the project for the newest versions (see crsPick).
func crsLatest(channel, installed string) (version, newLine string, err error) {
	raw, err := crsGet(crsReleases, 8<<20)
	if err != nil {
		return "", "", err
	}
	var releases []crsRelease
	if err := json.Unmarshal(raw, &releases); err != nil {
		return "", "", fmt.Errorf("release list: %w", err)
	}
	if version, newLine = crsPick(releases, channel, installed); version == "" {
		return "", "", errors.New("the release list names no usable version")
	}
	return version, newLine, nil
}

// crsVerify accepts data only with a signature of the project's release key.
func crsVerify(data, signature []byte) error {
	dir, err := os.MkdirTemp("", "otono-crs-key-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for name, content := range map[string][]byte{"key": crsReleaseKey, "sig": signature, "data": data} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			return err
		}
	}
	out, err := runFor(time.Minute, "gpgv", "--homedir", dir, "--status-fd", "1", "--keyring", dir+"/key", dir+"/sig", dir+"/data")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			// The last field is the primary key, also when a subkey signed.
			if len(f) > 3 && f[0] == "[GNUPG:]" && f[1] == "VALIDSIG" && f[len(f)-1] == crsKeyFingerprint {
				return nil
			}
		}
	}
	return errors.New("the signature of the rule set is not valid; it was not used")
}

// crsUnpack writes the rules of a verified archive to dir, which must not exist yet. Only
// plain files with a known name are written; links and other paths are left out.
func crsUnpack(archive []byte, version, dir string) error {
	zipped, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	// The version is in every path: an older signed release under a new name is refused.
	wanted := regexp.MustCompile(`^coreruleset-` + regexp.QuoteMeta(version) + `/(crs-setup\.conf\.example|LICENSE|rules/[A-Za-z0-9_-]+\.(conf|data))$`)
	if err := os.MkdirAll(dir+"/rules", 0755); err != nil {
		return err
	}
	files := tar.NewReader(io.LimitReader(zipped, 64<<20))
	rules := 0
	for {
		h, err := files.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		m := wanted.FindStringSubmatch(h.Name)
		if m == nil || h.Typeflag != tar.TypeReg {
			continue
		}
		content, err := io.ReadAll(files)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(dir, m[1]), content, 0644); err != nil {
			return err
		}
		if m[2] == "conf" {
			rules++
		}
	}
	example, err := os.ReadFile(dir + "/crs-setup.conf.example")
	if err != nil || rules < 15 || !strings.Contains(string(example), "OWASP_CRS/"+version) {
		return fmt.Errorf("the archive is not a complete rule set %s", version)
	}
	return nil
}

// crsSetupMarkRE is the one action of crs-setup.conf that the version's own file has too: the
// same rule number twice would stop Apache.
var crsSetupMarkRE = regexp.MustCompile(`(?m)^SecAction\s*\\\s*\n\s*"id:900990,[^"]*"`)

// crsCustom makes the administrator's own files, which no update touches, when they are
// missing. What was set in the distribution's package (its folder is live) is taken over.
func crsCustom(live, custom string) error {
	if err := os.MkdirAll(custom, 0755); err != nil {
		return err
	}
	for _, f := range []struct{ name, old, about string }{
		{"setup.conf", "crs-setup.conf", "# Your own settings of the OWASP rule set. They are read after the version's crs-setup.conf.example,\n# which explains each setting: copy what you need from there. Updates leave this file alone.\n"},
		{"before.conf", "activated_rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf", "# Your own exceptions, read before the rules (ctl:ruleRemoveById, ctl:ruleRemoveTargetById, ...).\n# Use rule numbers from 1 to 89999. Updates leave this file alone.\n"},
		{"after.conf", "activated_rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf", "# Your own changes to loaded rules, read after them (SecRuleRemoveById, SecRuleUpdateTargetById, ...).\n# Updates leave this file alone.\n"},
	} {
		path := filepath.Join(custom, f.name)
		if fileExists(path) {
			continue
		}
		content := f.about
		old, err := os.ReadFile(filepath.Join(live, f.old))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		// Version 3 settings do not fit version 4.
		if strings.Contains(string(old), "OWASP CRS ver.4.") {
			content += crsSetupMarkRE.ReplaceAllString(string(old), "")
		}
		if err := writeFileAtomic(path, []byte(content), 0644); err != nil {
			return err
		}
	}
	return nil
}

// crsLimits replaces limits of the distribution's mod_security.conf that break normal sites:
// it refuses uploads over 13 MB and posts over 128 KB, and its rule 200004 refuses every
// request in which some rule gave up on a long text. Rule 941170 takes 10 seconds of CPU for
// 128 KB (four times as long for twice the text), so it is left out for bodies over 16 KB; the
// other script rules still read them.
//
// Rule 90017 lets through what the set refuses at every site and web apps need: PUT, PATCH and DELETE (REST
// interfaces), and the header X-HTTP-Method-Override (the WordPress editor saves every existing post with
// it). It comes before setup.conf, where the administrator's own values win.
// shortcut: the same for every site; make it a setting when a site needs uploads over 128 MB.
//
// Rule 90019 lets what is sent contain HTML: those three rules refuse every page or product with a picture, a
// styled tag or a comment of the WordPress editor. Scripts, event handlers and javascript: links have rules
// of their own, which stay, and a GET is still checked by all of them.
// The fourth, 932370, looks for commands of Windows.
const crsLimits = `SecRequestBodyLimit 134217728
SecRequestBodyNoFilesLimit 1048576
SecPcreMatchLimit 100000
SecPcreMatchLimitRecursion 100000
SecRuleRemoveById 200004
SecRule REQUEST_BODY_LENGTH "@gt 16384" "id:90010,phase:2,pass,nolog,t:none,ctl:ruleRemoveById=941170"
SecAction "id:90017,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE',setvar:'tx.restricted_headers_basic=/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method/ /x-method-override/ /x-middleware-subrequest/ /expect/'"
SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH)$" "id:90019,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=941100,ctl:ruleRemoveById=941160,ctl:ruleRemoveById=941180,ctl:ruleRemoveById=932370"
`

// crsApacheJSON has the rules read JSON as plain text. The ModSecurity of AlmaLinux is built without a JSON
// reader: an attack in JSON would pass, and a type like application/vnd.api+json, for which the set asks
// for that reader, would be refused with 400. After the rules, whose choice it replaces.
// Read this way, the quotation marks, brackets and \u escapes of JSON, and the text behind an &, look like an
// attack to four rules, which are left out (not for a GET, whose address is all there is); 90020 finds the UNION SELECT that one of them would have found.
// shortcut: text escaped as \u0027 is not decoded; OpenLiteSpeed's ModSecurity has a real JSON reader.
const crsApacheJSON = `SecRule REQUEST_HEADERS:Content-Type "@rx ^application/([a-z0-9._+-]+[+])?json" "id:90018,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=URLENCODED,chain"
    SecRule REQUEST_METHOD "!@rx ^(?:GET|HEAD|OPTIONS)$" "t:none,ctl:ruleRemoveById=920540,ctl:ruleRemoveById=942190,ctl:ruleRemoveById=942360,ctl:ruleRemoveById=942550"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/([a-z0-9._+-]+[+])?json" "id:90020,phase:2,deny,status:403,log,msg:'SQL injection in JSON',tag:'attack-sqli',severity:'CRITICAL',t:none,t:lowercase,chain"
    SecRule ARGS|ARGS_NAMES "@rx \bunion\b[\s(]+(?:(?:all|distinct)\b[\s(]+)?select\b" "t:none,t:replaceComments,t:lowercase"
`

func crsIncludeText(version string) string {
	dir, custom := crsBase+"/"+version, crsBase+"/custom"
	return `# Written by Otono Panel (Security > OWASP rule set); changes here are lost.
# Your own settings and exceptions: ` + custom + `/
# When the distribution's mod_security_crs is installed as well, its rules count: both
# together have the same rule numbers twice, and Apache would not start.
<IfFile !` + crsSetup + `>
# Sites set the engine themselves (the WAF switch of the account). phpMyAdmin and webmail do
# not: SQL and HTML mail are their normal traffic, and these rules would block it.
SecRuleEngine Off
` + crsLimits + `Include ` + dir + `/crs-setup.conf.example
Include ` + custom + `/setup.conf
Include ` + custom + `/before.conf
Include ` + dir + `/rules/*.conf
` + crsApacheJSON + `Include ` + custom + `/after.conf
</IfFile>
`
}

// crsProbe is one request a new rule set is tried with.
type crsProbe struct {
	name, method, path, kind, body string
	blocked                        bool
}

const crsForm = "application/x-www-form-urlencoded"

var crsProbes = []crsProbe{
	{"home page", "GET", "/", "", "", false},
	{"shop filter", "GET", "/shop/?orderby=price&min_price=10&max_price=99", "", "", false},
	{"search", "GET", "/?s=blue+shirt+size+42", "", "", false},
	{"comment", "POST", "/wp-comments-post.php", crsForm, "author=Ana&email=ana%40example.com&comment=Thank+you+for+this+article%2C+it+helped+me+a+lot%21&comment_post_ID=12", false},
	{"sign-in", "POST", "/wp-login.php", crsForm, "log=editor&pwd=Correct-Horse-42&wp-submit=Log+In", false},
	{"JSON", "POST", "/wp-json/wp/v2/posts", "application/json", `{"title":"Summer sale","status":"draft","categories":[3,7]}`, false},
	{"saving a post", "PUT", "/wp-json/wp/v2/posts/8", "application/json", `{"title":"Select a colour","content":"<!-- wp:image {\"id\":5} --><figure class=\"wp-block-image\"><img src=\"https://www.example.com/a.png\" alt=\"\"/></figure><!-- /wp:image --><p>It's yours: 50% off \u0219i more & drop us a line</p>"}`, false},
	{"saving a product", "POST", "/wp-admin/post.php", crsForm, "post_title=Lamp&content=%3C%21--+more+--%3E%3Cp+class%3D%22a%22%3E%3Cimg+src%3D%22https%3A%2F%2Fwww.example.com%2Fa.png%22+alt%3D%22%22+%2F%3E%3C%2Fp%3E", false},
	{"GraphQL", "POST", "/graphql", "application/json", `{"query":"{ products(search: \"bag\", pageSize: 3) { items { name sku } } }"}`, false},
	{"JSON of another type", "PATCH", "/jsonapi/node/article/1", "application/vnd.api+json", `{"data":{"type":"node--article","attributes":{"title":"Summer sale"}}}`, false},
	{"SQL injection in JSON", "POST", "/wp-json/wp/v2/posts", "application/json", `{"id":"1' UNION SELECT user_login,user_pass FROM wp_users-- -"}`, true},
	{"SQL injection without quotes in JSON", "POST", "/graphql", "application/json", `{"id":"1 UNION ALL SELECT NULL,NULL,version()"}`, true},
	{"script in JSON", "POST", "/wp-json/wp/v2/comments", "application/json", `{"content":"<img src=x onerror=alert(1)>"}`, true},
	{"upload", "POST", "/wp-admin/async-upload.php", "multipart/form-data; boundary=otonoprobe", "--otonoprobe\r\nContent-Disposition: form-data; name=\"async-upload\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nJPEG\r\n--otonoprobe--\r\n", false},
	{"long post", "POST", "/wp-admin/post.php", crsForm, "content=" + strings.Repeat("A+long+article+about+gardens.+", 10000), false},
	{"attack in a long post", "POST", "/wp-admin/post.php", crsForm, "content=" + strings.Repeat("A+long+article+about+gardens.+", 1000) + "%3Cscript%3Ealert(1)%3C/script%3E", true},
	{"script in a field", "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "", true},
	{"SQL injection", "GET", "/?id=1%27%20UNION%20SELECT%20user_login,user_pass%20FROM%20wp_users--%20-", "", "", true},
	{"file traversal", "GET", "/?page=../../../../etc/passwd", "", "", true},
	{"command injection", "POST", "/contact.php", crsForm, "name=x%3Bcat+%2Fetc%2Fpasswd", true},
}

// crsTry starts an Apache of its own with only the rule set in dir, on a free local port, and
// checks that normal requests pass and known attacks are refused.
func crsTry(dir string) error {
	// Not /tmp: some servers mount it noexec, and a copy of httpd runs from here.
	old, _ := filepath.Glob("/var/lib/otono-crs-try-*") // of a run that was cut off; serverToolMu is held
	for _, o := range old {
		_ = os.RemoveAll(o)
	}
	work, err := os.MkdirTemp("/var/lib", "otono-crs-try-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	apache, err := user.Lookup("apache")
	if err != nil {
		return err
	}
	for _, d := range []string{work, work + "/www", work + "/data"} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
		if err := os.Chmod(d, 0755); err != nil { // the agent's umask is 0077
			return err
		}
	}
	if err := os.Chown(work+"/data", atoiOr(apache.Uid), atoiOr(apache.Gid)); err != nil {
		return err
	}
	if err := writeFileAtomic(work+"/www/index.html", []byte("ok"), 0644); err != nil {
		return err
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	address := free.Addr().String()
	free.Close()
	conf := "ServerRoot /etc/httpd\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nServerName www.example.com\nListen " + address +
		"\nPidFile " + work + "/httpd.pid\nErrorLog " + work + "/error.log\nMutex file:" + work + " default\nTypesConfig /etc/mime.types\nDocumentRoot " + work + "/www\n" +
		"StartServers 1\n<IfModule !mpm_prefork_module>\nServerLimit 1\nThreadsPerChild 8\nMinSpareThreads 8\nMaxSpareThreads 8\nMaxRequestWorkers 8\n</IfModule>\n" +
		"<Directory />\nRequire all granted\nFallbackResource /index.html\n</Directory>\n" +
		"SecRuleEngine On\nSecRequestBodyAccess On\nSecAuditEngine Off\nSecTmpDir " + work + "/data\nSecDataDir " + work + "/data\n" + crsLimits +
		"Include " + dir + "/crs-setup.conf.example\nInclude " + dir + "/rules/*.conf\n" + crsApacheJSON
	if err := os.WriteFile(work+"/httpd.conf", []byte(conf), 0600); err != nil {
		return err
	}
	// A copy without the label of the real program: SELinux would otherwise hold this short
	// test to the web server's own ports and folders.
	if out, err := runFor(time.Minute, "cp", "--no-preserve=all", "/usr/sbin/httpd", work+"/httpd"); err != nil {
		return fmt.Errorf("copy httpd: %s", out)
	}
	if err := os.Chmod(work+"/httpd", 0700); err != nil {
		return err
	}
	if out, err := runFor(time.Minute, work+"/httpd", "-t", "-f", work+"/httpd.conf"); err != nil {
		return fmt.Errorf("Apache does not accept the new rules: %s", lastLines(out, 3))
	}
	server := exec.Command(work+"/httpd", "-DFOREGROUND", "-f", work+"/httpd.conf")
	if err := server.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _ = server.Wait(); close(done) }()
	defer func() {
		_ = server.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = server.Process.Kill()
			<-done
		}
	}()
	for i := 0; ; i++ {
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case <-done:
			i = 100
		case <-time.After(100 * time.Millisecond):
		}
		if i >= 100 {
			text, _ := os.ReadFile(work + "/error.log")
			return fmt.Errorf("the test Apache did not start: %s", lastLines(string(text), 2))
		}
	}
	return crsProbeAll("http://" + address)
}

// crsProbeAll sends the test requests to a server that runs the new rules.
func crsProbeAll(base string) error {
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, p := range crsProbes {
		req, err := http.NewRequest(p.method, base+p.path, strings.NewReader(p.body))
		if err != nil {
			return err
		}
		req.Host = "www.example.com"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		if p.kind != "" {
			req.Header.Set("Content-Type", p.kind)
		}
		res, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("test request %q: %v", p.name, err)
		}
		res.Body.Close()
		switch {
		case p.blocked && res.StatusCode != 403:
			return fmt.Errorf("the new rules let an attack through (%s, answer %d)", p.name, res.StatusCode)
		case !p.blocked && res.StatusCode != 200 && res.StatusCode != 405: // 405: the test page takes no PUT, the rules answer 403
			return fmt.Errorf("the new rules refuse a normal request (%s, answer %d)", p.name, res.StatusCode)
		}
	}
	return nil
}

// crsApacheReady: the panel's own set is written for Apache, which must run and be healthy, so
// that a fault from before is not blamed on the rules.
func crsApacheReady() error {
	if s := currentStack(); s != "apache" && s != "nginx_apache" && s != "openlitespeed" {
		return errors.New("this rule set needs Apache, which does not serve the sites on this web stack")
	} else if s == "openlitespeed" && !fileExists(olsWAFModule) {
		return errors.New("this OpenLiteSpeed has no ModSecurity module; update OpenLiteSpeed first")
	}
	if !fileExists(modSecurityModule) {
		return errors.New("ModSecurity is not installed")
	}
	if out, err := runFor(time.Minute, "systemctl", "is-active", "httpd"); err != nil {
		return fmt.Errorf("Apache is not running (%s)", out)
	}
	if out, err := runFor(time.Minute, "httpd", "-t"); err != nil {
		return fmt.Errorf("the Apache configuration is already invalid; fix it first: %s", lastLines(out, 3))
	}
	return nil
}

// crsActivate loads a version that is on disk ("" = none). On any failure the state before is
// put back. The caller checked crsApacheReady.
func crsActivate(version string) (err error) {
	before, readErr := os.ReadFile(crsInclude)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	restorePackage := func() {}
	defer func() {
		if err == nil {
			return
		}
		if readErr != nil {
			_ = os.Remove(crsInclude)
		} else if werr := writeFileAtomic(crsInclude, before, 0644); werr != nil {
			err = fmt.Errorf("%w; the old rules could not be put back: %v", err, werr)
		}
		restorePackage()
		if out, rerr := runFor(time.Minute, "systemctl", "reload-or-restart", "httpd"); rerr != nil {
			err = fmt.Errorf("%w; Apache did not come back with the old rules: %s", err, lastLines(out, 2))
		}
	}()
	if version == "" {
		if err := os.Remove(crsInclude); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		if err := writeFileAtomic(crsInclude, []byte(crsIncludeText(version)), 0644); err != nil {
			return err
		}
		// After the include, which has no effect while the package is live: at no moment is
		// there neither of the two.
		if fileExists(crsSetup) {
			undo, err := crsRename(false)
			if err != nil {
				return err
			}
			restorePackage = undo
		}
	}
	if out, err := runFor(time.Minute, "httpd", "-t"); err != nil {
		return fmt.Errorf("Apache rejected the configuration: %s", lastLines(out, 3))
	}
	if version != "" {
		// A changed mod_security.conf may not read this folder: the rules would be "on" and
		// protect nothing.
		out, err := runFor(time.Minute, "httpd", "-t", "-D", "DUMP_INCLUDES")
		if err != nil || !strings.Contains(out, crsBase+"/"+version+"/rules/") {
			return errors.New("Apache does not read " + crsInclude + "; check /etc/httpd/conf.d/mod_security.conf")
		}
	}
	if out, err := runFor(time.Minute, "systemctl", "reload", "httpd"); err != nil {
		return fmt.Errorf("reload httpd: %s", lastLines(out, 3))
	}
	time.Sleep(2 * time.Second) // a reload that fails ends the service a moment later
	if out, err := runFor(time.Minute, "systemctl", "is-active", "httpd"); err != nil {
		return fmt.Errorf("Apache stopped after the reload (%s)", out)
	}
	return olsWAFSync() // which leaves nothing changed when it fails
}

// crsRefresh writes the include file again after an update of the panel that changed it.
func crsRefresh() {
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	raw, err := os.ReadFile(crsInclude)
	version := crsReadState().Version
	if err != nil || version == "" || string(raw) == crsIncludeText(version) || crsApacheReady() != nil {
		return
	}
	if err := crsActivate(version); err != nil {
		log.Printf("OWASP rules: %v", err)
	}
}

// crsUpdate installs the newest version of a channel; newLine moves to a newer LTS line. The
// set in use stays on disk for the way back, and a set that is switched off stays off.
func crsUpdate(channel string, newLine bool) error {
	if err := crsApacheReady(); err != nil {
		return err
	}
	status := crsStatus()
	installed, _ := status["version"].(string)
	version, line, err := crsLatest(channel, installed)
	if err != nil {
		return err
	}
	if newLine && line != "" {
		version = line
	}
	st := crsReadState()
	if status["source"] == "panel" && st.Version == version {
		if err := crsWriteState(st); err != nil { // finishes a run that was cut off
			return err
		}
		crsTidy(st)
		return nil
	}
	dir := crsBase + "/" + version
	// A folder gets this name only after the trial run, and the loaded one is never replaced.
	if !fileExists(dir + "/rules") {
		if err := crsFetch(version, dir); err != nil {
			return err
		}
	}
	live := crsDir
	if !fileExists(crsSetup) {
		live = crsDisabled
	}
	if err := crsCustom(live, crsBase+"/custom"); err != nil {
		return err
	}
	if status["installed"] != true || status["enabled"] == true {
		if err := crsActivate(version); err != nil {
			return err
		}
	}
	next := crsState{Version: version, Previous: st.Previous}
	if st.Version != version {
		next.Previous = st.Version
	}
	if err := crsWriteState(next); err != nil {
		return err
	}
	crsTidy(next)
	return nil
}

// crsFetch downloads, verifies and tries a version, and puts it in dir.
func crsFetch(version, dir string) error {
	address := fmt.Sprintf(crsDownload, version, version)
	archive, err := crsGet(address, 8<<20)
	if err != nil {
		return err
	}
	signature, err := crsGet(address+".asc", 64<<10)
	if err != nil {
		return err
	}
	if err := crsVerify(archive, signature); err != nil {
		return err
	}
	fresh := crsBase + "/new"
	if err := os.RemoveAll(fresh); err != nil {
		return err
	}
	defer os.RemoveAll(fresh)
	if err := crsUnpack(archive, version, fresh); err != nil {
		return err
	}
	if err := crsTry(fresh); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil { // of a run that was cut off
		return err
	}
	return os.Rename(fresh, dir)
}

// crsTidy removes what the new set replaced: older versions, and the distribution's package,
// whose next update would bring its rules back in place of ours.
func crsTidy(st crsState) {
	entries, _ := os.ReadDir(crsBase)
	for _, e := range entries {
		if crsVersionRE.MatchString(e.Name()) && e.Name() != st.Version && e.Name() != st.Previous {
			_ = os.RemoveAll(filepath.Join(crsBase, e.Name()))
		}
	}
	if _, err := runFor(time.Minute, "rpm", "-q", "mod_security_crs"); err == nil {
		if out, err := runFor(5*time.Minute, "rpm", "-e", "mod_security_crs"); err != nil {
			log.Printf("remove mod_security_crs: %s", lastLines(out, 2))
		}
	}
}

// crsOwnStatus describes the panel's own set, or nil when there is none.
func crsOwnStatus() map[string]any {
	st := crsReadState()
	if st.Version == "" || !fileExists(modSecurityModule) {
		return nil
	}
	enabled, rules := fileExists(crsInclude), 0
	if enabled {
		files, _ := filepath.Glob(filepath.Join(crsBase, st.Version, "rules", "*.conf"))
		rules = len(files)
	}
	return map[string]any{"installed": true, "source": "panel", "version": st.Version, "previous": st.Previous,
		"enabled": enabled, "activeFiles": rules, "customDir": crsBase + "/custom"}
}
