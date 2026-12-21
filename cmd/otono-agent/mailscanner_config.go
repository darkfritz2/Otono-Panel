package main

// The Service and Config parts of the MailScanner page (docs/MAIL_FEATURES.md): the options of the
// installed MailScanner.conf with that file's own explanations, and changing them.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	msConfDir  = "/etc/MailScanner/conf.d"
	msRulesDir = "/etc/MailScanner/rules"
	msTested   = "5.5"
)

type msOption struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Section string `json:"section"`
	Help    string `json:"help"`
	Fixed   string `json:"fixed"` // why it cannot be changed here
}

var (
	msRulerRE     = regexp.MustCompile(`^#\s*[-=]{3,}\s*$`)
	msRuleFileRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)
	msRuleValueRE = regexp.MustCompile(`^%rules-dir%/[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)
	// Options that name a program, folder, user or code, or an action: actions store mail in a folder,
	// forward it or call a function. Whoever sets them decides more than how mail is scored.
	msSystemKeyRE = regexp.MustCompile(`(?i)command|prefix|\bactions?\b|archive|always looked up|director|\bdir\b|\bfile\b|\bpath\b|program|socket|custom|definition|sendmail|\buser\b|\bgroup\b|permission|\bsql\b|\bdb\b|\bdsn\b|password`)
)

// msConfOptions reads every option in the order of the file, each with the comment above it. No
// list of options is kept in the panel, so a new MailScanner brings its own.
func msConfOptions(text string) []msOption {
	options := []msOption{}
	at := map[string]int{}
	section, comment := "", []string{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			comment = nil
		case msRulerRE.MatchString(line):
			// A heading is one line with a ruler below it; inside a longer comment it belongs to the help.
			if text := strings.TrimSpace(strings.Join(comment, "\n")); !strings.Contains(text, "\n") {
				if text != "" {
					section = text
				}
				comment = nil
			}
		case line[0] == '#':
			comment = append(comment, strings.TrimPrefix(strings.TrimLeft(line, "#"), " "))
		default:
			key, value, ok := strings.Cut(line, "=")
			if !ok { // include
				comment = nil
				continue
			}
			o := msOption{Key: strings.TrimSpace(key), Value: strings.TrimSpace(value), Section: section, Help: strings.Trim(strings.Join(comment, "\n"), "\n")}
			comment = nil
			norm := msNorm(o.Key)
			if i, seen := at[norm]; seen { // the last one counts
				options[i].Value = o.Value
				continue
			}
			at[norm] = len(options)
			options = append(options, o)
		}
	}
	return options
}

// Options for how MailScanner runs beside Postfix: Debug ends it after one batch, Delivery Method can
// leave mail lying in the queue, the others belong to other mail servers.
var msRunKeyRE = regexp.MustCompile(`(?i)\bdebug\b|foreground|background|delivery method|lock type|split exim|version number|minimum code|milter|msmail|\bport\b`)

// msValueOK: a value the page writes. A path anywhere in it could point MailScanner at any file, and
// "&" names a Perl function of its own. MailScanner drops a %name% it does not know, so "%x%/home"
// would be a path too. A ruleset is written with its folder's variable.
func msValueOK(value string) bool {
	return msRuleValueRE.MatchString(value) || !strings.HasPrefix(value, "&") && !strings.ContainsAny(strings.ReplaceAll(value, "%org-name%", ""), "/%`|$")
}

var msSecretKeyRE = regexp.MustCompile(`(?i)password|secret|\bdsn\b`)

// msKept are options the panel only relies on: without that header or those checks it no longer sees
// what MailScanner found. Their values stay as the package or the administrator's file has them.
var msKept = map[string]bool{"mailheader": true, "scanmessages": true, "spamchecks": true}

func msNorm(key string) string { return strings.ToLower(msKeyNorm.Replace(key)) }

// msFixed is why an option cannot be changed on the page, or "". overrides maps the options set in
// conf.d to the file that sets them.
func msFixed(o msOption, pinned map[string]bool, overrides map[string]string) string {
	norm := msNorm(o.Key)
	switch {
	case msSecretKeyRE.MatchString(o.Key):
		return "A secret, so its value is not shown: change it in the file, as root."
	case norm == msNorm("%org-name%") || norm == msNorm("Virus Scanning"):
		return "Set it under Service."
	case msKept[norm]:
		return "The panel reads MailScanner's results through this one: change it in the file, as root."
	case pinned[norm]:
		return "The panel sets this one: its message log, quarantine, policies and mail signatures depend on it."
	case strings.HasPrefix(o.Key, "%") || msSystemKeyRE.MatchString(o.Key):
		return "This decides where mail goes, or names a program, folder or user of the server: change it in the file, as root."
	case msRunKeyRE.MatchString(o.Key):
		return "This decides how MailScanner runs, and a wrong value stops the mail: change it in the file, as root."
	case !msValueOK(o.Value): // it could not be set back here either
		return "Its value names a file or has a form this page does not write: change it in the file, as root."
	case overrides[norm] != "":
		return "Set in " + overrides[norm] + ", which counts instead of this file."
	}
	return ""
}

func msOverrides() map[string]string {
	set := map[string]string{}
	files, _ := filepath.Glob(msConfDir + "/*")
	for _, f := range files {
		if raw, err := readNoFollow(f); err == nil {
			for _, o := range msConfOptions(string(raw)) {
				set[msNorm(o.Key)] = f
			}
		}
	}
	return set
}

func msOptionsNow() (string, []msOption, error) {
	raw, err := os.ReadFile(msConf)
	if err != nil {
		return "", nil, errors.New("MailScanner is not installed")
	}
	pinned, overrides := map[string]bool{}, msOverrides()
	for _, kv := range msPinned(msSettings{}, "") {
		pinned[msNorm(kv[0])] = true
	}
	options := msConfOptions(string(raw))
	for i := range options {
		options[i].Fixed = msFixed(options[i], pinned, overrides)
		if msSecretKeyRE.MatchString(options[i].Key) {
			options[i].Value = ""
		}
	}
	return string(raw), options, nil
}

// msConfigView is the "config" action of mail.mailscanner: the options, or the text of one ruleset.
func msConfigView(ruleset string) (map[string]any, error) {
	if ruleset != "" {
		if !msRuleFileRE.MatchString(ruleset) {
			return nil, errors.New("invalid file name")
		}
		raw, err := tailFile(msRulesDir+"/"+ruleset, 128<<10)
		if err != nil {
			return nil, errors.New("this ruleset cannot be read")
		}
		return map[string]any{"name": ruleset, "text": strings.ToValidUTF8(string(raw), "?")}, nil
	}
	_, options, err := msOptionsNow()
	if err != nil {
		return nil, err
	}
	rulesets := []map[string]any{}
	files, _ := os.ReadDir(msRulesDir)
	for _, f := range files {
		if info, err := f.Info(); err == nil && f.Type().IsRegular() && msRuleFileRE.MatchString(f.Name()) {
			rulesets = append(rulesets, map[string]any{"name": f.Name(), "size": info.Size()})
		}
	}
	return map[string]any{"path": msConf, "options": options, "rulesets": rulesets, "newFile": fileExists(msConf + ".rpmnew")}, nil
}

// msCheckChanges turns the page's changes into lines for msConfSet. Only options that are in the
// file, and not fixed, can be changed.
func msCheckChanges(options []msOption, changes map[string]any) ([][2]string, error) {
	if len(changes) == 0 || len(changes) > 200 {
		return nil, errors.New("send 1 to 200 changes")
	}
	list := [][2]string{}
	for key, v := range changes {
		i := slices.IndexFunc(options, func(o msOption) bool { return o.Key == key })
		if i < 0 {
			return nil, fmt.Errorf("MailScanner.conf has no option %.80q", key)
		}
		if options[i].Fixed != "" {
			return nil, fmt.Errorf("%s: %s", key, options[i].Fixed)
		}
		value, ok := v.(string)
		value = strings.TrimSpace(value)
		if !ok || len(value) > 1000 || strings.ContainsFunc(value, func(r rune) bool { return r < 32 || r == 127 || r == 0xFFFD }) {
			return nil, fmt.Errorf("%s: a value is one line of at most 1000 characters", key)
		}
		if !msValueOK(value) {
			return nil, fmt.Errorf("%s: a path or function is not allowed here; name a ruleset as %%rules-dir%%/name.rules", key)
		}
		list = append(list, [2]string{key, value})
	}
	slices.SortFunc(list, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	return list, nil
}

// msChangeOptions writes the changes, lets MailScanner check the file and restarts it when it is on.
// On any failure the old file is back. MailScanner reads the file only when it or one of its
// children starts; a child that starts during the check sees the new values a moment early.
func msChangeOptions(changes map[string]any) error {
	text, options, err := msOptionsNow()
	if err != nil {
		return err
	}
	list, err := msCheckChanges(options, changes)
	if err != nil {
		return err
	}
	next, err := msConfSet(text, list)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(msConf, []byte(next), 0644); err != nil {
		return err
	}
	if err = msLint(); err == nil {
		err = msRestart()
	}
	if err != nil {
		if werr := writeFileAtomic(msConf, []byte(text), 0644); werr != nil {
			return fmt.Errorf("%w; the old configuration could not be put back: %v", err, werr)
		}
		if rerr := msRestart(); rerr != nil {
			return fmt.Errorf("%w; the old configuration is back, but: %v", err, rerr)
		}
		return fmt.Errorf("%w; nothing was changed", err)
	}
	return nil
}

// msRestart restarts MailScanner if the panel has it on. It is never started here otherwise:
// turning it on also moves the mail over (msEnable).
func msRestart() error {
	if !mailScannerEngine() {
		return nil
	}
	msStep("restarting MailScanner")
	if out, err := runFor(2*time.Minute, "systemctl", "restart", msUnit); err != nil {
		return fmt.Errorf("restart: %s", lastLines(out, 2))
	}
	time.Sleep(3 * time.Second)
	if !unitActive(msUnit) {
		return fmt.Errorf("%s did not stay running", msUnit)
	}
	return nil
}
