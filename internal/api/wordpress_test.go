package api

import (
	"strings"
	"testing"
)

func TestWordPressDirectoryListing(t *testing.T) {
	items, err := wpParseListing([]byte(`{"info":{},"plugins":[
		{"slug":"shop","name":"Shop &amp; <b>Pay</b>","version":"1.2","short_description":"`+strings.Repeat("x", 500)+`","rating":96,"num_ratings":10,"active_installs":5000,"requires_php":false},
		{"slug":"../evil","name":"x"},{"slug":7}]}`), "plugin")
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	if x := items[0]; x.Name != "Shop & Pay" || x.RequiresPHP != "" || x.Installs != 5000 || len([]rune(x.Description)) != 201 {
		t.Errorf("%+v", x)
	}
	for _, bad := range []string{"", "null", "[]", `{"error":"x"}`, `{"plugins":{}}`} {
		if items, err := wpParseListing([]byte(bad), "plugin"); err == nil && len(items) > 0 {
			t.Errorf("%q gives %v", bad, items)
		}
	}
}

func TestWordPressFolder(t *testing.T) {
	for _, good := range []string{"shop", "a/b", "shop-2.0"} {
		if !wpFolderRE.MatchString(good) {
			t.Errorf("%q is refused", good)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/..", "../a", "a//b", "/a", ".ssh", "a/.well-known", "a b", "a\nb"} {
		if wpFolderRE.MatchString(bad) {
			t.Errorf("%q is taken", bad)
		}
	}
}

func TestWordPressIsCopy(t *testing.T) {
	if !wordpressIsCopy(5, "") || !wordpressIsCopy(0, "wpstg_zz_1") || wordpressIsCopy(0, "wp_zz_1") || wordpressIsCopy(0, "") {
		t.Error("a site is a copy when it names its original or has a copy's database")
	}
}

// The password of a site's user must never reach the audit log, whose fields come from this table.
func TestWordPressActionsNotePasswords(t *testing.T) {
	for action, fields := range wpActions {
		for _, field := range fields {
			if strings.Contains(strings.ToLower(field), "password") {
				t.Errorf("%s notes %s", action, field)
			}
		}
	}
}
