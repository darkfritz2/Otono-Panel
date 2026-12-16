package api

import (
	"reflect"
	"strings"
	"testing"
)

func TestConvertDatabases(t *testing.T) {
	dbUsers := map[int64]string{1: "src_a", 2: "src_b", 3: "src_b"}
	all := []string{"src_a", "src_b", "src_extra"}
	got, problem := convertDatabases(dbUsers, all, []int64{1}, nil)
	if problem != "" || !reflect.DeepEqual(got, []string{"src_a"}) {
		t.Fatalf("db 1: %v %q", got, problem)
	}
	got, problem = convertDatabases(dbUsers, all, []int64{2, 3}, []string{"src_extra"})
	if problem != "" || !reflect.DeepEqual(got, []string{"src_b", "src_extra"}) {
		t.Fatalf("dbs 2,3: %v %q", got, problem)
	}
	for name, c := range map[string]struct {
		dbs   []int64
		users []string
		want  string
	}{
		"shared user":      {[]int64{2}, nil, "also has a database that stays"},
		"user of staying":  {nil, []string{"src_a"}, "also has a database that stays"},
		"foreign database": {[]int64{9}, nil, "not this account's"},
		"foreign user":     {nil, []string{"other_x"}, "not this account's"},
	} {
		if _, problem := convertDatabases(dbUsers, all, c.dbs, c.users); !strings.Contains(problem, c.want) {
			t.Errorf("%s: %q, want %q", name, problem, c.want)
		}
	}
	if got, problem := convertDatabases(dbUsers, all, nil, nil); problem != "" || len(got) != 0 {
		t.Fatalf("nothing: %v %q", got, problem)
	}
}

func TestConvertUserRE(t *testing.T) {
	for name, ok := range map[string]bool{"abc": true, "a_b9": true, "ab": false, "9ab": false, "Abc": false, "a-b": false, strings.Repeat("a", 33): false} {
		if convertUserRE.MatchString(name) != ok {
			t.Errorf("%q: want %v", name, ok)
		}
	}
}
