package api

import "testing"

func TestDatabaseServerCheck(t *testing.T) {
	good := databaseServer{Name: "db1", Host: " DB1.example.net ", User: "otono", Password: `a"b\c`, TLS: true}
	if err := good.check(); err != nil || good.Port != 3306 || good.Host != "db1.example.net" {
		t.Fatalf("%v %+v", err, good)
	}
	for name, change := range map[string]func(*databaseServer){
		"name":     func(d *databaseServer) { d.Name = "a\nb" },
		"host":     func(d *databaseServer) { d.Host = "a b" },
		"option":   func(d *databaseServer) { d.Host = "-oX" },
		"this":     func(d *databaseServer) { d.Host = "127.0.0.2" },
		"port":     func(d *databaseServer) { d.Port = 70000 },
		"user":     func(d *databaseServer) { d.User = "a'b" },
		"password": func(d *databaseServer) { d.Password = "a\nssl=0" },
		"ca":       func(d *databaseServer) { d.TLS, d.CA = false, "x" },
	} {
		d := good
		if change(&d); d.check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPickSignOnServer(t *testing.T) {
	at := map[string]int64{"b": 3}
	for _, c := range []struct {
		choice string
		dbs    []string
		want   int64
	}{{"", nil, 0}, {"", []string{"b", "a"}, 0}, {"", []string{"b"}, 3}, {"3", []string{"a"}, 3}} {
		if got, err := pickSignOnServer(c.choice, c.dbs, at); err != nil || got != c.want {
			t.Errorf("%+v: %d %v", c, got, err)
		}
	}
	for _, bad := range []string{"-1", "x"} {
		if _, err := pickSignOnServer(bad, nil, at); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
