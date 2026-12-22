package phprt

import "testing"

func TestHandlerFor(t *testing.T) {
	old := elRelease
	defer func() { elRelease = old }()
	for _, c := range []struct{ release, engine, version, want string }{
		{"10.1", "apache", "7.4", FPM}, {"10.1", "nginx", "8.3", FPM},
		{"10.1", "openlitespeed", "7.4", FPM}, {"10.1", "openlitespeed", "8.0", FPM}, {"10.1", "openlitespeed", "8.1", LSPHP},
		{"10.1", "lsws", "7.4", LSPHP}, {"9.6", "openlitespeed", "7.4", LSPHP}, {"", "openlitespeed", "7.4", LSPHP},
	} {
		elRelease = func() string { return c.release }
		if got := HandlerFor(c.engine, c.version); got != c.want {
			t.Errorf("EL %s, %s, PHP %s: %s, want %s", c.release, c.engine, c.version, got, c.want)
		}
	}
	if m := releaseRE.FindStringSubmatch("NAME=x\nVERSION_ID=\"10.1\"\n"); m == nil || m[1] != "10.1" {
		t.Errorf("release: %v", m)
	}
}

func TestINIExtension(t *testing.T) {
	for text, want := range map[string]string{
		"; Enable redis extension module\nextension = redis.so\n": "redis",
		"extension=redis\n": "redis",
		"zend_extension=\"/usr/lib64/php/modules/opcache.so\"\n": "opcache",
		";extension=ldap\nmemory_limit=1M\n":                     "",
	} {
		if got := INIExtension(text); got != want {
			t.Errorf("INIExtension(%q) = %q, want %q", text, got, want)
		}
	}
}
