package containers

import (
	"strings"
	"testing"
)

func good() Spec {
	return Spec{Name: "web", Image: "docker.io/library/nginx:1.27", Port: 80, MemoryMB: 256, CPUPct: 50,
		Env: []Env{{Name: "A", Value: `x"y' $z % ;`}}, Volumes: []Volume{{"data", "/var/lib/data"}, {"cfg", "/home/node/.n8n"}}}
}

func TestValidate(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Spec){
		"name with a line break":    func(s *Spec) { s.Name = "web\nUser=root" },
		"name with a slash":         func(s *Spec) { s.Name = "../web" },
		"image without a registry":  func(s *Spec) { s.Image = "nginx" },
		"image as an option":        func(s *Spec) { s.Image = "--privileged" },
		"image with a space":        func(s *Spec) { s.Image = "docker.io/a b" },
		"image from a file":         func(s *Spec) { s.Image = "docker-archive:/etc/passwd" },
		"image with a specifier":    func(s *Spec) { s.Image = "docker.io/a%n" },
		"port 0":                    func(s *Spec) { s.Port = 0 },
		"user outside the range":    func(s *Spec) { s.RunAs = 70000 },
		"negative user":             func(s *Spec) { s.RunAs = -1 },
		"no memory limit":           func(s *Spec) { s.MemoryMB = 0 },
		"no CPU limit":              func(s *Spec) { s.CPUPct = 0 },
		"variable with a newline":   func(s *Spec) { s.Env = []Env{{Name: "A", Value: "1\nB=2"}} },
		"variable name pass-trough": func(s *Spec) { s.Env = []Env{{Name: "A*", Value: ""}} },
		"variable twice":            func(s *Spec) { s.Env = []Env{{Name: "A"}, {Name: "A"}} },
		"folder that climbs":        func(s *Spec) { s.Volumes = []Volume{{"..", "/data"}} },
		"folder elsewhere":          func(s *Spec) { s.Volumes = []Volume{{"/etc", "/data"}} },
		"mount option":              func(s *Spec) { s.Volumes = []Volume{{"data", "/data:U"}} },
		"mount with a space":        func(s *Spec) { s.Volumes = []Volume{{"data", "/da ta"}} },
		"mount that climbs":         func(s *Spec) { s.Volumes = []Volume{{"data", "/data/../proc"}} },
		"mount on the root":         func(s *Spec) { s.Volumes = []Volume{{"data", "/"}} },
		"mount on /proc":            func(s *Spec) { s.Volumes = []Volume{{"data", "/proc/sys"}} },
		"path twice":                func(s *Spec) { s.Volumes = []Volume{{"a", "/data"}, {"b", "/data"}} },
	} {
		s := good()
		change(&s)
		if s.Validate() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestImageNames(t *testing.T) {
	for image, want := range map[string]string{
		"docker.io/library/nginx":                       "docker.io",
		"ghcr.io/open-webui/open-webui:main":            "ghcr.io",
		"registry.example.com:5000/a/b:1":               "registry.example.com:5000",
		"quay.io/a/b@sha256:" + strings.Repeat("a", 64): "quay.io",
		"localhost/a":                           "",
		"library/nginx":                         "",
		"docker.io/":                            "",
		"docker.io/../x":                        "",
		"docker.io/a:t:u":                       "",
		"docker.io/" + strings.Repeat("a", 260): "",
		"docker.io/a\n":                         "",
	} {
		if got := Registry(image); got != want {
			t.Errorf("Registry(%q) = %q, want %q", image, got, want)
		}
	}
	if FullImage("docker.io/a/b") != "docker.io/a/b:latest" || FullImage("docker.io/a/b:1") != "docker.io/a/b:1" {
		t.Error("the tag is wrong")
	}
	if r, err := Registries("Docker.io, ghcr.io\nghcr.io"); err != nil || len(r) != 2 {
		t.Error(r, err)
	}
	for _, bad := range []string{"", "http://x.io", "a b", "docker.io/x"} {
		if _, err := Registries(bad); err == nil {
			t.Errorf("registries %q accepted", bad)
		}
	}
}

func TestTemplates(t *testing.T) {
	registries, _ := Registries(DefaultRegistries)
	for _, tpl := range Templates {
		s := Spec{Name: tpl.Key, Image: tpl.Image, Port: tpl.Port, RunAs: tpl.RunAs, MemoryMB: tpl.MemoryMB, CPUPct: 100, Env: tpl.Env, Volumes: tpl.Volumes}
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", tpl.Key, err)
		}
		if !strings.Contains(" "+strings.Join(registries, " ")+" ", " "+Registry(tpl.Image)+" ") {
			t.Errorf("%s is not in a registry the panel allows by default", tpl.Key)
		}
		if tpl.MemoryMB < tpl.MinMemoryMB {
			t.Errorf("%s suggests less than it needs", tpl.Key)
		}
	}
	if o, _ := TemplateByKey("ollama"); !o.NoLogin {
		t.Error("Ollama's API has no sign-in")
	}
	if !NoLogin("", "docker.io/ollama/ollama:0.9") || !NoLogin("", "docker.io/ollama/ollama@sha256:"+strings.Repeat("a", 64)) || NoLogin("n8n", "docker.io/n8nio/n8n:latest") {
		t.Error("the image decides too")
	}
	env := RuntimeEnv("open-webui", "", 30001, nil)
	if len(env) != 1 || env[0].Value != "http://127.0.0.1:30001" {
		t.Error(env)
	}
	env = RuntimeEnv("n8n", "a.example", 0, []Env{{Name: "WEBHOOK_URL", Value: "mine"}})
	if len(env) != 2 || env[0].Value != "mine" {
		t.Error(env)
	}
}
