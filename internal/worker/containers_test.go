package worker

import (
	"encoding/json"
	"strings"
	"testing"

	"otonopanel/v3/internal/containers"
)

func testForm() ContainerForm {
	return ContainerForm{Spec: containers.Spec{Name: "web", Image: "docker.io/library/nginx:1", Port: 80, MemoryMB: 512, CPUPct: 50}, Domain: "a.example"}
}

func TestCheckContainerForm(t *testing.T) {
	registries := []string{"docker.io"}
	if err := checkContainerForm(testForm(), registries); err != nil {
		t.Fatal(err)
	}
	f := testForm()
	f.Image = "docker.io:443/library/nginx:1" // the port a name without one has
	if err := checkContainerForm(f, registries); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*ContainerForm){
		"registry not allowed, :443":   func(f *ContainerForm) { f.Image = "evil.example:443/a:1" },
		"another port":                 func(f *ContainerForm) { f.Image = "docker.io:5000/a:1" },
		"registry not allowed":         func(f *ContainerForm) { f.Image = "evil.example/a/b:1" },
		"registry that only starts so": func(f *ContainerForm) { f.Image = "docker.io.evil.example/a:1" },
		"unknown template":             func(f *ContainerForm) { f.Template = "x" },
		"less memory than it needs":    func(f *ContainerForm) { f.Template, f.MemoryMB = "flowise", 256 },
		"no sign-in, by template":      func(f *ContainerForm) { f.Template, f.MemoryMB = "ollama", 4096 },
		"no sign-in, by image":         func(f *ContainerForm) { f.Image = "docker.io/ollama/ollama:0.1" },
	} {
		f := testForm()
		change(&f)
		if checkContainerForm(f, registries) == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestContainerLimitsFit(t *testing.T) {
	limit := ContainerLimits{Apps: 2, MemoryMB: 1024, CPUPct: 100}
	s := testForm().Spec
	if err := limit.fits(ContainerLimits{Apps: 1, MemoryMB: 512, CPUPct: 50}, s); err != nil {
		t.Error(err)
	}
	for _, used := range []ContainerLimits{{Apps: 2}, {Apps: 1, MemoryMB: 513}, {Apps: 1, CPUPct: 51}} {
		if limit.fits(used, s) == nil {
			t.Errorf("accepted with %+v used", used)
		}
	}
	if (ContainerLimits{}).fits(ContainerLimits{}, s) == nil {
		t.Error("0 means none")
	}
}

// A secret reaches the agent's order, never the record of a backup.
func TestContainerSecrets(t *testing.T) {
	c := storedContainer{ContainerForm: testForm(), ID: 7, HostPort: 32767}
	c.Env = []containers.Env{{Name: "KEY", Value: "hidden-value", Secret: true}, {Name: "MODE", Value: "plain"}}
	record, _ := json.Marshal(containerRecord(c))
	if strings.Contains(string(record), "hidden-value") || !strings.Contains(string(record), "plain") {
		t.Error(string(record))
	}
	if c.Env[0].Value != "hidden-value" {
		t.Error("the record changed the container itself")
	}
	var back ContainerForm
	if err := json.Unmarshal(record, &back); err != nil || back.Name != "web" || back.Port != 80 || back.MemoryMB != 512 || back.CPUPct != 50 || len(back.Env) != 2 || back.Domain != "a.example" {
		t.Errorf("%+v %v", back, err)
	}
	if _, err := containerOrder(c, "alice", "/home/alice", false); err != nil {
		t.Error(err)
	}
	c.Env[0].Value = ""
	if _, err := containerOrder(c, "alice", "/home/alice", false); err == nil {
		t.Error("starts without its secret")
	}
	if a, b := containerSecret(1), containerSecret(2); a == b || a >= -1<<32 {
		t.Error("the seal numbers can meet others")
	}
}
