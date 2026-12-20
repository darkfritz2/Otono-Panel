package containers

import (
	"strconv"
	"strings"
)

// Template is a ready app of the catalogue. It fills in the same form as any other container.
type Template struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	About       string   `json:"about"`
	Note        string   `json:"note"` // what the owner must know before and after the start
	Image       string   `json:"image"`
	Port        int      `json:"containerPort"`
	RunAs       int      `json:"runAs"`
	MinMemoryMB int      `json:"minMemoryMb"`
	MemoryMB    int      `json:"memoryMb"` // suggested
	Env         []Env    `json:"env"`
	Volumes     []Volume `json:"volumes"`
	NoLogin     bool     `json:"noLogin"` // everybody who reaches it can use it: never on a domain
}

// Templates is the catalogue. Images, ports, users and data folders are from each project's own
// Dockerfile and documentation (docs/CONTAINERS.md names them). The projects publish few memory
// figures: the minimums are ours, what the app needs to start and serve one user.
var Templates = []Template{
	{
		Key: "ollama", Name: "Ollama", About: "Runs language models on this server's processor and answers programs over its API.",
		Note: "Without a graphics card answers are slow. A model needs about as much memory as its download is large, plus 1 GB: " +
			"a 1B model about 2 GB, a 3B model 4 GB, a 7B or 8B model 8 GB, a 13B model 16 GB. " +
			"Ollama has no sign-in, so the panel does not put it on a domain: connect another of your apps to it, for example Open WebUI.",
		Image: "docker.io/ollama/ollama:latest", Port: 11434, MinMemoryMB: 2048, MemoryMB: 4096,
		Volumes: []Volume{{"models", "/root/.ollama"}}, NoLogin: true,
	},
	{
		Key: "open-webui", Name: "Open WebUI", About: "A chat page for models in Ollama or behind an OpenAI-compatible API.",
		Note: "The first person who signs up becomes its administrator: open it and make your user right after the start. " +
			"Connect it to your Ollama app below, or add an API key in its settings.",
		Image: "ghcr.io/open-webui/open-webui:main", Port: 8080, MinMemoryMB: 1024, MemoryMB: 2048,
		Volumes: []Volume{{"data", "/app/backend/data"}},
	},
	{
		Key: "n8n", Name: "n8n", About: "Automates work between services, with AI steps, in a visual editor.",
		Note: "It needs a domain with a certificate: its sign-in does not work over plain http. " +
			"The first visitor makes the owner user: open it right after the start.",
		Image: "docker.io/n8nio/n8n:latest", Port: 5678, RunAs: 1000, MinMemoryMB: 512, MemoryMB: 1024,
		// The live updates of the editor come over server-sent events: the Apache stack has no WebSocket.
		Env:     []Env{{Name: "N8N_PUSH_BACKEND", Value: "sse"}},
		Volumes: []Volume{{"data", "/home/node/.n8n"}},
	},
	{
		Key: "flowise", Name: "Flowise", About: "Builds AI agents and chat flows by drawing them.",
		Note:  "The first visitor makes the administrator user: open it right after the start.",
		Image: "docker.io/flowiseai/flowise:latest", Port: 3000, RunAs: 1000, MinMemoryMB: 1024, MemoryMB: 2048,
		Env: []Env{{Name: "DATABASE_PATH", Value: "/home/node/.flowise"}, {Name: "SECRETKEY_PATH", Value: "/home/node/.flowise"},
			{Name: "LOG_PATH", Value: "/home/node/.flowise/logs"}, {Name: "BLOB_STORAGE_PATH", Value: "/home/node/.flowise/storage"}},
		Volumes: []Volume{{"data", "/home/node/.flowise"}},
	},
}

// TemplateByKey finds an entry of the catalogue.
func TemplateByKey(key string) (Template, bool) {
	for _, t := range Templates {
		if t.Key == key {
			return t, true
		}
	}
	return Template{}, false
}

// NoLogin reports whether the app answers everybody: by its entry in the catalogue, or by its image
// when somebody enters that by hand.
func NoLogin(template, image string) bool {
	repo := func(name string) string {
		name, _, _ = strings.Cut(name, "@")
		if slash, colon := strings.LastIndex(name, "/"), strings.LastIndex(name, ":"); colon > slash {
			name = name[:colon]
		}
		return name
	}
	for _, t := range Templates {
		if t.NoLogin && (t.Key == template || repo(t.Image) == repo(image)) {
			return true
		}
	}
	return false
}

// RuntimeEnv is what a template's app must know about its address and the app it is connected to.
// It is worked out at every deploy, so it follows a changed domain. A variable the owner set wins.
func RuntimeEnv(template, domain string, linkPort int, own []Env) []Env {
	add := []Env{}
	if template == "n8n" && domain != "" {
		add = append(add, Env{Name: "WEBHOOK_URL", Value: "https://" + domain + "/"}, Env{Name: "N8N_PROXY_HOPS", Value: "1"})
	}
	if template == "open-webui" && linkPort > 0 {
		add = append(add, Env{Name: "OLLAMA_BASE_URL", Value: "http://127.0.0.1:" + strconv.Itoa(linkPort)})
	}
	out := append([]Env{}, own...)
	for _, e := range add {
		set := false
		for _, o := range own {
			set = set || o.Name == e.Name
		}
		if !set {
			out = append(out, e)
		}
	}
	return out
}
