package containers

import (
	"slices"
	"strings"
	"testing"
)

const composeSample = `version: "3.8"
services:
  web:
    image: ghcr.io/acme/shop:1.10
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:3000"
    environment:
      DB_HOST: db
      DB_URL: postgres://shop@db:5432/shop
      MODE: ${MODE:-production}
      PRICE: 5$$
      DEBUG: no
    volumes:
      - ./uploads/images:/app/uploads
    depends_on: [cache, db]
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 512M
  db:   # the database
    image: postgres:16
    user: "999:999"
    expose: ["5432"]
    environment:
    - POSTGRES_PASSWORD=pa ss=1
    - EMPTY=
    volumes:
    - db_data:/var/lib/postgresql/data:rw
    mem_limit: 1g
    cpus: 1.5
  cache:
    image: acme/redis@sha256:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `
    ports:
      - target: 6379
        published: 6379
volumes:
  db_data:
`

func TestParseCompose(t *testing.T) {
	plan, err := ParseCompose(composeSample)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Apps) != 3 || plan.Apps[0].Name != "db" || plan.Apps[1].Name != "cache" || plan.Apps[2].Name != "web" {
		t.Fatalf("order: %+v", plan.Apps)
	}
	db, cache, web := plan.Apps[0], plan.Apps[1], plan.Apps[2]
	if db.Image != "docker.io/library/postgres:16" || db.Port != 5432 || db.RunAs != 999 || db.MemoryMB != 1024 || db.CPUPct != 150 || db.Link != "" ||
		!slices.Equal(db.Env, []Env{{"POSTGRES_PASSWORD", "pa ss=1", true}, {"EMPTY", "", false}}) || !slices.Equal(db.Volumes, []Volume{{"db_data", "/var/lib/postgresql/data"}}) {
		t.Errorf("%+v", db)
	}
	if !strings.HasPrefix(cache.Image, "docker.io/acme/redis@sha256:") || cache.Port != 6379 || cache.MemoryMB != composeMemoryMB || cache.CPUPct != composeCPUPct || len(cache.Notes) != 2 {
		t.Errorf("%+v", cache)
	}
	if web.Image != "ghcr.io/acme/shop:1.10" || web.Port != 3000 || web.MemoryMB != 512 || web.CPUPct != 50 || web.Link != "cache" || !slices.Equal(web.Volumes, []Volume{{"uploads-images", "/app/uploads"}}) ||
		!slices.Equal(web.Env, []Env{{"DB_HOST", "db", false}, {"DB_URL", "postgres://shop@db:5432/shop", true}, {"MODE", "production", false}, {"PRICE", "5$", false}, {"DEBUG", "no", false}}) {
		t.Errorf("%+v", web)
	}
	notes := strings.Join(web.Notes, "\n")
	for _, want := range []string{"Connected to cache", "Not connected to db", "DB_HOST seems to name the service db", "DB_URL seems to name the service db", "starts empty"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note %q in %s", want, notes)
		}
	}
	if !strings.Contains(strings.Join(plan.Notes, "\n"), "Service names do not work as host names") {
		t.Error(plan.Notes)
	}
	if strings.Contains(notes, "pa ss") {
		t.Error("a note repeats a secret")
	}
}

// Every refusal names the key or the value.
func TestComposeRefuses(t *testing.T) {
	service := func(lines ...string) string {
		return "services:\n  app:\n    image: nginx\n    expose: [80]\n    " + strings.Join(lines, "\n    ") + "\n"
	}
	if _, err := ParseCompose(service()); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		service("build: ."):                                                             "build",
		service("privileged: true"):                                                     "privileged",
		service("network_mode: host"):                                                   "network_mode",
		service("networks: [a]"):                                                        "networks",
		service("devices: [/dev/kvm]"):                                                  "devices",
		service("cap_add: [SYS_ADMIN]"):                                                 "cap_add",
		service("env_file: .env"):                                                       "env_file",
		service("secrets: [a]"):                                                         "secrets",
		service("extends: {service: b}"):                                                "extends",
		service("command: sh -c x"):                                                     "command",
		service("security_opt: [label:disable]"):                                        "security_opt",
		service("pid: host"):                                                            "pid",
		service("userns_mode: host"):                                                    "userns_mode",
		service("volumes_from: [b]"):                                                    "volumes_from",
		service("Privileged: true"):                                                     "Privileged",
		"include: [a.yml]\n" + service():                                                "include",
		"networks: {a: }\n" + service():                                                 "networks",
		"secrets: {a: }\n" + service():                                                  "secrets",
		"volumes:\n  a:\n    driver_opts: {o: bind}\n" + service():                      "driver_opts",
		"volumes:\n  a: {external: true}\n" + service():                                 "external",
		service("restart: 'no'"):                                                        "restart",
		service("volumes: ['/etc:/etc']"):                                               "/etc",
		service("volumes: ['/var/run/docker.sock:/x']"):                                 "docker.sock",
		service("volumes: ['../x:/x']"):                                                 "../x",
		service("volumes: ['./a/../../x:/x']"):                                          "./a/../../x",
		service("volumes: ['.:/x']"):                                                    `"."`,
		service("volumes: ['./:/x']"):                                                   "./",
		service("volumes: ['~/x:/x']"):                                                  "~/x",
		service("volumes: ['$$HOME:/x']"):                                               "$HOME",
		service("volumes: ['${HOME:-/etc}:/x']"):                                        "/etc",
		service("volumes: ['./nginx.conf:/etc/nginx.conf']"):                            "single file",
		service("volumes: ['./a:/x:ro']"):                                               "ro",
		service("volumes: ['./a:/x:rw,U']"):                                             "rw,U",
		service("volumes: [/data]"):                                                     "/data",
		service("volumes: ['unknown:/x']"):                                              "unknown",
		service("volumes: ['./a:/proc/x']"):                                             "/proc",
		service("volumes: ['./a:/x', './a:/y']"):                                        "twice",
		service("volumes: ['./a:/x', './a/b:/y']"):                                      "each other",
		service("volumes: [{type: bind, source: /etc, target: /x}]"):                    "bind",
		service("volumes: [{type: bind, source: ./a, target: /x, read_only: true}]"):    "read_only",
		service("volumes: [{type: tmpfs, target: /x}]"):                                 "type",
		service("ports: ['80', '81']"):                                                  "one port",
		service("ports: ['80-90:80-90']"):                                               "80-90",
		service("ports: ['53:53/udp']"):                                                 "tcp",
		service("ports: ['8080:81']"):                                                   "different",
		service("ports: ['99999']"):                                                     "65535",
		service("environment: [HOME]"):                                                  "HOME",
		service("environment: {A: }"):                                                   "A has no value",
		service("environment: {A: $B}"):                                                 "variable B",
		service("environment: {A: '${B}'}"):                                             "variable B",
		service("environment: {A: '${B:?x-y}'}"):                                        "variable B",
		service("environment: {A: '${B:-${C}}'}"):                                       "variable B",
		service("environment: {A: 'x$'}"):                                               "$$",
		service("environment: {A: '1', A: '2'}"):                                        "twice",
		service("environment: [A=1, A=2]"):                                              "twice",
		service("environment: ['A B=1']"):                                               "A B",
		service("mem_limit: 512x"):                                                      "512x",
		service("mem_limit: 1m"):                                                        "memory",
		service("mem_limit: 99999999999999g"):                                           "memory",
		service("cpus: 0"):                                                              "0",
		service("cpus: NaN"):                                                            "NaN",
		service("mem_limit: 1g", "deploy: {resources: {limits: {memory: 1g}}}"):         "twice",
		service("deploy: {replicas: 3}"):                                                "replicas",
		service("deploy: {resources: {reservations: {memory: 1g}}}"):                    "reservations",
		service("deploy: {resources: {limits: {pids: 3}}}"):                             "pids",
		service("depends_on: [b]"):                                                      "b",
		service("depends_on: [app]"):                                                    "app",
		service("depends_on: {app: {condition: service_healthy}}"):                      "service_started",
		service("user: root"):                                                           "user",
		service("user: '1000:0'"):                                                       "user",
		service("user: '-1'"):                                                           "user",
		"services:\n  app:\n    image: nginx\n":                                         "port",
		"services:\n  app:\n    expose: [80]\n":                                         "image",
		"services:\n  app:\n    image: '--privileged'\n    expose: [80]\n":              "image",
		"services:\n  app:\n    image: \"a b\"\n    expose: [80]\n":                     "image",
		"services:\n  a:\n    image: nginx\n    expose: [80]\n":                         "name",
		"services:\n  '../x':\n    image: nginx\n    expose: [80]\n":                    "name",
		"services:\n  a_b: {image: x, expose: [80]}\n  a-b: {image: x, expose: [80]}\n": "same name",
		"services:\n  aa: {image: x, expose: [80], depends_on: [bb]}\n  bb: {image: x, expose: [80], depends_on: [aa]}\n":                   "circle",
		"services:\n  aa: {image: x, expose: [80], volumes: ['v:/x']}\n  bb: {image: x, expose: [80], volumes: ['v:/x']}\nvolumes: {v: }\n": "share",
		"services:\n  app: &a\n    image: nginx\n": "anchors",
		"services: []\n": "no services",
		"- a\n":          "no services",
		"services:\n" + strings.Repeat(" ", MaxComposeBytes): "64 KB",
	} {
		if _, err := ParseCompose(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\nwant %q, got %v", strings.TrimSpace(text), want, err)
		}
	}
}
