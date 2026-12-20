// Package containers holds what the panel and the root agent must agree on about container apps
// (docs/CONTAINERS.md): the checks of every value that reaches a unit file or a command line, and
// the catalogue of ready AI apps. Both sides call Validate: the agent runs as root and does not
// trust what the panel sends.
package containers

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Env is one environment variable. The value of a secret one is write-only in the API.
type Env struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret,omitempty"`
}

// Volume keeps one folder of the container in <home>/containers/<app>/<folder>.
type Volume struct {
	Folder string `json:"folder"`
	Path   string `json:"path"`
}

// Spec is a container app as its owner describes it.
type Spec struct {
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	Port     int      `json:"containerPort"` // inside the container
	RunAs    int      `json:"runAs"`         // the user number inside the container that is the account
	MemoryMB int      `json:"memoryMb"`
	CPUPct   int      `json:"cpuPct"`
	Env      []Env    `json:"env"`
	Volumes  []Volume `json:"volumes"`
}

// DefaultRegistries may be changed by an administrator (setting containers.registries).
const DefaultRegistries = "docker.io ghcr.io quay.io"

const (
	MinMemoryMB = 64
	maxRunAs    = 65000 // inside the 65536 numbers an account has for its containers
)

var (
	nameRE     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`) // the same as the other apps: it is part of the unit name
	registryRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{2,5})?$`)
	// registry/path[:tag][@sha256:digest], the registry always written out: no search in other registries.
	imageRE  = regexp.MustCompile(`^([a-z0-9.-]+(?::[0-9]{2,5})?)/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?$`)
	envRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
	folderRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,30}$`)
	mountRE  = regexp.MustCompile(`^(/[A-Za-z0-9_][A-Za-z0-9._-]*|/\.[A-Za-z0-9_][A-Za-z0-9._-]*)+$`)
)

// ValidName reports whether name can be the name of a container app.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Registry is the registry of a valid image name, "" for an invalid one.
func Registry(image string) string {
	m := imageRE.FindStringSubmatch(image)
	if m == nil || len(image) > 250 || !registryRE.MatchString(m[1]) {
		return ""
	}
	return m[1]
}

// FullImage adds the tag an image name without one means.
func FullImage(image string) string {
	image = strings.TrimSpace(image)
	if m := imageRE.FindStringSubmatch(image); m != nil && m[2] == "" && m[3] == "" {
		return image + ":latest"
	}
	return image
}

// Registries reads the administrator's list: names with spaces, commas or lines between them.
func Registries(text string) ([]string, error) {
	out := []string{}
	for _, r := range strings.FieldsFunc(strings.ToLower(text), func(c rune) bool { return strings.ContainsRune(" ,\r\n\t", c) }) {
		if !registryRE.MatchString(r) {
			return nil, fmt.Errorf("%q is not a registry name such as docker.io", r)
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("keep at least one registry")
	}
	return out, nil
}

// Validate checks every value of a container app. None of them can end a line, a quoted text or an
// argument of the unit file afterwards.
func (s Spec) Validate() error {
	if !nameRE.MatchString(s.Name) {
		return errors.New("name: 2 to 41 lowercase letters, digits and dashes, starting with a letter")
	}
	if Registry(s.Image) == "" {
		return errors.New("image: write the full name with its registry, for example docker.io/library/nginx:1.27")
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("container port: 1 to 65535")
	}
	if s.RunAs < 0 || s.RunAs > maxRunAs {
		return fmt.Errorf("user number in the container: 0 to %d", maxRunAs)
	}
	if s.MemoryMB < MinMemoryMB || s.MemoryMB > 1<<20 {
		return fmt.Errorf("memory: %d MB or more", MinMemoryMB)
	}
	if s.CPUPct < 5 || s.CPUPct > 6400 {
		return errors.New("CPU: 5 to 6400 percent of one core")
	}
	if len(s.Env) > 60 {
		return errors.New("environment: at most 60 variables")
	}
	names := map[string]bool{}
	for _, e := range s.Env {
		if !envRE.MatchString(e.Name) {
			return fmt.Errorf("environment: %q is not a variable name", e.Name)
		}
		if names[e.Name] {
			return fmt.Errorf("environment: %s is there twice", e.Name)
		}
		names[e.Name] = true
		// The file podman reads has one NAME=value per line and no way to write a line break.
		if len(e.Value) > 4000 || strings.ContainsFunc(e.Value, func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }) {
			return fmt.Errorf("environment: the value of %s must be one line of at most 4000 characters", e.Name)
		}
	}
	if len(s.Volumes) > 10 {
		return errors.New("data folders: at most 10")
	}
	folders := map[string]bool{}
	for _, v := range s.Volumes {
		if !folderRE.MatchString(v.Folder) {
			return fmt.Errorf("data folder %q: lowercase letters, digits, - and _", v.Folder)
		}
		if len(v.Path) > 200 || !mountRE.MatchString(v.Path) || path.Clean(v.Path) != v.Path {
			return fmt.Errorf("data folder %s: the path in the container must be a full path such as /data", v.Folder)
		}
		for _, system := range []string{"/proc", "/sys", "/dev", "/run"} {
			if v.Path == system || strings.HasPrefix(v.Path, system+"/") {
				return fmt.Errorf("data folder %s: %s belongs to the container's system", v.Folder, v.Path)
			}
		}
		if folders[v.Folder] || folders[v.Path] {
			return fmt.Errorf("data folder %s: a folder or a path is there twice", v.Folder)
		}
		folders[v.Folder], folders[v.Path] = true, true
	}
	return nil
}
