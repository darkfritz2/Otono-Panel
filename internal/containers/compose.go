package containers

// Compose files. The panel does not run compose: it turns the services of a file into containers of
// its own (docs/CONTAINERS.md, "Compose files"). A key that is not in this file's lists is refused by
// name, because leaving one out would start something else than the file says.

import (
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	MaxComposeBytes    = 64 << 10
	maxComposeServices = 20
	composeMemoryMB    = 256 // for a service that names no limit
	composeCPUPct      = 50
)

// ComposeApp is one service as a container. Link is the name of the container it connects to.
type ComposeApp struct {
	Spec
	Service string   `json:"service"`
	Link    string   `json:"link"`
	Notes   []string `json:"notes"`
}

// ComposePlan is what a compose file becomes: the containers in the order they start.
type ComposePlan struct {
	Apps  []ComposeApp `json:"apps"`
	Notes []string     `json:"notes"`
}

var (
	composeVarRE    = regexp.MustCompile(`^\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^${}]*))?\}`)
	composeNameRE   = regexp.MustCompile(`^\$?\{?([A-Za-z_][A-Za-z0-9_]*)`)
	composeSizeRE   = regexp.MustCompile(`^([0-9]{1,15})([bkmg]?)b?$`)
	composeSecretRE = regexp.MustCompile(`(?i)(PASS|PWD|SECRET|TOKEN|CREDENTIAL|(^|_)KEY|API_?KEY|PRIVATE|(DATABASE|DB|REDIS|MONGO|AMQP)_UR[IL])`)
	composePortRE   = regexp.MustCompile(`^(?:(?:([0-9.]+|\[[0-9a-f:]+\]):)?([0-9]*):)?([0-9]{1,5})(?:/([a-z]+))?$`)
	composeNamedRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

// composeWhy explains the refusal of keys people use most.
var composeWhy = map[string]string{
	"build":        "images are not built here: build and push the image, then name it with image",
	"privileged":   "a container never gets rights on the server",
	"network_mode": "a container always has its own network",
	"networks":     "a container always has its own network",
	"devices":      "a container gets no device of the server",
	"cap_add":      "a container never gets more rights",
	"env_file":     "write the variables under environment",
	"secrets":      "write the value under environment and mark it as secret afterwards",
	"configs":      "put the file in a kept folder instead",
	"extends":      "write the service out",
	"include":      "write the services out in this file",
	"command":      "the image's own command runs",
	"entrypoint":   "the image's own command runs",
	"healthcheck":  "health checks are not run here",
	"links":        "use depends_on",
}

func composeRefuse(where, key string, line int) error {
	why := composeWhy[key]
	if why == "" {
		why = "remove it when the program works without it"
	}
	return fmt.Errorf("line %d: %s: the key %s is not supported: %s", line, where, key, why)
}

// ParseCompose turns the text of a compose file into containers. Everything in the plan passed
// Validate; the package's limits, the registries and the names in use are the caller's to check.
func ParseCompose(text string) (ComposePlan, error) {
	plan := ComposePlan{Apps: []ComposeApp{}, Notes: []string{}}
	if len(text) > MaxComposeBytes {
		return plan, fmt.Errorf("the file is larger than %d KB", MaxComposeBytes>>10)
	}
	root, err := parseYAML(text)
	if err != nil {
		return plan, err
	}
	if root.kind != yamlMap {
		return plan, errors.New("this is not a compose file: it has no services")
	}
	c := composeReader{volumes: map[string]bool{}, usedBy: map[string]string{}}
	var services *yamlNode
	for i, key := range root.keys {
		n := root.items[i]
		switch {
		case key == "services":
			services = n
		case key == "volumes":
			if err := c.namedVolumes(n); err != nil {
				return plan, err
			}
		case key == "version" || key == "name" || strings.HasPrefix(key, "x-"): // compose itself runs nothing from these
		default:
			return plan, composeRefuse("the file", key, n.line)
		}
	}
	if services == nil || services.kind != yamlMap || len(services.keys) == 0 {
		return plan, errors.New("the file has no services")
	}
	if len(services.keys) > maxComposeServices {
		return plan, fmt.Errorf("the file has more than %d services", maxComposeServices)
	}
	names, depends := map[string]string{}, map[string][]string{} // by service
	apps := map[string]ComposeApp{}
	for i, service := range services.keys {
		app, after, err := c.service(service, services.items[i])
		if err != nil {
			return plan, err
		}
		for other, name := range names {
			if name == app.Name {
				return plan, fmt.Errorf("the services %s and %s would have the same name here: %s", other, service, name)
			}
		}
		names[service], depends[service], apps[service] = app.Name, after, app
	}
	for _, service := range services.keys {
		for _, d := range depends[service] {
			if names[d] == "" || d == service {
				return plan, fmt.Errorf("service %s: depends_on names %s, which is not another service of the file", service, d)
			}
		}
	}
	order, err := composeOrder(services.keys, depends)
	if err != nil {
		return plan, err
	}
	for _, service := range order {
		app := apps[service]
		if d := depends[service]; len(d) > 0 {
			app.Link = names[d[0]]
			app.Notes = append(app.Notes, fmt.Sprintf("Connected to %s: it reaches that one on 127.0.0.1 and the port shown in the list of containers, not as %s.", app.Link, d[0]))
			if len(d) > 1 {
				app.Notes = append(app.Notes, fmt.Sprintf("Not connected to %s: a container connects to one other. They only start before it.", strings.Join(d[1:], ", ")))
			}
		}
		for _, e := range app.Env {
			for _, other := range services.keys {
				if other != service && composeNames(e.Value, other) {
					app.Notes = append(app.Notes, fmt.Sprintf("%s seems to name the service %s, which does not work here: change it after the import.", e.Name, other))
				}
			}
		}
		plan.Apps = append(plan.Apps, app)
	}
	if len(plan.Apps) > 1 {
		plan.Notes = append(plan.Notes, "Service names do not work as host names here. Each container has its own network. One that depends on another reaches it on 127.0.0.1 and the port the panel gives that one. "+
			"The port is known after the import: enter it then under Change.")
	}
	plan.Notes = append(plan.Notes, "Published ports are not opened on the server: choose a domain for a container under Change to show it on the web.")
	return plan, nil
}

// composeNames reports whether a value uses a service as a host: alone, or before a port or a path.
func composeNames(value, service string) bool {
	for rest := value; ; {
		i := strings.Index(rest, service)
		if i < 0 {
			return false
		}
		before, after := byte(0), rest[i+len(service):]
		if i > 0 {
			before = rest[i-1]
		}
		starts := before == 0 || strings.IndexByte("/@, =", before) >= 0
		beforePort := strings.HasPrefix(after, ":") && len(after) > 1 && after[1] >= '0' && after[1] <= '9'
		alone := after == "" && before == 0
		beforePath := strings.HasPrefix(after, "/") && before != 0
		if starts && (beforePort || alone || beforePath) {
			return true
		}
		rest = rest[i+1:]
	}
}

// composeOrder sorts the services so that each comes after the ones it depends on, and otherwise as
// in the file.
func composeOrder(services []string, depends map[string][]string) ([]string, error) {
	order := []string{}
	for len(order) < len(services) {
		found := false
		for _, s := range services {
			if !slices.Contains(order, s) && !slices.ContainsFunc(depends[s], func(d string) bool { return !slices.Contains(order, d) }) {
				order, found = append(order, s), true
				break
			}
		}
		if !found {
			return nil, errors.New("depends_on goes in a circle")
		}
	}
	return order, nil
}

type composeReader struct {
	volumes map[string]bool   // the named volumes of the file
	usedBy  map[string]string // a volume or folder of the file: the service that keeps it
}

func (c composeReader) namedVolumes(n *yamlNode) error {
	if n.kind == yamlNull {
		return nil
	}
	if n.kind != yamlMap {
		return yamlError(n.line, "volumes: expected names, each with a colon")
	}
	for i, name := range n.keys {
		if v := n.items[i]; v.kind == yamlMap && len(v.keys) > 0 {
			return composeRefuse("volume "+name, v.keys[0], v.items[0].line)
		} else if v.kind != yamlNull && v.kind != yamlMap {
			return yamlError(v.line, "volume %s: expected nothing after the colon", name)
		}
		c.volumes[name] = true
	}
	return nil
}

func (c composeReader) service(service string, n *yamlNode) (app ComposeApp, after []string, err error) {
	where := "service " + service
	name := strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(service))
	app = ComposeApp{Service: service, Notes: []string{}, Spec: Spec{Name: name, Env: []Env{}, Volumes: []Volume{}}}
	if n.kind != yamlMap {
		return app, nil, yamlError(n.line, "%s: expected its settings", where)
	}
	var exposed int
	var image string
	for i, key := range n.keys {
		v := n.items[i]
		var err error
		switch key {
		case "image":
			image, err = composeText(v)
			app.Image = composeImage(image)
		case "ports":
			app.Port, err = composePorts(v)
		case "expose":
			exposed, err = composePorts(v)
		case "environment":
			app.Env, err = composeEnv(v)
		case "volumes":
			app.Volumes, err = c.serviceVolumes(service, v, &app)
		case "mem_limit":
			err = composeOnce(&app.MemoryMB, v, composeMemory)
		case "cpus":
			err = composeOnce(&app.CPUPct, v, composeCPU)
		case "deploy":
			err = composeDeploy(&app, where, v)
		case "depends_on":
			after, err = composeDepends(where, v)
		case "user":
			app.RunAs, err = composeUser(v)
		case "restart":
			var policy string
			if policy, err = composeText(v); err == nil && policy != "always" && policy != "unless-stopped" && !strings.HasPrefix(policy, "on-failure") {
				err = yamlError(v.line, "a container here starts again after a failure and at boot: %q is not supported", policy)
			}
		case "container_name":
			app.Notes = append(app.Notes, "container_name is not used: the name is "+name+".")
		default:
			return app, nil, composeRefuse(where, key, v.line)
		}
		if err != nil {
			return app, nil, fmt.Errorf("%s: %s: %w", where, key, err)
		}
	}
	switch {
	case app.Image == "":
		return app, nil, fmt.Errorf("%s: it has no image", where)
	case app.Port == 0 && exposed == 0:
		return app, nil, fmt.Errorf("%s: name the port its program listens on, for example expose: [\"5432\"]", where)
	case app.Port != 0 && exposed != 0 && app.Port != exposed:
		return app, nil, fmt.Errorf("%s: ports and expose name different ports: one is supported", where)
	}
	app.Port = max(app.Port, exposed)
	if app.MemoryMB == 0 {
		app.MemoryMB = composeMemoryMB
		app.Notes = append(app.Notes, fmt.Sprintf("The file names no memory limit: it gets %d MB.", composeMemoryMB))
	}
	if app.CPUPct == 0 {
		app.CPUPct = composeCPUPct
		app.Notes = append(app.Notes, fmt.Sprintf("The file names no CPU limit: it gets %d%% of one core.", composeCPUPct))
	}
	if err := app.Validate(); err != nil {
		return app, nil, fmt.Errorf("%s: %w", where, err)
	}
	return app, after, nil
}

// composeText is a value that must be one text, its variables filled in.
func composeText(n *yamlNode) (string, error) {
	if n.kind != yamlText {
		return "", yamlError(n.line, "expected one value")
	}
	return composeFill(n.text, n.line)
}

// composeFill does what compose does with $: "$$" is a dollar sign and ${NAME:-text} the text when
// NAME is not set. Nothing is set here, so a variable without a text of its own is refused.
func composeFill(text string, line int) (string, error) {
	out := &strings.Builder{}
	for {
		before, after, found := strings.Cut(text, "$")
		out.WriteString(before)
		if !found {
			return out.String(), nil
		}
		if rest, ok := strings.CutPrefix(after, "$"); ok {
			out.WriteByte('$')
			text = rest
			continue
		}
		m := composeVarRE.FindStringSubmatch(after)
		if m == nil || !strings.Contains(m[0], "-") {
			if name := composeNameRE.FindStringSubmatch(after); name != nil {
				return "", yamlError(line, "the variable %s has no value here: write the value, or ${%s:-value}", name[1], name[1])
			}
			return "", yamlError(line, "write a dollar sign as $$")
		}
		out.WriteString(m[2])
		text = after[len(m[0]):]
	}
}

// composeImage writes the registry out: a name without one is Docker Hub's.
func composeImage(image string) string {
	first, _, found := strings.Cut(image, "/")
	switch {
	case !found:
		image = "docker.io/library/" + image
	case !strings.ContainsAny(first, ".:") && first != "localhost":
		image = "docker.io/" + image
	}
	return FullImage(image)
}

// composePorts reads ports or expose: one port of the container over TCP. The published side has no
// meaning here, the panel chooses it.
func composePorts(n *yamlNode) (int, error) {
	if n.kind != yamlList || len(n.items) != 1 {
		return 0, yamlError(n.line, "exactly one port is supported")
	}
	v := n.items[0]
	target, protocol := "", ""
	if v.kind == yamlMap {
		for i, key := range v.keys {
			text, err := composeText(v.items[i])
			if err != nil {
				return 0, err
			}
			switch key {
			case "target":
				target = text
			case "protocol":
				protocol = text
			case "published":
				if _, err := strconv.ParseUint(text, 10, 16); err != nil {
					return 0, yamlError(v.line, "published: one port number is supported")
				}
			default:
				return 0, composeRefuse("the port", key, v.items[i].line)
			}
		}
	} else {
		text, err := composeText(v)
		if err != nil {
			return 0, err
		}
		m := composePortRE.FindStringSubmatch(text)
		if m == nil {
			return 0, yamlError(v.line, "%q is not one port such as 8080:80", text)
		}
		target, protocol = m[3], m[4]
	}
	if protocol != "" && protocol != "tcp" {
		return 0, yamlError(v.line, "only tcp ports are supported")
	}
	port, err := strconv.Atoi(target)
	if err != nil || port < 1 || port > 65535 {
		return 0, yamlError(v.line, "a port is 1 to 65535")
	}
	return port, nil
}

func composeEnv(n *yamlNode) ([]Env, error) {
	out := []Env{}
	add := func(name string, v *yamlNode, value string) error {
		value, err := composeFill(value, v.line)
		if err != nil {
			return err
		}
		out = append(out, Env{Name: name, Value: value, Secret: value != "" && composeSecretRE.MatchString(name)})
		return nil
	}
	missing := func(name string, line int) error {
		return yamlError(line, "%s has no value: it would be taken from the computer compose runs on. Write one, or \"\" for an empty one", name)
	}
	switch n.kind {
	case yamlNull:
	case yamlMap:
		for i, name := range n.keys {
			v := n.items[i]
			if v.kind == yamlNull {
				return nil, missing(name, v.line)
			}
			if v.kind != yamlText {
				return nil, yamlError(v.line, "%s: expected one value", name)
			}
			if err := add(name, v, v.text); err != nil {
				return nil, err
			}
		}
	case yamlList:
		for _, v := range n.items {
			if v.kind != yamlText {
				return nil, yamlError(v.line, "expected NAME=value (in quotes when it has a colon and a space)")
			}
			name, value, ok := strings.Cut(v.text, "=")
			if !ok {
				return nil, missing(name, v.line)
			}
			if err := add(name, v, value); err != nil {
				return nil, err
			}
		}
	default:
		return nil, yamlError(n.line, "expected variables")
	}
	return out, nil
}

func (c composeReader) serviceVolumes(service string, n *yamlNode, app *ComposeApp) ([]Volume, error) {
	out := []Volume{}
	if n.kind == yamlNull {
		return out, nil
	}
	if n.kind != yamlList {
		return nil, yamlError(n.line, "expected a list")
	}
	for _, v := range n.items {
		source, target := "", ""
		if v.kind == yamlMap {
			kind := ""
			for i, key := range v.keys {
				text, err := composeText(v.items[i])
				if err != nil {
					return nil, err
				}
				switch key {
				case "type":
					kind = text
				case "source":
					source = text
				case "target":
					target = text
				default:
					return nil, composeRefuse("the volume", key, v.items[i].line)
				}
			}
			folder := strings.HasPrefix(source, ".")
			if supported := kind == "volume" && !folder || kind == "bind" && folder; !supported {
				return nil, yamlError(v.line, "type volume with a name, or type bind with a ./folder, is supported")
			}
		} else {
			text, err := composeText(v)
			if err != nil {
				return nil, err
			}
			parts := strings.Split(text, ":")
			if len(parts) == 3 && parts[2] == "rw" {
				parts = parts[:2]
			}
			switch {
			case len(parts) == 1:
				return nil, yamlError(v.line, "%s has no name: its files would be lost. Write name:%s", text, text)
			case len(parts) > 2:
				return nil, yamlError(v.line, "%s: options such as ro are not supported", text)
			}
			source, target = parts[0], parts[1]
		}
		folder, err := c.folder(source, v.line)
		if err != nil {
			return nil, err
		}
		key := "volume " + source
		if strings.HasPrefix(source, "./") {
			key = path.Clean(source)
			app.Notes = append(app.Notes, fmt.Sprintf("The folder %s starts empty: put your files in containers/%s/%s of the home folder.", source, app.Name, folder))
		}
		for used, other := range c.usedBy {
			if used == key && other != service {
				return nil, yamlError(v.line, "%s is used by the services %s and %s: containers do not share folders here", source, other, service)
			}
			if used != key && (strings.HasPrefix(used, key+"/") || strings.HasPrefix(key, used+"/")) {
				return nil, yamlError(v.line, "%s and ./%s lie in each other: folders are kept apart here", source, used)
			}
		}
		c.usedBy[key] = service
		out = append(out, Volume{Folder: folder, Path: target})
	}
	return out, nil
}

// folder is the folder in containers/<name>/ for a named volume or a relative path.
func (c composeReader) folder(source string, line int) (string, error) {
	folder := source
	switch {
	case strings.HasPrefix(source, "./"):
		folder = path.Clean(source)
		if folder == "." || strings.HasPrefix(folder, "..") {
			return "", yamlError(line, "%s: name a folder below the compose file, such as ./data", source)
		}
		folder = strings.ReplaceAll(folder, "/", "-")
	case !composeNamedRE.MatchString(source):
		return "", yamlError(line, "%q is a path of the server: only named volumes and ./folders are supported", source)
	case !c.volumes[source]:
		return "", yamlError(line, "the volume %s is not in the volumes of the file", source)
	}
	folder = strings.ToLower(folder)
	if !folderRE.MatchString(folder) {
		return "", yamlError(line, "%s: a folder's name has small letters, digits, - and _ (at most 31). A single file cannot be mounted", source)
	}
	return folder, nil
}

func composeOnce(into *int, n *yamlNode, read func(string) (int, bool)) error {
	text, err := composeText(n)
	if err != nil {
		return err
	}
	value, ok := read(strings.ToLower(text))
	if !ok {
		return yamlError(n.line, "%q is not a limit", text)
	}
	if *into != 0 {
		return yamlError(n.line, "the limit is there twice")
	}
	*into = value
	return nil
}

// composeMemory reads 512m, 1g or a number of bytes as MB, rounded up.
func composeMemory(text string) (int, bool) {
	m := composeSizeRE.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	mb := math.Ceil(n * map[string]float64{"": 1, "b": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[m[2]] / (1 << 20))
	return int(min(mb, 1<<30)), err == nil && n > 0
}

func composeCPU(text string) (int, bool) {
	n, err := strconv.ParseFloat(text, 64)
	if err != nil || !(n > 0 && n <= 1000) {
		return 0, false
	}
	return int(math.Ceil(math.Round(n*1e6) / 1e4)), true
}

// composeDeploy reads deploy.resources.limits and nothing else of deploy.
func composeDeploy(app *ComposeApp, where string, n *yamlNode) error {
	for _, level := range []string{"resources", "limits"} {
		if n.kind != yamlMap {
			return yamlError(n.line, "expected %s", level)
		}
		for i, key := range n.keys {
			if key != level {
				return composeRefuse(where, key, n.items[i].line)
			}
		}
		if n = n.get(level); n == nil {
			return nil
		}
	}
	if n.kind != yamlMap {
		return yamlError(n.line, "expected memory or cpus")
	}
	for i, key := range n.keys {
		var err error
		switch key {
		case "memory":
			err = composeOnce(&app.MemoryMB, n.items[i], composeMemory)
		case "cpus":
			err = composeOnce(&app.CPUPct, n.items[i], composeCPU)
		default:
			err = composeRefuse(where, key, n.items[i].line)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func composeDepends(where string, n *yamlNode) ([]string, error) {
	out := []string{}
	switch n.kind {
	case yamlList:
		for _, v := range n.items {
			text, err := composeText(v)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(out, text) {
				out = append(out, text)
			}
		}
	case yamlMap:
		for i, name := range n.keys {
			v := n.items[i]
			if v.kind != yamlMap {
				return nil, yamlError(v.line, "%s: expected a condition", name)
			}
			for j, key := range v.keys {
				if key != "condition" {
					return nil, composeRefuse(where, key, v.items[j].line)
				}
				if text, err := composeText(v.items[j]); err != nil || text != "service_started" {
					return nil, yamlError(v.items[j].line, "only the condition service_started is supported")
				}
			}
			out = append(out, name)
		}
	default:
		return nil, yamlError(n.line, "expected names of services")
	}
	return out, nil
}

// composeUser reads "1000" or "1000:1000": the account has one number in a container.
func composeUser(n *yamlNode) (int, error) {
	text, err := composeText(n)
	if err != nil {
		return 0, err
	}
	user, group, both := strings.Cut(text, ":")
	id, err := strconv.Atoi(user)
	if err != nil || both && group != user {
		return 0, yamlError(n.line, "one number is supported, the same for the user and the group")
	}
	return id, nil
}
