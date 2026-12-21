package main

import (
	"fmt"
	"regexp"
	"strings"

	"otonopanel/v3/internal/selfupdate"
)

var softwareVersionRE = regexp.MustCompile(`^\d+(?:\.\d+)*`)

// softwareNote is shown on a page that drives another project's program, when the installed program
// is newer than the one the page was tested with: something new in it may be missing from the page.
// tested is as exact as it needs to be: "3.8" covers every 3.8.x. Empty = nothing to say.
func softwareNote(name, installed, tested string) string {
	installed = softwareVersionRE.FindString(installed)
	parts, n := strings.Split(installed, "."), len(strings.Split(tested, "."))
	if len(parts) > n {
		parts = parts[:n]
	}
	if installed == "" || !selfupdate.Newer(strings.Join(parts, "."), tested) {
		return ""
	}
	return fmt.Sprintf("%s %s is installed; this page was tested with %s. What both have works as before; something new in %s may not be shown here yet.", name, installed, tested, installed)
}
