package main

// The Apache module that lets a site hand out files of its own account only (docs/WEB_SERVER.md,
// "Files of other accounts"). Source, build and race test are in apache_owner/.

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

//go:embed apache_owner/mod_otono_owner.so
var ownerModule []byte

const (
	ownerModulePath = "/usr/lib64/httpd/modules/mod_otono_owner.so"
	ownerModuleConf = "/etc/httpd/conf.modules.d/90-otono-owner.conf"
	// IfFile: a config restored to a server without the module must not keep Apache from starting.
	// LiteSpeed Enterprise reads this file as well and has no such module.
	// The vhosts allow FollowSymLinks inside <IfModule otono_links_module>: a build that checks less than this
	// one must not have that name (the first, otono_owner_module, did not check where links lead).
	ownerModuleText = "# Otono Panel: a site sends files of its own account only (generated)\n" +
		"<IfFile \"" + ownerModulePath + "\">\n    LoadModule otono_links_module " + ownerModulePath + "\n</IfFile>\n" +
		"<IfModule otono_links_module>\n    OtonoOwnerCheck /home /home2 /srv/home\n</IfModule>\n"
)

// ensureOwnerModule installs the module and takes it out again when Apache refuses it.
func ensureOwnerModule() error {
	if runtime.GOARCH != "amd64" || !fileExists("/etc/httpd/conf.modules.d") {
		return nil
	}
	// Through a rename: Apache has the old file mapped, and writing into that would crash it.
	module, err := writeFileIfChanged(ownerModulePath, ownerModule, 0755)
	if err != nil {
		return err
	}
	_ = exec.Command("restorecon", ownerModulePath).Run()
	conf, err := writeFileIfChanged(ownerModuleConf, []byte(ownerModuleText), 0644)
	if err != nil || !module && !conf {
		return err
	}
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		_ = os.Remove(ownerModuleConf)
		if exec.Command("httpd", "-t").Run() != nil { // something else is wrong: the protection stays
			return errors.Join(fmt.Errorf("owner module waits, httpd refuses its config: %s", lastLines(string(out), 2)),
				writeFileAtomic(ownerModuleConf, []byte(ownerModuleText), 0644))
		}
		return fmt.Errorf("owner module left out, httpd refuses it: %s", lastLines(string(out), 2))
	}
	return reloadHTTPD()
}
