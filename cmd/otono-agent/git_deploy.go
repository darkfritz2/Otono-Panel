package main

// Git deployment (git.deploy): clone or fast-forward a repository into a folder of the
// account home.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var gitCommitRE = regexp.MustCompile(`^[0-9a-f]{4,40}$`)
var gitBranchRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$`)

// gitDeploy clones repoUrl into path, or pulls when a checkout is already there, and returns the deployed commit.
func gitDeploy(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, homeErr := cleanManagedHome(str(payload, "homeDir"))
	repo := strings.TrimSpace(str(payload, "repoUrl"))
	branch := strings.TrimSpace(str(payload, "branch"))
	if branch == "" {
		branch = "main"
	}
	target := strings.TrimSpace(str(payload, "path"))
	if target == "" {
		target = "public_html"
	}
	if !usernameRE.MatchString(username) || homeErr != nil {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	if !gitBranchRE.MatchString(branch) || strings.Contains(branch, "..") {
		return nil, errors.New("invalid git branch")
	}
	if !(strings.HasPrefix(repo, "https://") || strings.HasPrefix(repo, "http://") || strings.HasPrefix(repo, "git@") || strings.HasPrefix(repo, "file://")) {
		return nil, errors.New("repo URL must be https, git@ or file://")
	}
	if strings.ContainsAny(repo, "\r\n\t ;&|`$\"'") || strings.HasPrefix(repo, "-") {
		return nil, errors.New("repo URL contains forbidden characters")
	}
	if strings.HasPrefix(repo, "file://") {
		local := filepath.Clean(strings.TrimPrefix(repo, "file://"))
		if !strings.HasPrefix(local, home+string(os.PathSeparator)) || strings.Contains(local, "..") {
			return nil, errors.New("file:// repositories must be inside the account home")
		}
	}
	if strings.HasPrefix(target, "/") || strings.Contains(target, "..") {
		return nil, errors.New("invalid deploy path")
	}
	abs := filepath.Join(home, filepath.Clean(target))
	if !strings.HasPrefix(abs, home+string(os.PathSeparator)) {
		return nil, errors.New("deploy path must be a folder inside the home")
	}
	// Everything runs as the account user: root never deletes, chowns or chmods in a
	// tree the user can swap for a symlink. New files get umask 022 (readable by the web
	// server as "other"); modes the user set are kept; .git stays private.
	//
	// git must not run the user's own commands: a deploy runs outside a jailed shell and
	// past PHP's disable_functions. So hooks are off (core.hooksPath), the user's
	// ~/.gitconfig and ~/.ssh/config are not read, credential helpers and fsmonitor are
	// off, and an existing checkout is pulled only when its .git/config holds nothing but
	// plain repository, remote and branch settings (no include, filter, alias or command).
	const script = `set -e
target=$1 repo=$2 branch=$3
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/false SSH_ASKPASS=/bin/false
export GIT_SSH_COMMAND="ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c credential.helper= -c protocol.ext.allow=never -c core.sshCommand="$GIT_SSH_COMMAND" "$@"; }
if [ -d "$target/.git" ] && [ ! -L "$target" ]; then
  bad=$(git -C "$target" config --local --name-only --list | grep -Ev '^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode)|remote\.origin\.(url|fetch)|branch\.[A-Za-z0-9._/-]+\.(remote|merge))$' || true)
  if [ -n "$bad" ]; then echo "refusing to pull: .git/config has settings a deploy does not allow: $(echo $bad | head -c 200)" >&2; exit 3; fi
  g -C "$target" pull --ff-only origin "$branch"
else
  if [ -L "$target" ] || { [ -e "$target" ] && [ ! -d "$target" ]; }; then echo "deploy target exists and is not a folder" >&2; exit 3; fi
  if [ -d "$target" ]; then
    if [ -n "$(ls -A "$target")" ]; then echo "deploy target exists and is not empty" >&2; exit 3; fi
    rmdir "$target"
  fi
  g clone --branch "$branch" --depth 1 -- "$repo" "$target"
fi
chmod -R go-rwx "$target/.git"
printf 'OTONO-COMMIT %s\n' "$(g -C "$target" rev-parse --short HEAD)"
`
	out, err := userRun(username, home, 15*time.Minute, "", []string{"GIT_TERMINAL_PROMPT=0"}, "/bin/sh", "-c", script, "otono-git", abs, repo, branch)
	if err != nil {
		return nil, fmt.Errorf("git: %s", lastLines(out, 5))
	}
	commit := ""
	for _, line := range strings.Split(out, "\n") {
		// Hooks share this output: accept only a hash.
		if value := strings.TrimSpace(strings.TrimPrefix(line, "OTONO-COMMIT ")); strings.HasPrefix(line, "OTONO-COMMIT ") && gitCommitRE.MatchString(value) {
			commit = value
		}
	}
	return map[string]any{"path": strings.TrimPrefix(abs, home+"/"), "commit": commit, "branch": branch}, nil
}
