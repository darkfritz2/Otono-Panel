package main

// An administrator's restore writes the home as the account's user, so the account's own disk limit
// would stop an archive that is larger. The limit is off while such a restore runs. A file says
// which limits come back: also after the agent was stopped half way (restoreLiftedQuotas).

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type quotaLimits struct {
	Home   string `json:"home"`
	DiskMB int    `json:"diskMb"`
	Inodes int    `json:"inodes"`
}

// Variables for the test.
var (
	quotaLiftDir   = "/var/lib/otono-agent/quota-lifted"
	applyDiskQuota = setQuota
	quotaLiftMu    sync.Mutex
	quotaLifted    = map[string]bool{} // accounts whose limit is off for a running restore
)

func quotaLiftPath(username string) string { return filepath.Join(quotaLiftDir, username+".json") }

// withoutQuota runs restore without the account's disk limit when the payload says which one it has
// (quota: diskMb, inodes). A restore the account started itself sends none and keeps the limit.
func withoutQuota(payload map[string]any, restore func() (map[string]any, error)) (map[string]any, error) {
	quota, _ := payload["quota"].(map[string]any)
	username, home := str(payload, "username"), str(payload, "homeDir")
	limits := quotaLimits{home, max(0, intValue(quota, "diskMb", 0)), max(0, intValue(quota, "inodes", 0))}
	if (limits.DiskMB == 0 && limits.Inodes == 0) || panelUserHome(username, home) != nil {
		return restore()
	}
	if err := liftQuota(username, limits); err != nil {
		return nil, err
	}
	defer restoreQuota(username)
	return restore()
}

func liftQuota(username string, limits quotaLimits) error {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	if err := os.MkdirAll(quotaLiftDir, 0700); err != nil {
		return err
	}
	raw, _ := json.Marshal(limits)
	if err := writeFileAtomic(quotaLiftPath(username), raw, 0600); err != nil {
		return err
	}
	// A failure is no reason to stop: a server without quotas has no limit to lift.
	quotaLifted[username] = true
	_, _ = applyDiskQuota(username, limits.Home, 0, 0)
	return nil
}

// restoreQuota puts the limits back. If that fails, the file stays and retryLiftedQuotas tries
// again every ten minutes (on a server without quotas that does nothing).
func restoreQuota(username string) {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	delete(quotaLifted, username)
	putQuotaBack(username, true)
}

// retryLiftedQuotas sets limits again that could not be set when their restore ended: without
// it an account stayed without a disk limit until the agent's next start. Accounts whose
// restore still runs are left alone. Quiet: a server without quotas fails every time.
func retryLiftedQuotas() {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	paths, _ := filepath.Glob(quotaLiftPath("*"))
	for _, path := range paths {
		if username := strings.TrimSuffix(filepath.Base(path), ".json"); !quotaLifted[username] {
			putQuotaBack(username, false)
		}
	}
}

// putQuotaBack is called with quotaLiftMu held.
func putQuotaBack(username string, logFailure bool) {
	path := quotaLiftPath(username)
	raw, err := os.ReadFile(path)
	if err != nil {
		return // another restore of the account has put them back
	}
	var limits quotaLimits
	if err := json.Unmarshal(raw, &limits); err != nil {
		log.Printf("disk limit of %s: %v", username, err)
		return
	}
	out, err := applyDiskQuota(username, limits.Home, limits.DiskMB, limits.Inodes)
	if err != nil {
		if logFailure {
			log.Printf("disk limit of %s not set again (normal on a server without quotas; tried again every ten minutes): %s", username, out)
		}
		return
	}
	_ = os.Remove(path)
}

// changeQuota sets new limits. While a restore runs they wait for its end.
func changeQuota(username, home string, diskMB, inodes int) (string, error) {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	path := quotaLiftPath(username)
	if fileExists(path) { // of a running restore, or of one whose limits could not be set again
		raw, _ := json.Marshal(quotaLimits{home, diskMB, inodes})
		if err := writeFileAtomic(path, raw, 0600); err != nil {
			return "", err
		}
		if quotaLifted[username] { // the restore sets them when it ends
			return "", nil
		}
	}
	out, err := applyDiskQuota(username, home, diskMB, inodes)
	if err == nil {
		_ = os.Remove(path)
	}
	return out, err
}

// forgetLiftedQuota drops the limits of a removed account: a new one with its name must not get them.
func forgetLiftedQuota(username string) {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	delete(quotaLifted, username)
	_ = os.Remove(quotaLiftPath(username))
}

// quotaIsLifted says that a restore of the account runs: it would not find the limits under a new name.
func quotaIsLifted(username string) bool {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	return quotaLifted[username]
}

// renameLiftedQuota keeps limits that wait to be set again with an account that gets a new name.
func renameLiftedQuota(username, newName, newHome string) {
	quotaLiftMu.Lock()
	defer quotaLiftMu.Unlock()
	raw, err := os.ReadFile(quotaLiftPath(username))
	if err != nil {
		return
	}
	var limits quotaLimits
	if json.Unmarshal(raw, &limits) == nil {
		limits.Home = newHome
		raw, _ = json.Marshal(limits)
		if err := writeFileAtomic(quotaLiftPath(newName), raw, 0600); err != nil {
			log.Printf("disk limit of %s: %v", newName, err)
			return
		}
	}
	_ = os.Remove(quotaLiftPath(username))
}

// restoreLiftedQuotas runs when the agent starts: no restore is running then.
func restoreLiftedQuotas() {
	paths, _ := filepath.Glob(quotaLiftPath("*"))
	for _, path := range paths {
		restoreQuota(strings.TrimSuffix(filepath.Base(path), ".json"))
	}
}
