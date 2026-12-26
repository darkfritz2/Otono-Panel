package security

// Secrets other than 2FA that the panel database holds, sealed with the same key file as those
// (TOTPKeyFile): what a waiting job needs, and the logins of the backup destinations.

import (
	"encoding/json"
	"maps"
	"strings"
)

// The ids that bind a sealed value to its use: no user (positive), database server (small
// negative), container app (-(1<<40+id)) or registry login (-(1<<42+id)) has them. Destinations share one instead of using their
// row's: a panel restore gives a row another id.
const (
	jobSecretID         = -(1 << 60)
	destinationSecretID = -(1 << 61)
	nodeSecretID        = -(1 << 59)
)

// SealNodeKey seals the private key otonod presents to a remote node's agent: whoever holds it
// is root on that node, so a copy of the database must not be enough. Without a key file the
// key stays as it is, as it was stored before.
func SealNodeKey(key string) string {
	if key == "" || currentTOTPKey() == nil {
		return key
	}
	sealed, err := SealTOTP(nodeSecretID, key)
	if err != nil {
		return totpSealPrefix // cannot be opened: the node fails visibly instead of its key lying in clear
	}
	return sealed
}

// OpenNodeKey returns a node's client key as PEM; one stored before sealing comes back as it is.
func OpenNodeKey(stored string) (string, error) {
	if !strings.HasPrefix(stored, totpSealPrefix) {
		return stored, nil
	}
	return OpenTOTP(nodeSecretID, stored)
}

// jobSealPrefix marks a value sealed for a job. A value without it is one the job's handler opens
// itself (a list of cPanel transfers binds the login to its migration).
const jobSealPrefix = "job:"

// jobSecretFields are the payload fields that hold a secret; the worker removes them when the job
// ends (worker/job.go).
var jobSecretFields = []string{"password", "passwordHash", "privateKey", "key", "token", "adminPassword"}

// SealJobSecret seals one secret for a job's payload. When that fails it returns a value
// that cannot be opened, so the job fails instead of running without it. Without a key file the value stays as it is.
func SealJobSecret(secret string) string {
	key := currentTOTPKey()
	if secret == "" || key == nil {
		return secret
	}
	sealed, err := seal(key, jobSecretID, secret)
	if err != nil {
		return jobSealPrefix + totpSealPrefix
	}
	return jobSealPrefix + sealed
}

// SealJobPayload returns a copy of a payload that is about to be queued, its secret fields sealed.
func SealJobPayload(payload map[string]any) map[string]any {
	out := maps.Clone(payload)
	for _, name := range jobSecretFields {
		if secret, ok := out[name].(string); ok {
			out[name] = SealJobSecret(secret)
		}
	}
	return out
}

// SealStoredJobPayload seals the secret fields of a stored payload that are still in clear (a
// job queued before the key file existed). changed is false when there was nothing to do.
func SealStoredJobPayload(raw []byte) (out []byte, changed bool) {
	var fields map[string]any
	if currentTOTPKey() == nil || json.Unmarshal(raw, &fields) != nil {
		return raw, false
	}
	for _, name := range jobSecretFields {
		if secret, ok := fields[name].(string); ok && secret != "" && !strings.HasPrefix(secret, jobSealPrefix+totpSealPrefix) {
			fields[name] = SealJobSecret(secret)
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(fields)
	return out, err == nil
}

// OpenJobPayload returns a stored payload with its secrets opened. One without sealed fields comes
// back byte for byte.
func OpenJobPayload(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw, nil // the handler runs with zero values
	}
	changed := false
	for _, name := range jobSecretFields {
		var value string
		if json.Unmarshal(fields[name], &value) != nil || !strings.HasPrefix(value, jobSealPrefix+totpSealPrefix) {
			continue
		}
		plain, err := OpenTOTP(jobSecretID, strings.TrimPrefix(value, jobSealPrefix))
		if err != nil {
			return raw, err
		}
		fields[name], _ = json.Marshal(plain)
		changed = true
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(fields)
}

// SealDestination seals every text value of a backup destination's secret (a JSON object).
func SealDestination(raw []byte) ([]byte, error) {
	return eachText(raw, func(value string) (string, error) { return SealTOTP(destinationSecretID, value) })
}

// OpenDestination returns a backup destination's secret as the agent takes it.
func OpenDestination(raw []byte) (map[string]any, error) {
	plain, err := eachText(raw, func(value string) (string, error) { return OpenTOTP(destinationSecretID, value) })
	if err != nil {
		return nil, err
	}
	var secret map[string]any
	err = json.Unmarshal(plain, &secret)
	return secret, err
}

// ResealDestination seals again what was sealed with the key in the file oldKey: a panel restore
// brings the old server's key, while the destinations added on the new server used that one's.
func ResealDestination(raw []byte, oldKey string) ([]byte, error) {
	key, err := readTOTPKey(oldKey)
	if err != nil {
		return nil, err
	}
	return eachText(raw, func(value string) (string, error) {
		plain, err := OpenTOTP(destinationSecretID, value)
		if err != nil {
			plain, err = open(key, destinationSecretID, value)
		}
		if err != nil {
			return "", err
		}
		return SealTOTP(destinationSecretID, plain)
	})
}

// eachText changes every text value of a JSON object that is not empty.
func eachText(raw []byte, change func(string) (string, error)) ([]byte, error) {
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for name, value := range fields {
		text, ok := value.(string)
		if !ok || text == "" {
			continue
		}
		changed, err := change(text)
		if err != nil {
			return nil, err
		}
		fields[name] = changed
	}
	return json.Marshal(fields)
}
