package worker

import (
	"strings"
	"testing"

	"otonopanel/v3/internal/store"
)

// A job type named elsewhere without a handler would fail only when a customer queues it.
func TestNamedJobTypesHaveHandlers(t *testing.T) {
	types := strings.Split(strings.ReplaceAll(longJobTypesSQL+","+importBlocksSQL, "'", ""), ",")
	for jobType := range store.RetryableJobs {
		types = append(types, jobType)
	}
	for _, jobType := range types {
		if jobHandlers[jobType] == nil {
			t.Errorf("no handler for %s", jobType)
		}
	}
}
