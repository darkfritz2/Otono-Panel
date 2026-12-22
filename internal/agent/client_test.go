package agent

import (
	"bufio"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestActiveDeadline(t *testing.T) {
	start := time.Now()
	if got := activeDeadline(start, start.Add(20*time.Hour)); got != start.Add(26*time.Hour) {
		t.Errorf("a call that moved data after 20 hours ends at %s", got.Sub(start))
	}
	if got := activeDeadline(start, start.Add(LongOpMax)); got != start.Add(LongOpMax) {
		t.Errorf("the last limit: %s", got.Sub(start))
	}
}

// The reported activity moves the deadline of the call that waits: here back to a second from now, as
// a test cannot wait six hours.
func TestCallFollowsActivity(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "a.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	idle := make(chan float64, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadBytes('\n')
				var req struct{ Op string }
				_ = json.Unmarshal(line, &req)
				result := map[string]any{"done": true}
				if req.Op == "job.progress" {
					seconds := <-idle
					idle <- seconds
					result = map[string]any{"lines": []string{}, "percent": -1, "idle": seconds, "status": "copying"}
				} else {
					time.Sleep(5 * time.Second)
				}
				raw, _ := json.Marshal(map[string]any{"ok": true, "result": result})
				_, _ = conn.Write(append(raw, '\n'))
			}()
		}
	}()
	heard := ""
	client := Client{Job: 1, Patient: true, Progress: func([]string, int) {}, Active: func(status string, _ time.Duration) { heard = status }}
	idle <- 0
	if out, err := client.Call("unix://"+socket, "backup.create", nil); err != nil || out["done"] != true || heard != "copying" {
		t.Errorf("a call with activity: %v %v, heard %q", out, err, heard)
	}
	<-idle
	idle <- (LongOpIdle - time.Second).Seconds()
	if _, err := client.Call("unix://"+socket, "backup.create", nil); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Errorf("a call without activity for the whole time: %v", err)
	}
	if _, err := client.Call("unix://"+socket, "site.apply", nil); err != nil {
		t.Errorf("a short operation has its own limit: %v", err)
	}
}
