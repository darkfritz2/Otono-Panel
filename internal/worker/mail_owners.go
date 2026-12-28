package worker

import (
	"crypto/sha256"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Who owns each mail domain goes to the server that holds it (the agent's mail.owners): there, mail
// with a sender address at another account's domain does not leave. The whole list is sent, when it
// changed and every ten minutes anyway, so a rebuilt server or a missed call heals by itself.
// Until the list has reached a server, a new domain there is not checked yet.
// shortcut: the old server of a moved account, while it still holds the copy, has no owner for
// that account's domains; add the open copies to the list if mail may still be sent from there.

var mailOwnersSent = struct {
	sync.Mutex // never held during a call: a server that hangs must not stop the jobs of the others
	prints     map[string][sha256.Size]byte
	at         map[string]time.Time
}{prints: map[string][sha256.Size]byte{}, at: map[string]time.Time{}}

var mailOwnersTimer atomic.Bool // the timer's run is still at it

const mailOwnersEvery = 10 * time.Minute

// sendMailOwnersSoon is the timer's call: it leaves when a run is still at it (a server that hangs).
func (w *Worker) sendMailOwnersSoon() {
	if mailOwnersTimer.CompareAndSwap(false, true) {
		defer mailOwnersTimer.Store(false)
		w.sendMailOwners("")
	}
}

// sendMailOwners sends the lists that changed: to every server, or to the one at only. A job gives
// its own server: while it runs, no other call may go to another server's agent beside that
// server's own job.
func (w *Worker) sendMailOwners(only string) {
	rows, err := w.Store.DB.Query(`SELECT n.endpoint, COALESCE(m.domain,''), COALESCE(a.username,'')
		FROM nodes n LEFT JOIN accounts a ON a.node_id=n.id LEFT JOIN mail_domains m ON m.account_id=a.id
		WHERE n.role NOT IN ('dns','panel') AND (n.is_local=1 OR n.status='online') AND n.replaced_by IS NULL`)
	if err != nil {
		log.Printf("mail domain owners: %v", err)
		return
	}
	lists := map[string]map[string]any{}
	for rows.Next() {
		var endpoint, domain, username string
		if err := rows.Scan(&endpoint, &domain, &username); err != nil {
			rows.Close()
			log.Printf("mail domain owners: %v", err)
			return
		}
		if lists[endpoint] == nil {
			lists[endpoint] = map[string]any{}
		}
		if domain != "" && username != "" {
			lists[endpoint][domain] = username
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil { // half a list would take the owner from the other domains
		log.Printf("mail domain owners: %v", err)
		return
	}
	for endpoint, owners := range lists {
		if only != "" && endpoint != only {
			continue
		}
		lines := make([]string, 0, len(owners))
		for domain, username := range owners {
			lines = append(lines, fmt.Sprintf("%s %s", domain, username))
		}
		sort.Strings(lines)
		print := sha256.Sum256([]byte(fmt.Sprint(lines)))
		mailOwnersSent.Lock()
		same := mailOwnersSent.prints[endpoint] == print && time.Since(mailOwnersSent.at[endpoint]) < mailOwnersEvery
		mailOwnersSent.Unlock()
		if same {
			continue
		}
		_, err := w.Agent.Call(endpoint, "mail.owners", map[string]any{"owners": owners})
		mailOwnersSent.Lock()
		if err != nil {
			log.Printf("mail domain owners for %s: %v", endpoint, err)
			delete(mailOwnersSent.prints, endpoint) // again at the next look
		} else {
			mailOwnersSent.prints[endpoint], mailOwnersSent.at[endpoint] = print, time.Now()
		}
		mailOwnersSent.Unlock()
	}
}
