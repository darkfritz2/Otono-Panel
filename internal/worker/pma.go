// Closing phpMyAdmin when an account is suspended or terminated (docs/DATABASES.md).

package worker

import (
	"fmt"
	"log"
)

// accountPeople returns the panel users who can open an account: its owner and extra users. They are
// read before a terminate, which removes them.
func (w *Worker) accountPeople(accountID int64) ([]int64, error) {
	rows, err := w.Store.DB.Query("SELECT user_id FROM accounts WHERE id=? UNION SELECT user_id FROM subuser_accounts WHERE account_id=?", accountID, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// endPMA closes the phpMyAdmin of panel users: it has a database user of its own, which outlives their
// panel session. The text says what went wrong, "" when nothing did.
func (w *Worker) endPMA(people []int64) string {
	var endpoint string
	failed := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint)
	if failed == nil {
		for _, id := range people { // one that fails does not keep the others open
			if _, err := w.Agent.Call(endpoint, "pma.sso.end", map[string]any{"owner": fmt.Sprintf("u%d", id)}); err != nil {
				failed = err
			}
		}
	}
	if failed != nil {
		log.Printf("close phpMyAdmin of users %v: %v", people, failed)
		return "an open phpMyAdmin ends within the hour: " + failed.Error()
	}
	return ""
}
