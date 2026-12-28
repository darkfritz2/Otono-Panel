// Publishing a DNS zone.

package worker

import (
	"database/sql"
	"errors"
	"fmt"
	"log"

	"otonopanel/v3/internal/security"
)

// jobDNSApply publishes a zone with its current records.
func (w *Worker) jobDNSApply(j *job) {
	if err := w.publishZone(j.payload.ZoneID); err != nil {
		var zones int
		if errors.Is(err, sql.ErrNoRows) && w.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_zones WHERE id=?", j.payload.ZoneID).Scan(&zones) == nil && zones == 0 {
			// The zone was deleted after the job was queued (a terminate racing a mail or
			// DNS change). Terminate deletes the rows only after it removed the zone from
			// named, so nothing is left to publish. A zone whose node is missing still fails.
			log.Printf("dns.apply job %d: zone %d deleted before apply: nothing to publish", j.id, j.payload.ZoneID)
			j.done()
			return
		}
		j.fail(err.Error())
		return
	}
	j.done()
}

// oldZoneServerSQL finds the server that a zone was on before its account moved with it.
const oldZoneServerSQL = `SELECT f.endpoint FROM dns_zones z JOIN account_transfers t ON t.account_id=z.account_id AND t.to_node=z.node_id AND t.move_dns=1
		AND t.status IN ('running','moved') JOIN nodes f ON f.id=JSON_VALUE(t.undo_state,CONCAT('$.zones."',z.id,'"')) WHERE z.id=? AND z.dnssec_enabled=0 ORDER BY t.id DESC LIMIT 1`

// publishZone sends a zone with its current records to its server, which checks it
// (named-checkzone) before named loads it.
func (w *Worker) publishZone(zoneID int64) error {
	if err := w.publishZoneAt(zoneID, ""); err != nil {
		return err
	}
	// A zone that moved with its account: until the domain's name servers are changed and the old copy
	// is deleted, the old server is asked too (transfer.go).
	var old string
	err := w.Store.DB.QueryRow(oldZoneServerSQL, zoneID).Scan(&old)
	if err == nil && !w.handZoneOver(zoneID, old) {
		err = w.publishZoneAt(zoneID, old)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("zone %d on the server it was on before: %v", zoneID, err)
	}
	return nil
}

// handZoneOver has the old server copy the zone from the new one, instead of holding its own. It does
// where the servers copy each other's zones (docs/REMOTE_NODES.md); anywhere else the panel sends it.
func (w *Worker) handZoneOver(zoneID int64, old string) bool {
	var domain string
	var serial int64
	if err := w.Store.DB.QueryRow("SELECT domain,serial FROM dns_zones WHERE id=?", zoneID).Scan(&domain, &serial); err != nil {
		return false
	}
	result, err := w.Agent.Call(old, "dns.handover", map[string]any{"domain": domain, "serial": serial})
	if err != nil {
		log.Printf("zone %s: the server it was on before keeps its own copy: %v", domain, err)
		return false
	}
	return result["handed"] == true
}

// publishZoneAt sends it to another server than the zone's own; an empty at is its own.
func (w *Worker) publishZoneAt(zoneID int64, at string) error {
	var domain, primaryNS, adminEmail, endpoint, keyName, keySecret string
	var serial int64
	var dnssec, ddns int
	if err := w.Store.DB.QueryRow(`SELECT z.domain,z.primary_ns,z.admin_email,z.serial,n.endpoint,z.dnssec_enabled,z.ddns_enabled,z.ddns_key_name,z.ddns_secret FROM dns_zones z JOIN nodes n ON n.id=z.node_id WHERE z.id=?`, zoneID).Scan(&domain, &primaryNS, &adminEmail, &serial, &endpoint, &dnssec, &ddns, &keyName, &keySecret); err != nil {
		return err
	}
	// Sealed at rest: the key lets its holder change the zone (security.SealNodeKey).
	var openErr error
	if keySecret, openErr = security.OpenNodeKey(keySecret); openErr != nil {
		return fmt.Errorf("the dynamic DNS key of %s cannot be opened: %w", domain, openErr)
	}
	if at != "" {
		endpoint = at
	}
	records, err := w.zoneRecords(zoneID)
	if err != nil {
		return err
	}
	if _, err := w.Agent.Call(endpoint, "dns.apply", map[string]any{"domain": domain, "primaryNs": primaryNS, "adminEmail": adminEmail, "serial": serial, "records": records, "dnssec": dnssec != 0, "ddnsKeyName": keyName, "ddnsSecret": keySecret}); err != nil {
		return err
	}
	_, _ = w.Store.DB.Exec("UPDATE dns_zones SET status='active' WHERE id=?", zoneID)
	return nil
}

// zoneRecords reads the active records of a zone. An unreadable row is an error: publishing the
// rest would drop the missing records from the live zone.
func (w *Worker) zoneRecords(zoneID int64) ([]any, error) {
	rows, err := w.Store.DB.Query("SELECT name,type,content,ttl,priority FROM dns_records WHERE zone_id=? AND status='active' ORDER BY id", zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []any{}
	for rows.Next() {
		var name, typ, content string
		var ttl, priority int
		if err := rows.Scan(&name, &typ, &content, &ttl, &priority); err != nil {
			return nil, err
		}
		records = append(records, map[string]any{"name": name, "type": typ, "content": content, "ttl": ttl, "priority": priority})
	}
	return records, rows.Err()
}
