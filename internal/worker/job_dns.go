// Publishing a DNS zone.

package worker

import (
	"database/sql"
	"errors"
	"log"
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

// publishZone sends a zone with its current records to its server, which checks it
// (named-checkzone) before named loads it.
func (w *Worker) publishZone(zoneID int64) error {
	var domain, primaryNS, adminEmail, endpoint, keyName, keySecret string
	var serial int64
	var dnssec, ddns int
	if err := w.Store.DB.QueryRow(`SELECT z.domain,z.primary_ns,z.admin_email,z.serial,n.endpoint,z.dnssec_enabled,z.ddns_enabled,z.ddns_key_name,z.ddns_secret FROM dns_zones z JOIN nodes n ON n.id=z.node_id WHERE z.id=?`, zoneID).Scan(&domain, &primaryNS, &adminEmail, &serial, &endpoint, &dnssec, &ddns, &keyName, &keySecret); err != nil {
		return err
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
