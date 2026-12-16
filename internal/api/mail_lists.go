package api

// Mailing lists of an account: settings, members, and the job that writes them to the
// mail server.

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"otonopanel/v3/internal/security"
)

const (
	ownerMailingList = "SELECT account_id FROM mailing_lists WHERE id=?"
	maxListMembers   = 2000
)

// listLocalRE is the local part of a list address.
var listLocalRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._+-]{0,62}[a-z0-9])?$`)

type mailListBody struct {
	DomainID    int64     `json:"domainId"`
	LocalPart   string    `json:"localPart"`
	Owner       *string   `json:"owner"`
	Description *string   `json:"description"`
	Policy      *string   `json:"policy"`
	ReplyTo     *string   `json:"replyTo"`
	Prefix      *string   `json:"prefix"`
	Members     *[]string `json:"members"`
}

// isMailingList reports whether address is a list or the bounce address of one.
func (s *Server) isMailingList(address string) bool {
	address = strings.ToLower(address)
	local, domain, _ := strings.Cut(address, "@")
	base := strings.TrimSuffix(local, "-bounces") + "@" + domain
	var count int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM mailing_lists WHERE address IN (?,?)", address, base).Scan(&count)
	return count > 0
}

// addressTaken reports whether a mailbox, forwarder or list already uses address.
func (s *Server) addressTaken(address string) bool {
	var count int
	_ = s.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM mailboxes WHERE email=?) + (SELECT COUNT(*) FROM mail_forwarders WHERE source=?) + (SELECT COUNT(*) FROM mailing_lists WHERE address=?)`, address, address, address).Scan(&count)
	return count > 0
}

// listMailingLists returns lists: all for an admin, own for an account.
func (s *Server) listMailingLists(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mailing_lists")
	if !ok {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT l.id,l.address,l.owner_email,l.description,l.post_policy,l.reply_to,l.subject_prefix,l.status,
		(SELECT COUNT(*) FROM mailing_list_members m WHERE m.list_id=l.id) FROM mailing_lists l WHERE (?=0 OR l.account_id=?) ORDER BY l.address`, scope, scope)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var address, owner, description, policy, replyTo, prefix, status string
		var members int
		if rows.Scan(&id, &address, &owner, &description, &policy, &replyTo, &prefix, &status, &members) == nil {
			items = append(items, map[string]any{"id": id, "address": address, "owner": owner, "description": description, "policy": policy, "replyTo": replyTo, "prefix": prefix, "status": status, "members": members})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// validListSettings checks the optional settings and returns an error message.
func validListSettings(body *mailListBody) string {
	if body.Owner != nil {
		*body.Owner = strings.ToLower(strings.TrimSpace(*body.Owner))
		if !validMailAddr(*body.Owner) {
			return "Invalid owner address"
		}
	}
	if body.Policy != nil && *body.Policy != "members" && *body.Policy != "anyone" && *body.Policy != "owner" {
		return "Policy must be members, anyone or owner"
	}
	if body.ReplyTo != nil && *body.ReplyTo != "list" && *body.ReplyTo != "sender" {
		return "Reply-To must be list or sender"
	}
	if body.Prefix != nil && (len(*body.Prefix) > 40 || strings.ContainsAny(*body.Prefix, "\r\n")) {
		return "Subject prefix: at most 40 characters"
	}
	if body.Description != nil && len(*body.Description) > 255 {
		return "Description: at most 255 characters"
	}
	if body.Members != nil {
		if len(*body.Members) > maxListMembers {
			return "At most 2000 members"
		}
		for i, member := range *body.Members {
			(*body.Members)[i] = strings.ToLower(strings.TrimSpace(member))
			if !validMailAddr((*body.Members)[i]) {
				return "Invalid member address: " + member
			}
		}
	}
	return ""
}

// createMailingList adds a list on a mail domain the caller owns. The address and its
// -bounces twin must both be free.
func (s *Server) createMailingList(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mailing_lists")
	if !ok {
		return
	}
	var body mailListBody
	if !decode(w, r, &body) {
		return
	}
	if !s.ownedRow(w, scope, ownerMailDomain, body.DomainID) {
		return
	}
	var domain string
	var accountID int64
	if err := s.Store.DB.QueryRow("SELECT domain,account_id FROM mail_domains WHERE id=?", body.DomainID).Scan(&domain, &accountID); err != nil {
		writeError(w, 404, "not_found", "Mail domain not found")
		return
	}
	local := strings.ToLower(strings.TrimSpace(body.LocalPart))
	if !listLocalRE.MatchString(local) || strings.HasSuffix(local, "-bounces") {
		writeError(w, 400, "validation_failed", "Invalid list name")
		return
	}
	if body.Owner == nil {
		writeError(w, 400, "validation_failed", "Owner address is required")
		return
	}
	if message := validListSettings(&body); message != "" {
		writeError(w, 400, "validation_failed", message)
		return
	}
	address := local + "@" + domain
	if s.addressTaken(address) || s.addressTaken(local+"-bounces@"+domain) {
		writeError(w, 409, "conflict", address+" (or "+local+"-bounces@"+domain+") is already a mailbox, forwarder or list")
		return
	}
	var count int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM mailing_lists WHERE account_id=?", accountID).Scan(&count)
	if count >= 50 {
		writeError(w, 409, "limit_reached", "At most 50 mailing lists per account")
		return
	}
	policy, replyTo, prefix, description := "members", "list", "["+local+"]", ""
	if body.Policy != nil {
		policy = *body.Policy
	}
	if body.ReplyTo != nil {
		replyTo = *body.ReplyTo
	}
	if body.Prefix != nil {
		prefix = *body.Prefix
	}
	if body.Description != nil {
		description = *body.Description
	}
	res, err := s.Store.DB.Exec(`INSERT INTO mailing_lists(account_id,domain_id,address,owner_email,description,post_policy,reply_to,subject_prefix) VALUES (?,?,?,?,?,?,?,?)`,
		accountID, body.DomainID, address, *body.Owner, description, policy, replyTo, prefix)
	if err != nil {
		writeError(w, 409, "conflict", "This list exists")
		return
	}
	id, _ := res.LastInsertId()
	if body.Members != nil {
		s.replaceListMembers(id, *body.Members)
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.list.create", "mailing_list", security.Itoa(id), map[string]any{"address": address, "policy": policy})
	writeJSON(w, 202, map[string]any{"id": id, "address": address, "jobId": s.queueMailList(id, "", false)})
}

// updateMailingList changes the settings that are present in the request body.
func (s *Server) updateMailingList(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mailing_lists")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid list")
		return
	}
	if !s.ownedRow(w, scope, ownerMailingList, id) {
		return
	}
	var body mailListBody
	if !decode(w, r, &body) {
		return
	}
	if message := validListSettings(&body); message != "" {
		writeError(w, 400, "validation_failed", message)
		return
	}
	set := func(column string, value *string) {
		if value != nil {
			_, _ = s.Store.DB.Exec("UPDATE mailing_lists SET "+column+"=? WHERE id=?", *value, id)
		}
	}
	set("owner_email", body.Owner)
	set("description", body.Description)
	set("post_policy", body.Policy)
	set("reply_to", body.ReplyTo)
	set("subject_prefix", body.Prefix)
	if body.Members != nil {
		s.replaceListMembers(id, *body.Members)
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.list.update", "mailing_list", security.Itoa(id), nil)
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueMailList(id, "", false)})
}

// mailingListMembers returns the members of a list the caller owns.
func (s *Server) mailingListMembers(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mailing_lists")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid list")
		return
	}
	if !s.ownedRow(w, scope, ownerMailingList, id) {
		return
	}
	writeJSON(w, 200, map[string]any{"members": s.listMembers(id)})
}

// deleteMailingList removes a list and queues its removal from the mail server.
func (s *Server) deleteMailingList(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.accountScope(w, r, "mailing_lists")
	if !ok {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid list")
		return
	}
	if !s.ownedRow(w, scope, ownerMailingList, id) {
		return
	}
	var address string
	_ = s.Store.DB.QueryRow("SELECT address FROM mailing_lists WHERE id=?", id).Scan(&address)
	_, _ = s.Store.DB.Exec("DELETE FROM mailing_lists WHERE id=?", id)
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.list.delete", "mailing_list", security.Itoa(id), map[string]any{"address": address})
	writeJSON(w, 202, map[string]any{"ok": true, "jobId": s.queueMailList(0, address, true)})
}

// listMembers reads the member addresses of a list.
func (s *Server) listMembers(id int64) []string {
	members := []string{}
	rows, err := s.Store.DB.Query("SELECT email FROM mailing_list_members WHERE list_id=? ORDER BY email", id)
	if err != nil {
		return members
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		if rows.Scan(&email) == nil {
			members = append(members, email)
		}
	}
	return members
}

// replaceListMembers swaps the whole member list in one transaction.
func (s *Server) replaceListMembers(id int64, members []string) {
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return
	}
	_, _ = tx.Exec("DELETE FROM mailing_list_members WHERE list_id=?", id)
	for _, member := range members {
		_, _ = tx.Exec("INSERT IGNORE INTO mailing_list_members(list_id,email) VALUES (?,?)", id, member)
	}
	_ = tx.Commit()
}

// queueMailList queues the job that writes (or removes) a list on the mail server.
func (s *Server) queueMailList(id int64, address string, remove bool) int64 {
	payload, _ := json.Marshal(map[string]any{"listId": id, "source": address, "remove": remove})
	res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.list','queued',?)`, string(payload))
	if err != nil {
		return 0
	}
	jobID, _ := res.LastInsertId()
	return jobID
}
