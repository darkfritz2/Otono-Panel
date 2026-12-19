package api

// Mailboxes and forwarders from a CSV file (docs/EMAIL_TOOLS.md): one request previews the
// lines with an error each, the same request with create=true makes the good ones. The checks
// and limits are those of createMailbox and createForwarder.

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"otonopanel/v3/internal/security"
)

const (
	mailCSVMaxBytes = 512 << 10
	mailCSVMaxLines = 500 // each line is a job that rewrites the mail maps
)

// agentLocalRE is the agent's pattern for a forwarder's name (mailLocalRE), so a line that
// passes the preview does not fail in its job.
var agentLocalRE = regexp.MustCompile(`^[a-z0-9_%+-]+(\.[a-z0-9_%+-]+)*$`)

type mailCSVRow struct {
	Line        int    `json:"line"`
	Address     string `json:"address"`
	Destination string `json:"destination,omitempty"`
	QuotaMB     int    `json:"quotaMb"`
	// Generated: no password in the file, the panel makes one.
	Generated bool   `json:"generated,omitempty"`
	Error     string `json:"error,omitempty"`
	Created   bool   `json:"created,omitempty"`
	// NewPassword is filled only in the answer to create, for a generated password.
	NewPassword string `json:"password,omitempty"`

	cells    []string
	password string
	domainID int64
}

// parseMailCSV reads the file: comma, semicolon or tab separated (Excel uses the semicolon in
// many countries), quoted fields, an optional UTF-8 mark and an optional line with headings.
func parseMailCSV(text string) ([]*mailCSVRow, error) {
	if len(text) > mailCSVMaxBytes {
		return nil, fmt.Errorf("the file is larger than %d KB", mailCSVMaxBytes>>10)
	}
	text = strings.TrimPrefix(text, "\ufeff")
	if strings.Contains(text, "\x00") {
		return nil, errors.New("this is not a CSV text file: save it as “CSV UTF-8” and try again")
	}
	first, _, _ := strings.Cut(strings.TrimLeft(text, "\r\n"), "\n")
	// Excel may write the separator itself on the first line.
	if sep, ok := strings.CutPrefix(strings.TrimSpace(strings.ToLower(first)), "sep="); ok && len(sep) == 1 {
		_, text, _ = strings.Cut(strings.TrimLeft(text, "\r\n"), "\n")
		first = sep
	}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma, r.FieldsPerRecord = ',', -1
	for _, sep := range []rune{';', '\t'} {
		if countOutsideQuotes(first, sep) > countOutsideQuotes(first, r.Comma) {
			r.Comma = sep
		}
	}
	rows := []*mailCSVRow{}
	for n := 0; ; n++ {
		cells, err := r.Read()
		if err == io.EOF {
			return rows, nil
		}
		row := &mailCSVRow{}
		var bad *csv.ParseError
		if errors.As(err, &bad) {
			row.Line, row.Error = bad.StartLine, "The quotes on this line do not match"
		} else if err != nil {
			return nil, errors.New("the file cannot be read as CSV")
		} else {
			row.Line, _ = r.FieldPos(0)
			if strings.TrimSpace(strings.Join(cells, "")) == "" || (n == 0 && isMailCSVHeading(cells[0])) {
				continue
			}
		}
		if len(rows) == mailCSVMaxLines {
			return nil, fmt.Errorf("the file has more than %d lines: split it", mailCSVMaxLines)
		}
		for len(cells) < 3 {
			cells = append(cells, "")
		}
		row.cells = cells
		rows = append(rows, row)
	}
}

func countOutsideQuotes(line string, sep rune) int {
	n, quoted := 0, false
	for _, c := range line {
		if c == '"' {
			quoted = !quoted
		} else if c == sep && !quoted {
			n++
		}
	}
	return n
}

func isMailCSVHeading(cell string) bool {
	switch strings.ToLower(strings.TrimSpace(cell)) {
	case "email", "e-mail", "address", "mailbox", "source", "from", "forwarder":
		return true
	}
	return false
}

// mailCSVImport: POST /api/mail/import/{mailboxes|forwarders} {accountId, csv, quotaMb, create}.
// quotaMb is for mailbox lines without their own.
func (s *Server) mailCSVImport(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	feature := map[string]string{"mailboxes": "mail_accounts", "forwarders": "forwarders"}[kind]
	if feature == "" {
		writeError(w, 404, "not_found", "Not found")
		return
	}
	scope, ok := s.accountScope(w, r, feature)
	if !ok {
		return
	}
	var body struct {
		AccountID int64  `json:"accountId"`
		CSV       string `json:"csv"`
		QuotaMB   int    `json:"quotaMb"`
		Create    bool   `json:"create"`
	}
	if !decode(w, r, &body) {
		return
	}
	if scope != 0 {
		body.AccountID = scope
	}
	rows, err := parseMailCSV(body.CSV)
	if err != nil {
		writeError(w, 400, "validation_failed", err.Error())
		return
	}
	if len(rows) == 0 {
		writeError(w, 400, "validation_failed", "The file has no lines")
		return
	}
	domains := map[string]int64{}
	found, err := s.Store.DB.Query(`SELECT m.id,m.domain FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE m.account_id=? AND a.status='active'`, body.AccountID)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	for found.Next() {
		var id int64
		var domain string
		if found.Scan(&id, &domain) == nil {
			domains[domain] = id
		}
	}
	found.Close()
	if kind == "mailboxes" {
		s.checkMailboxRows(rows, domains, body.AccountID, body.QuotaMB)
	} else {
		s.checkForwarderRows(r, rows, domains)
	}
	created := 0
	if body.Create {
		// The worker takes short jobs one by one: repeated imports would hold up every account.
		var busy int
		if err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND type IN ('mail.mailbox','mail.forwarder')
			AND JSON_VALUE(payload,'$.csv')='1' AND JSON_VALUE(payload,'$.accountId')=?`, body.AccountID).Scan(&busy); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if busy > 0 {
			writeError(w, 409, "import_running", fmt.Sprintf("The last import is still running (%d lines left). Wait until it is done, then try again", busy))
			return
		}
		for _, row := range rows {
			if row.Error != "" {
				continue
			}
			if kind == "mailboxes" {
				s.createMailboxRow(r, body.AccountID, row)
			} else {
				s.createForwarderRow(r, body.AccountID, row)
			}
			if row.Created {
				created++
			}
		}
	}
	good := 0
	for _, row := range rows {
		if row.Error == "" {
			good++
		}
	}
	writeJSON(w, 200, map[string]any{"items": rows, "good": good, "bad": len(rows) - good, "created": created})
}

// rowDomain finds the mail domain of an address in the account; "" with the row's error set.
func (row *mailCSVRow) rowDomain(domains map[string]int64) (local, domain string) {
	local, domain, ok := strings.Cut(row.Address, "@")
	if !ok || local == "" || domain == "" {
		row.Error = "The first column must be a full address, for example info@example.com"
		return "", ""
	}
	if row.domainID = domains[domain]; row.domainID == 0 {
		row.Error = "This account has no mail domain " + domain
		return "", ""
	}
	return local, domain
}

func (s *Server) checkMailboxRows(rows []*mailCSVRow, domains map[string]int64, accountID int64, defaultMB int) {
	seen := map[string]int{}
	count, totalMB := 0, int64(0) // what the good lines above add to the account
	for _, row := range rows {
		if row.Error != "" {
			continue
		}
		row.Address = strings.ToLower(strings.TrimSpace(row.cells[0]))
		row.password = row.cells[1]
		row.Generated = row.password == ""
		row.QuotaMB = defaultMB
		local, _ := row.rowDomain(domains)
		if row.Error != "" {
			continue
		}
		if quota := strings.TrimSpace(row.cells[2]); quota != "" {
			mb, err := strconv.ParseUint(quota, 10, 31)
			if err != nil {
				row.Error = "The size must be a whole number of MB"
				continue
			}
			row.QuotaMB = int(mb)
		}
		password := row.password
		if row.Generated {
			password = "generated later"
		}
		switch {
		case row.QuotaMB < 0:
			row.Error = "The size must not be negative"
		case strings.ContainsRune(row.password, '\ufffd'):
			// The file is not UTF-8: the password would be stored with a wrong letter.
			row.Error = "A letter in the password cannot be read: save the file as “CSV UTF-8”"
		default:
			row.Error = mailboxProblem(local, password)
		}
		if row.Error != "" {
			continue
		}
		if first := seen[row.Address]; first != 0 {
			row.Error = fmt.Sprintf("The same address is on line %d", first)
			continue
		}
		seen[row.Address] = row.Line
		var exists int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM mailboxes WHERE email=?", row.Address).Scan(&exists); err != nil {
			row.Error = "The address could not be checked"
		} else if exists > 0 {
			row.Error = "Mailbox exists"
		} else if s.isMailingList(row.Address) {
			row.Error = row.Address + " is a mailing list"
		} else if used, max := s.limitUsage("max_email", mailboxCountQuery, row.domainID); max > 0 && used+count >= max {
			row.Error = fmt.Sprintf("The package allows %d mailboxes", max)
		} else {
			row.Error = s.mailQuotaProblem(accountID, 0, totalMB, row.QuotaMB)
		}
		if row.Error == "" {
			count++
			totalMB += int64(row.QuotaMB)
		}
	}
}

func (s *Server) checkForwarderRows(r *http.Request, rows []*mailCSVRow, domains map[string]int64) {
	seen := map[string]int{}
	for _, row := range rows {
		if row.Error != "" {
			continue
		}
		row.Address = strings.ToLower(strings.TrimSpace(row.cells[0]))
		local, domain := row.rowDomain(domains)
		if row.Error != "" {
			continue
		}
		if !agentLocalRE.MatchString(local) {
			row.Error = "Invalid forwarder address"
			continue
		}
		row.Address, row.Destination, _, row.Error = s.checkForwarder(r, row.domainID, domain, row.Address, row.cells[1])
		if row.Error == "" && !strings.HasPrefix(row.Destination, "|") {
			if name, _, _ := strings.Cut(strings.ToLower(row.Destination), "@"); !agentLocalRE.MatchString(name) {
				row.Error = "Invalid forwarder address"
			} else if strings.EqualFold(row.Destination, row.Address) {
				row.Error = "The address forwards to itself"
			}
		}
		if row.Error != "" {
			continue
		}
		if first := seen[row.Address]; first != 0 {
			row.Error = fmt.Sprintf("The same address is on line %d: one address has one forwarder. For several people, make a mailing list", first)
			continue
		}
		seen[row.Address] = row.Line
		var exists int
		if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM mail_forwarders WHERE source=?", row.Address).Scan(&exists); err != nil {
			row.Error = "The address could not be checked"
		} else if exists > 0 {
			row.Error = "Forwarder exists"
		}
	}
}

// generatedMailPassword starts with a letter or digit: a spreadsheet would read a leading "-"
// as a formula and change the password in the customer's list.
func generatedMailPassword() string {
	for {
		if p := security.RandomToken(18); p[0] != '-' && p[0] != '_' {
			return p
		}
	}
}

func (s *Server) createMailboxRow(r *http.Request, accountID int64, row *mailCSVRow) {
	password := row.password
	if row.Generated {
		password = generatedMailPassword()
	}
	// The queue gets the hash only, so no password of the file is ever stored.
	hash, err := security.SHA512Crypt(password)
	if err != nil {
		row.Error = "The password could not be set"
		return
	}
	local, _, _ := strings.Cut(row.Address, "@")
	res, err := s.Store.DB.Exec(`INSERT INTO mailboxes(domain_id,email,local_part,quota_mb,status) VALUES (?,?,?,?,'pending')`, row.domainID, row.Address, local, row.QuotaMB)
	if err != nil {
		row.Error = "Mailbox exists"
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("mail.mailbox", map[string]any{"accountId": accountID, "csv": 1, "mailboxId": id, "email": row.Address, "passwordHash": hash, "quotaMb": row.QuotaMB}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM mailboxes WHERE id=?", id)
		row.Error = "Could not queue the job"
		return
	}
	row.Created = true
	if row.Generated {
		row.NewPassword = password
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.mailbox.create", "mailbox", security.Itoa(id), map[string]any{"email": row.Address, "from": "csv"})
}

func (s *Server) createForwarderRow(r *http.Request, accountID int64, row *mailCSVRow) {
	res, err := s.Store.DB.Exec(`INSERT INTO mail_forwarders(domain_id,source,destination,status) VALUES (?,?,?,'pending')`, row.domainID, row.Address, row.Destination)
	if err != nil {
		row.Error = "Forwarder exists"
		return
	}
	id, _ := res.LastInsertId()
	if s.queueJob("mail.forwarder", map[string]any{"accountId": accountID, "csv": 1, "forwarderId": id, "source": row.Address, "destination": row.Destination}) == 0 {
		_, _ = s.Store.DB.Exec("DELETE FROM mail_forwarders WHERE id=?", id)
		row.Error = "Could not queue the job"
		return
	}
	row.Created = true
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "mail.forwarder.create", "forwarder", security.Itoa(id), map[string]any{"source": row.Address, "destination": row.Destination, "from": "csv"})
}
