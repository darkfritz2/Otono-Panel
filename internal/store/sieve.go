package store

// Sieve scripts of mailboxes: filters and the autoresponder in one script per mailbox, used
// by the API and by imports (the worker).

import (
	"encoding/json"
	"fmt"
	"strings"
)

// SieveQuote escapes a one-line value for a Sieve string literal, so user text cannot close
// the string and add script commands. A quoted Sieve string knows only \" and \\ (RFC 5228):
// a line break becomes a space here (header values, folders, addresses are one line).
func SieveQuote(value string) string {
	value = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(value)
	return sieveEscape(value)
}

// SieveQuoteText escapes a multi-line text (an autoresponder body): its line breaks stay,
// which a quoted Sieve string may hold.
func SieveQuoteText(value string) string {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")
	return sieveEscape(value)
}

func sieveEscape(value string) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	value = strings.ReplaceAll(value, "\\", "\\\\")
	return strings.ReplaceAll(value, "\"", "\\\"")
}

// QueueSieve builds the whole Sieve script of a mailbox from its filters and its
// autoresponder, then queues the job that installs it.
func (s *Store) QueueSieve(mailboxID int64) error {
	var email string
	if err := s.DB.QueryRow("SELECT email FROM mailboxes WHERE id=?", mailboxID).Scan(&email); err != nil {
		return err
	}
	var builder strings.Builder
	builder.WriteString(`require ["vacation","fileinto","imap4flags"];` + "\n")
	rows, _ := s.DB.Query("SELECT field,operator,value,action,action_value FROM mail_filters WHERE mailbox_id=? ORDER BY id", mailboxID)
	if rows != nil {
		for rows.Next() {
			var field, operator, value, action, actionValue string
			if rows.Scan(&field, &operator, &value, &action, &actionValue) != nil {
				continue
			}
			header := map[string]string{"from": "From", "to": "To", "subject": "Subject", "any": "Subject"}[field]
			condition := fmt.Sprintf(`header :%s "%s" "%s"`, operator, header, SieveQuote(value))
			if field == "any" {
				condition = fmt.Sprintf(`anyof (header :%s "From" "%s", header :%s "Subject" "%s")`, operator, SieveQuote(value), operator, SieveQuote(value))
			}
			switch action {
			case "discard":
				builder.WriteString("if " + condition + " { discard; stop; }\n")
			case "redirect":
				builder.WriteString("if " + condition + " { redirect \"" + SieveQuote(actionValue) + "\"; stop; }\n")
			default:
				builder.WriteString("if " + condition + " { fileinto \"" + SieveQuote(actionValue) + "\"; stop; }\n")
			}
		}
		rows.Close()
	}
	var subject, body string
	if err := s.DB.QueryRow("SELECT subject,body FROM mail_autoresponders WHERE mailbox_id=?", mailboxID).Scan(&subject, &body); err == nil {
		builder.WriteString(fmt.Sprintf("vacation :days 1 :subject \"%s\" \"%s\";\n", SieveQuote(subject), SieveQuoteText(body)))
	}
	script := builder.String()
	payload, _ := json.Marshal(map[string]any{"mailboxId": mailboxID, "email": email, "script": script})
	_, err := s.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('mail.sieve','queued',?)`, string(payload))
	return err
}
