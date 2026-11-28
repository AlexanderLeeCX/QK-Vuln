package store

import (
	"encoding/json"
	"strconv"
	"time"

	"gorm.io/gorm"
)

type AuditEntry struct {
	UserID       int64
	Username     string
	Action       string
	ResourceType string
	ResourceID   int64
	Result       string
	Detail       any
	ClientIP     string
	UserAgent    string
	TraceID      string
}

func WriteAudit(db *gorm.DB, entry AuditEntry) error {
	detail := "{}"
	if entry.Detail != nil {
		encoded, err := json.Marshal(entry.Detail)
		if err != nil {
			return err
		}
		detail = string(encoded)
	}
	if entry.Result == "" {
		entry.Result = "SUCCESS"
	}
	return db.Create(&AuditLog{
		OccurredAt:   time.Now(),
		UserID:       &entry.UserID,
		Username:     entry.Username,
		Action:       entry.Action,
		ResourceType: entry.ResourceType,
		ResourceID:   strconv.FormatInt(entry.ResourceID, 10),
		Result:       entry.Result,
		Detail:       detail,
		ClientIP:     entry.ClientIP,
		UserAgent:    entry.UserAgent,
		TraceID:      entry.TraceID,
	}).Error
}
