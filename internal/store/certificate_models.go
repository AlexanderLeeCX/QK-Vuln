package store

import (
	"time"

	"github.com/lib/pq"
)

type Certificate struct {
	ID            int64          `json:"id"`
	SHA256        string         `gorm:"column:sha256" json:"sha256"`
	SubjectCN     string         `json:"subject_cn"`
	SubjectOrg    string         `json:"subject_org"`
	IssuerCN      string         `json:"issuer_cn"`
	IssuerOrg     string         `json:"issuer_org"`
	SAN           pq.StringArray `gorm:"type:text[]" json:"san"`
	SerialNumber  string         `json:"serial_number"`
	NotBefore     *time.Time     `json:"not_before"`
	NotAfter      *time.Time     `json:"not_after"`
	IsSelfSigned  *bool          `json:"is_self_signed"`
	IsExpired     *bool          `json:"is_expired"`
	IsMismatched  *bool          `json:"is_mismatched"`
	IsUntrusted   *bool          `json:"is_untrusted"`
	IsWildcard    *bool          `json:"is_wildcard"`
	SignatureAlgo string         `json:"signature_algo"`
	PublicKeyAlgo string         `json:"public_key_algo"`
	PublicKeyBits *int           `json:"public_key_bits"`
	PEM           string         `json:"pem"`
	FirstSeenAt   time.Time      `json:"first_seen_at"`
	LastSeenAt    time.Time      `json:"last_seen_at"`
}

func (Certificate) TableName() string { return "qk_certificate" }
