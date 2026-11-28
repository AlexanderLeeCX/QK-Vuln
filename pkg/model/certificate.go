package model

import "time"

type CertificateRecord struct {
	Host         string
	SNI          string
	IP           string
	Port         int
	TLSVersion   string
	Cipher       string
	SHA256       string
	SubjectCN    string
	SubjectOrg   []string
	IssuerCN     string
	IssuerOrg    []string
	SAN          []string
	SerialNumber string
	NotBefore    *time.Time
	NotAfter     *time.Time
	SelfSigned   bool
	Expired      bool
	Mismatched   bool
	Untrusted    bool
	Wildcard     bool
	PEM          string
	Raw          []byte
}
