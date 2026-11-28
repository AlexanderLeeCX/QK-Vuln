package parser

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/qk-vuln/qk-vuln/pkg/model"
)

func ParseCertificates(reader io.Reader, emit func(model.CertificateRecord) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var raw struct {
			Host            string    `json:"host"`
			SNI             string    `json:"sni"`
			IP              string    `json:"ip"`
			Port            string    `json:"port"`
			TLSVersion      string    `json:"tls_version"`
			Cipher          string    `json:"cipher"`
			Error           string    `json:"error"`
			Expired         bool      `json:"expired"`
			SelfSigned      bool      `json:"self_signed"`
			Mismatched      bool      `json:"mismatched"`
			Untrusted       bool      `json:"untrusted"`
			NotBefore       time.Time `json:"not_before"`
			NotAfter        time.Time `json:"not_after"`
			SubjectCN       string    `json:"subject_cn"`
			SubjectOrg      []string  `json:"subject_org"`
			SubjectAN       []string  `json:"subject_an"`
			SAN             []string  `json:"san"`
			Serial          string    `json:"serial"`
			IssuerCN        string    `json:"issuer_cn"`
			IssuerOrg       []string  `json:"issuer_org"`
			Wildcard        bool      `json:"wildcard_certificate"`
			Certificate     string    `json:"certificate"`
			FingerprintHash struct {
				SHA256 string `json:"sha256"`
			} `json:"fingerprint_hash"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			return err
		}
		if raw.Error != "" {
			continue
		}
		port, err := strconv.Atoi(raw.Port)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid tlsx port")
		}
		fingerprint := strings.ToLower(strings.TrimSpace(raw.FingerprintHash.SHA256))
		if fingerprint == "" && raw.Certificate != "" {
			block, _ := pem.Decode([]byte(raw.Certificate))
			if block != nil {
				digest := sha256.Sum256(block.Bytes)
				fingerprint = hex.EncodeToString(digest[:])
			}
		}
		if fingerprint == "" {
			continue
		}
		if _, err := hex.DecodeString(fingerprint); err != nil || len(fingerprint) != 64 {
			return fmt.Errorf("invalid certificate SHA256")
		}
		record := model.CertificateRecord{Host: raw.Host, SNI: raw.SNI, IP: raw.IP, Port: port, TLSVersion: raw.TLSVersion,
			Cipher: raw.Cipher, SHA256: fingerprint, SubjectCN: raw.SubjectCN, SubjectOrg: raw.SubjectOrg,
			IssuerCN: raw.IssuerCN, IssuerOrg: raw.IssuerOrg, SAN: append(raw.SAN, raw.SubjectAN...), SerialNumber: raw.Serial,
			SelfSigned: raw.SelfSigned, Expired: raw.Expired, Mismatched: raw.Mismatched, Untrusted: raw.Untrusted,
			Wildcard: raw.Wildcard, PEM: raw.Certificate, Raw: append([]byte(nil), line...)}
		if !raw.NotBefore.IsZero() {
			record.NotBefore = &raw.NotBefore
		}
		if !raw.NotAfter.IsZero() {
			record.NotAfter = &raw.NotAfter
		}
		if err := emit(record); err != nil {
			return err
		}
	}
	return scanner.Err()
}
