package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
	"github.com/qk-vuln/qk-vuln/pkg/model"
	"github.com/qk-vuln/qk-vuln/pkg/parser"
)

func (processor *Processor) processCertificates(ctx context.Context, artifactID int64) error {
	var artifact store.ScanArtifact
	if err := processor.db.First(&artifact, artifactID).Error; err != nil {
		return err
	}
	var subtask store.ScanSubtask
	if err := processor.db.Preload("Targets").First(&subtask, artifact.SubtaskID).Error; err != nil {
		return err
	}
	var task store.ScanTask
	if err := processor.db.First(&task, subtask.TaskID).Error; err != nil {
		return err
	}
	authModel, err := authorization.NewService(processor.db).Get(task.AuthorizationID)
	if err != nil {
		return err
	}
	auth, err := authorization.ToScope(authModel)
	if err != nil {
		return err
	}
	var policy struct {
		Level       string `json:"level"`
		IsIntrusive bool   `json:"is_intrusive"`
	}
	if err := json.Unmarshal(task.PolicySnapshot, &policy); err != nil {
		return err
	}
	var file store.FileObject
	if err := processor.db.First(&file, artifact.FileID).Error; err != nil {
		return err
	}
	object, err := processor.storage.Download(ctx, file.ObjectKey)
	if err != nil {
		return err
	}
	defer object.Close()
	parsed := 0
	if err := parser.ParseCertificates(object, func(record model.CertificateRecord) error {
		return processor.db.Transaction(func(tx *gorm.DB) error {
			if err := processor.persistCertificate(tx, record, task, subtask, auth, policy.Level, policy.IsIntrusive); err != nil {
				return err
			}
			parsed++
			return nil
		})
	}); err != nil {
		return err
	}
	now := time.Now()
	if err := processor.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.ScanArtifact{}).Where("id = ?", artifact.ID).Updates(map[string]any{
			"parse_status": "DONE", "parsed_records": parsed, "record_count": parsed, "parsed_at": now,
		}).Error; err != nil {
			return err
		}
		return tx.Model(&store.ScanSubtask{}).Where("id = ?", subtask.ID).Update("result_status", "DONE").Error
	}); err != nil {
		return err
	}
	return processor.orchestrator.AfterProcessing(subtask.ID)
}

func (processor *Processor) persistCertificate(tx *gorm.DB, record model.CertificateRecord, task store.ScanTask, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	host := record.SNI
	if host == "" {
		host = record.Host
	}
	target, err := scope.ParseTarget(net.JoinHostPort(host, strconv.Itoa(record.Port)))
	if err != nil || target.Type != scope.TargetHostPort {
		return fmt.Errorf("invalid certificate target")
	}
	matched := false
	for _, input := range subtask.Targets {
		candidate, err := scope.ParseTarget(input.TargetValue)
		if err == nil && candidate.Host == target.Host && candidate.Port == target.Port && (candidate.Type == scope.TargetHostPort || candidate.Type == scope.TargetURL) {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("scope violation: certificate result is outside subtask whitelist")
	}
	if result := scope.Evaluate(auth, target, scope.ScanLevel(level), intrusive, time.Now()); result.Decision != scope.Allow {
		return fmt.Errorf("certificate target authorization denied")
	}
	if len(record.PEM) > 1<<20 {
		return fmt.Errorf("certificate PEM is too large")
	}
	ip := record.IP
	if ip == "" && target.Addr.IsValid() {
		ip = target.Addr.String()
	}
	if ip != "" {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return err
		}
		ipTarget, _ := scope.ParseTarget(netip.AddrPortFrom(addr.Unmap(), uint16(record.Port)).String())
		if result := scope.Evaluate(auth, ipTarget, scope.ScanLevel(level), intrusive, time.Now()); result.Decision == scope.Deny {
			return fmt.Errorf("certificate resolved address denied")
		}
	}
	now := time.Now()
	certificate := store.Certificate{SHA256: record.SHA256, SubjectCN: record.SubjectCN, SubjectOrg: strings.Join(record.SubjectOrg, ", "),
		IssuerCN: record.IssuerCN, IssuerOrg: strings.Join(record.IssuerOrg, ", "), SAN: uniqueStrings(record.SAN), SerialNumber: record.SerialNumber,
		NotBefore: record.NotBefore, NotAfter: record.NotAfter, IsSelfSigned: boolPointer(record.SelfSigned), IsExpired: boolPointer(record.Expired),
		IsMismatched: boolPointer(record.Mismatched), IsUntrusted: boolPointer(record.Untrusted), IsWildcard: boolPointer(record.Wildcard),
		PEM: record.PEM, FirstSeenAt: now, LastSeenAt: now}
	if err := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "sha256"}},
		DoUpdates: clause.Assignments(map[string]any{
			"subject_cn": record.SubjectCN, "subject_org": strings.Join(record.SubjectOrg, ", "), "issuer_cn": record.IssuerCN,
			"issuer_org": strings.Join(record.IssuerOrg, ", "), "san": pq.StringArray(uniqueStrings(record.SAN)), "serial_number": record.SerialNumber,
			"not_before": record.NotBefore, "not_after": record.NotAfter, "is_self_signed": record.SelfSigned, "is_expired": record.Expired,
			"is_mismatched": record.Mismatched, "is_untrusted": record.Untrusted, "is_wildcard": record.Wildcard, "pem": record.PEM, "last_seen_at": now,
		}),
	}).Create(&certificate).Error; err != nil {
		return err
	}
	verified := false
	if err := tx.Model(&store.WebEndpoint{}).Where("host = ? AND port = ? AND scheme = 'https'", target.Host, record.Port).Updates(map[string]any{
		"cert_id": certificate.ID, "tls_version": record.TLSVersion, "cipher": record.Cipher, "tls_verified": verified, "last_seen_at": now,
	}).Error; err != nil {
		return err
	}
	if ip != "" {
		if err := tx.Model(&store.Port{}).Where("ip = ? AND port = ? AND protocol = 'TCP'", ip, record.Port).Updates(map[string]any{
			"cert_id": certificate.ID, "last_seen_at": now,
		}).Error; err != nil {
			return err
		}
	}
	return nil
}

func boolPointer(value bool) *bool { return &value }

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}
