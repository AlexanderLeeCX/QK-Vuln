package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
	"github.com/qk-vuln/qk-vuln/internal/vuln"
	"github.com/qk-vuln/qk-vuln/pkg/model"
	"github.com/qk-vuln/qk-vuln/pkg/parser"
	"github.com/qk-vuln/qk-vuln/pkg/security"
)

func (processor *Processor) processVulnerabilities(ctx context.Context, artifactID int64) error {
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
	if err := parser.ParseNuclei(object, func(record model.VulnRecord) error {
		return processor.db.Transaction(func(tx *gorm.DB) error {
			if err := processor.persistVulnerability(tx, record, artifact, task, subtask, auth, policy.Level, policy.IsIntrusive); err != nil {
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

func (processor *Processor) persistVulnerability(tx *gorm.DB, record model.VulnRecord, artifact store.ScanArtifact, task store.ScanTask, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	target, err := vulnerabilityTarget(record)
	if err != nil {
		return err
	}
	matched := false
	for _, input := range subtask.Targets {
		candidate, err := scope.ParseTarget(input.TargetValue)
		if err == nil && candidate.Type == scope.TargetURL && candidate.Value == target.Value {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("scope violation: vulnerability result is outside subtask whitelist")
	}
	if result := scope.Evaluate(auth, target, scope.ScanLevel(level), intrusive, time.Now()); result.Decision != scope.Allow {
		return fmt.Errorf("vulnerability target authorization denied")
	}
	var template store.VulnTemplate
	if err := tx.Where("engine_code = 'nuclei' AND template_id = ? AND is_current = true", record.RuleID).First(&template).Error; err != nil {
		return fmt.Errorf("unregistered Nuclei template: %w", err)
	}
	if !template.IsEnabled || !template.IsSigned || template.IsIntrusive || template.ReviewStatus != "APPROVED" {
		return fmt.Errorf("template is not approved for execution")
	}
	severity := record.Severity
	if severity == "" {
		severity = "UNKNOWN"
	}
	vulnerability := store.Vulnerability{VulnKey: "nuclei:" + record.RuleID, Title: record.Name, Description: record.Description,
		Category: "MISCONFIG", CVEIDs: dbStringArray(record.CVEs), CWEIDs: dbStringArray(record.CWEs), DefaultSeverity: severity, CVSSScore: record.CVSSScore,
		CVSSVector: record.CVSSVector, Remediation: record.Remediation, ReferenceLinks: jsonBytes(record.References), Tags: dbStringArray(record.Tags), Source: "NUCLEI"}
	if err := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "vuln_key"}},
		DoUpdates: clause.Assignments(map[string]any{"title": record.Name, "description": record.Description,
			"cve_ids": dbStringArray(record.CVEs), "cwe_ids": dbStringArray(record.CWEs), "default_severity": severity, "cvss_score": record.CVSSScore,
			"cvss_vector": record.CVSSVector, "remediation": record.Remediation, "reference_links": jsonBytes(record.References), "tags": dbStringArray(record.Tags)}),
	}).Create(&vulnerability).Error; err != nil {
		return err
	}
	var hostAssetID int64
	if target.Addr.IsValid() {
		hostAssetID, err = processor.ensureIPAsset(tx, target.Addr, task.ID)
	} else {
		hostAssetID, err = processor.ensureDomainAsset(tx, target.Host, task, subtask, scope.Result{Decision: scope.Allow})
	}
	if err != nil {
		return err
	}
	var asset store.Asset
	if err := tx.First(&asset, hostAssetID).Error; err != nil {
		return err
	}
	var ipAddress *string
	if record.IP != "" {
		addr, err := netip.ParseAddr(record.IP)
		if err != nil {
			return err
		}
		value := addr.Unmap().String()
		ipAddress = &value
	}
	hash := sha256.Sum256([]byte(target.Value))
	var endpoint store.WebEndpoint
	var endpointID *int64
	if err := tx.Where("url_hash = ?", hex.EncodeToString(hash[:])).First(&endpoint).Error; err == nil {
		endpointID = &endpoint.ID
	}
	var portID *int64
	if ipAddress != nil {
		var port store.Port
		if err := tx.Where("ip = ? AND port = ? AND protocol = 'TCP'", *ipAddress, target.Port).First(&port).Error; err == nil {
			portID = &port.ID
		}
	}
	fingerprint := findingFingerprint(record, target)
	var finding store.VulnFinding
	findErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("fingerprint = ?", fingerprint).First(&finding).Error
	newFinding := errors.Is(findErr, gorm.ErrRecordNotFound)
	previousStatus := finding.Status
	if findErr != nil && !newFinding {
		return findErr
	}
	criticality := "NORMAL"
	if asset.Criticality != nil {
		criticality = *asset.Criticality
	} else if asset.ProjectID != nil {
		var project store.Project
		if err := tx.First(&project, *asset.ProjectID).Error; err == nil {
			criticality = project.Criticality
		}
	}
	verification := "UNVERIFIED"
	if !newFinding {
		verification = finding.VerificationStatus
	}
	riskScore, riskLevel := vuln.Calculate(vuln.RiskInput{Severity: severity, CVSS: record.CVSSScore, Criticality: criticality,
		Exposure: asset.Exposure, Verification: verification})
	portNumber := target.Port
	if newFinding {
		finding = store.VulnFinding{Fingerprint: fingerprint, VulnerabilityID: vulnerability.ID, TemplateID: &template.ID,
			EngineCode: "nuclei", RuleID: record.RuleID, AssetID: hostAssetID, PortID: portID, WebEndpointID: endpointID,
			ProjectID: asset.ProjectID, Host: target.Host, IP: ipAddress, Port: &portNumber, Protocol: strings.ToUpper(schemeOf(target.Value)),
			URL: target.Value, MatcherName: record.MatcherName, Title: record.Name, Severity: severity, CVSSScore: record.CVSSScore,
			RiskScore: riskScore, RiskLevel: riskLevel, VerificationStatus: "UNVERIFIED", Status: "OPEN",
			FirstFoundAt: artifact.CreatedAt, LastFoundAt: artifact.CreatedAt, FoundCount: 1, LastTaskID: &task.ID}
		if err := tx.Create(&finding).Error; err != nil {
			return err
		}
	} else {
		status := finding.Status
		if status == "FIXED" {
			status = "REOPENED"
		} else if status == "CLOSED" && (finding.VerificationStatus == "FALSE_POSITIVE" || finding.VerificationStatus == "NOT_AFFECTED") && (finding.SuppressedHash == nil || *finding.SuppressedHash != template.ContentHash) {
			status = "OPEN"
		}
		if err := tx.Model(&store.VulnFinding{}).Where("id = ?", finding.ID).Updates(map[string]any{
			"last_found_at": artifact.CreatedAt, "last_task_id": task.ID, "risk_score": riskScore, "risk_level": riskLevel,
			"status": status, "miss_count": 0, "risk_dirty": false,
		}).Error; err != nil {
			return err
		}
		finding.Status = status
	}
	occurrence := store.VulnOccurrence{ObservedAt: artifact.CreatedAt, FindingID: finding.ID, TaskID: task.ID, SubtaskID: subtask.ID,
		ArtifactID: artifact.ID, EngineVersion: artifact.EngineVersion, TemplateHash: template.ContentHash, MatchedAt: record.MatchedAt,
		Extracted: jsonBytes(record.Extracted), Request: security.RedactEvidence(record.Request, 16*1024),
		Response: security.RedactEvidence(record.Response, 32*1024), CurlCommand: security.RedactEvidence(record.CurlCommand, 16*1024)}
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&occurrence)
	if result.Error != nil {
		return result.Error
	}
	if occurrence.ID == 0 {
		if err := tx.Where("subtask_id = ? AND finding_id = ? AND observed_at = ?", subtask.ID, finding.ID, artifact.CreatedAt).First(&occurrence).Error; err != nil {
			return err
		}
	}
	if err := tx.Model(&store.VulnFinding{}).Where("id = ?", finding.ID).Update("latest_occurrence_id", occurrence.ID).Error; err != nil {
		return err
	}
	if result.RowsAffected == 0 {
		return nil
	}
	if !newFinding {
		if err := tx.Model(&store.VulnFinding{}).Where("id = ?", finding.ID).Update("found_count", gorm.Expr("found_count + 1")).Error; err != nil {
			return err
		}
	}
	if !newFinding && previousStatus == finding.Status {
		return nil
	}
	action := "CREATED"
	if !newFinding {
		action = "REOPENED"
	}
	return tx.Create(&store.VulnFindingActivity{FindingID: finding.ID, Action: action, FromValue: previousStatus, ToValue: finding.Status, TaskID: &task.ID}).Error
}

func vulnerabilityTarget(record model.VulnRecord) (scope.Target, error) {
	raw := record.MatchedAt
	if raw == "" {
		raw = record.Host
	}
	if !strings.Contains(raw, "://") {
		scheme := "http"
		if record.Port == 443 {
			scheme = "https"
		}
		raw = scheme + "://" + raw
	}
	target, err := scope.ParseTarget(raw)
	if err != nil || target.Type != scope.TargetURL {
		return scope.Target{}, fmt.Errorf("invalid vulnerability target")
	}
	return target, nil
}

func findingFingerprint(record model.VulnRecord, target scope.Target) string {
	parsed, _ := url.Parse(target.Value)
	queryNames := make([]string, 0)
	if parsed != nil {
		for name := range parsed.Query() {
			queryNames = append(queryNames, name)
		}
	}
	sort.Strings(queryNames)
	urlKey := schemeOf(target.Value) + "://" + target.Host + ":" + strconv.Itoa(target.Port) + target.Path
	if len(queryNames) > 0 {
		urlKey += "?" + strings.Join(queryNames, "&")
	}
	ruleKey := "nuclei:" + record.RuleID
	if record.RuleID == "" && len(record.CVEs) > 0 {
		ruleKey = "cve:" + record.CVEs[0]
	}
	raw := strings.Join([]string{ruleKey, strings.ToLower(target.Host), strconv.Itoa(target.Port), strings.ToUpper(schemeOf(target.Value)), urlKey, record.MatcherName}, "|")
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:])
}

func dbStringArray(values []string) pq.StringArray {
	if values == nil {
		return pq.StringArray{}
	}
	return pq.StringArray(values)
}

func jsonBytes(value any) store.JSONB {
	encoded, _ := json.Marshal(value)
	return store.JSONB(encoded)
}
