package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
	"github.com/qk-vuln/qk-vuln/pkg/model"
	"github.com/qk-vuln/qk-vuln/pkg/parser"
)

func (processor *Processor) processDiscovery(ctx context.Context, artifactID int64) error {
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
	if err := parser.ParseDiscovery(subtask.EngineCode, object, func(record model.DiscoveryRecord) error {
		return processor.db.Transaction(func(tx *gorm.DB) error {
			if err := processor.persistDiscovery(tx, record, task, subtask, auth, policy.Level, policy.IsIntrusive); err != nil {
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
		return tx.Model(&store.ScanSubtask{}).Where("id = ?", subtask.ID).Updates(map[string]any{
			"result_status": "DONE", "stats": store.JSONB(fmt.Sprintf(`{"records":%d}`, parsed)),
		}).Error
	}); err != nil {
		return err
	}
	return processor.orchestrator.AfterProcessing(subtask.ID)
}

func (processor *Processor) persistDiscovery(tx *gorm.DB, record model.DiscoveryRecord, task store.ScanTask, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	switch record.Kind {
	case model.RecordSubdomain:
		return processor.persistSubdomain(tx, *record.Subdomain, task, subtask, auth, level, intrusive)
	case model.RecordDNS:
		return processor.persistDNS(tx, *record.DNS, task, subtask, auth, level, intrusive)
	case model.RecordWeb:
		return processor.persistWeb(tx, *record.Web, task, subtask, auth, level, intrusive)
	default:
		return fmt.Errorf("unknown discovery record")
	}
}

func (processor *Processor) persistSubdomain(tx *gorm.DB, record model.SubdomainRecord, task store.ScanTask, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	target, err := scope.ParseTarget(record.Domain)
	if err != nil || target.Type != scope.TargetDomain {
		return fmt.Errorf("invalid discovered domain")
	}
	decision := scope.Evaluate(auth, target, scope.ScanLevel(level), intrusive, time.Now())
	assetID, err := processor.ensureDomainAsset(tx, target.Host, task, subtask, decision)
	if err != nil {
		return err
	}
	return insertCandidate(tx, task.ID, subtask.ID, &assetID, "DNS_RESOLVE", target, decision)
}

func (processor *Processor) persistDNS(tx *gorm.DB, record model.DNSRecord, task store.ScanTask, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	if !domainInWhitelist(record.Domain, subtask) {
		return fmt.Errorf("DNS result is outside subtask whitelist")
	}
	target, err := scope.ParseTarget(record.Domain)
	if err != nil {
		return err
	}
	domainDecision := scope.Evaluate(auth, target, scope.ScanLevel(level), intrusive, time.Now())
	domainAssetID, err := processor.ensureDomainAsset(tx, target.Host, task, subtask, domainDecision)
	if err != nil {
		return err
	}
	now := time.Now()
	dns := store.DNSRecord{DomainAssetID: domainAssetID, RecordType: record.RecordType, RecordValue: record.Value, IsActive: true, FirstSeenAt: now, LastSeenAt: now}
	if err := tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "domain_asset_id"}, {Name: "record_type"}, {Name: "record_value"}},
		DoUpdates: clause.Assignments(map[string]any{"last_seen_at": now, "is_active": true}),
	}).Create(&dns).Error; err != nil {
		return err
	}
	switch record.RecordType {
	case "A", "AAAA":
		addr, err := netip.ParseAddr(record.Value)
		if err != nil {
			return fmt.Errorf("invalid DNS IP record")
		}
		addr = addr.Unmap()
		ipTarget, _ := scope.ParseTarget(addr.String())
		decision := scope.Evaluate(auth, ipTarget, scope.ScanLevel(level), intrusive, time.Now())
		assetID, err := processor.ensureIPAssetDecision(tx, addr, task.ID, decision)
		if err != nil {
			return err
		}
		if err := ensureRelation(tx, domainAssetID, assetID, "RESOLVES_TO", "dnsx"); err != nil {
			return err
		}
		if decision.Decision == scope.Allow {
			if err := insertCandidate(tx, task.ID, subtask.ID, &assetID, "PORT_SCAN", ipTarget, decision); err != nil {
				return err
			}
		}
	case "CNAME":
		alias, err := scope.ParseTarget(record.Value)
		if err != nil || alias.Type != scope.TargetDomain {
			return fmt.Errorf("invalid CNAME target")
		}
		decision := scope.Evaluate(auth, alias, scope.ScanLevel(level), intrusive, time.Now())
		aliasID, err := processor.ensureDomainAsset(tx, alias.Host, task, subtask, decision)
		if err != nil {
			return err
		}
		if err := ensureRelation(tx, domainAssetID, aliasID, "CNAME_TO", "dnsx"); err != nil {
			return err
		}
	default:
		return nil
	}
	if domainDecision.Decision == scope.Allow {
		for _, scheme := range []string{"http", "https"} {
			webTarget, err := scope.ParseTarget(scheme + "://" + target.Host)
			if err != nil {
				return err
			}
			decision := scope.Evaluate(auth, webTarget, scope.ScanLevel(level), intrusive, time.Now())
			if err := insertCandidate(tx, task.ID, subtask.ID, &domainAssetID, "WEB_PROBE", webTarget, decision); err != nil {
				return err
			}
		}
	}
	return nil
}

func (processor *Processor) persistWeb(tx *gorm.DB, record model.WebRecord, task store.ScanTask, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	target, err := scope.ParseTarget(record.URL)
	if err != nil || target.Type != scope.TargetURL {
		return fmt.Errorf("invalid httpx URL")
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
		return fmt.Errorf("scope violation: Web result is outside subtask whitelist")
	}
	decision := scope.Evaluate(auth, target, scope.ScanLevel(level), intrusive, time.Now())
	if decision.Decision != scope.Allow {
		return fmt.Errorf("scope violation: Web result authorization denied")
	}
	var hostAssetID int64
	if target.Addr.IsValid() {
		hostAssetID, err = processor.ensureIPAsset(tx, target.Addr, task.ID)
	} else {
		hostAssetID, err = processor.ensureDomainAsset(tx, target.Host, task, subtask, decision)
	}
	if err != nil {
		return err
	}
	var ipAddress *string
	if record.IP != "" {
		addr, err := netip.ParseAddr(record.IP)
		if err != nil {
			return fmt.Errorf("invalid httpx IP")
		}
		value := addr.Unmap().String()
		ipAddress = &value
		ipTarget, _ := scope.ParseTarget(netip.AddrPortFrom(addr.Unmap(), uint16(target.Port)).String())
		if result := scope.Evaluate(auth, ipTarget, scope.ScanLevel(level), intrusive, time.Now()); result.Decision == scope.Deny {
			return fmt.Errorf("scope violation: httpx resolved address denied")
		}
	}
	hash := sha256.Sum256([]byte(target.Value))
	now := time.Now()
	statusCode := int16(record.StatusCode)
	var contentLength *int64
	if record.ContentLength > 0 {
		contentLength = &record.ContentLength
	}
	techJSON, _ := json.Marshal(record.Tech)
	var responseTimeMS *int
	if record.ResponseTimeMS > 0 {
		responseTimeMS = &record.ResponseTimeMS
	}
	endpoint := store.WebEndpoint{URL: target.Value, URLHash: hex.EncodeToString(hash[:]), Scheme: schemeOf(target.Value), Host: target.Host,
		Port: target.Port, Path: target.Path, HostAssetID: &hostAssetID, IP: ipAddress, StatusCode: &statusCode,
		Title: record.Title, ContentType: record.ContentType, ContentLength: contentLength, Webserver: record.Webserver,
		Location: record.Location, BodyHash: record.BodyHash, FaviconHash: record.FaviconHash, Tech: store.JSONB(techJSON),
		CDNName: record.CDNName, ResponseTimeMS: responseTimeMS, Status: "ACTIVE", FirstSeenAt: now, LastSeenAt: now, LastTaskID: &task.ID}
	if ipAddress != nil {
		var port store.Port
		if err := tx.Where("ip = ? AND port = ? AND protocol = 'TCP'", *ipAddress, target.Port).First(&port).Error; err == nil {
			endpoint.PortID = &port.ID
		}
	}
	if err := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "url_hash"}},
		DoUpdates: clause.Assignments(map[string]any{
			"host_asset_id": hostAssetID, "port_id": endpoint.PortID, "ip": ipAddress, "status_code": statusCode,
			"title": record.Title, "content_type": record.ContentType, "content_length": contentLength,
			"webserver": record.Webserver, "location": record.Location, "body_hash": record.BodyHash,
			"favicon_hash": record.FaviconHash, "tech": store.JSONB(techJSON), "cdn_name": record.CDNName,
			"response_time_ms": responseTimeMS, "status": "ACTIVE", "last_seen_at": now, "last_task_id": task.ID,
		}),
	}).Create(&endpoint).Error; err != nil {
		return err
	}
	products := append([]string(nil), record.Tech...)
	if len(products) == 0 && record.Webserver != "" {
		products = append(products, record.Webserver)
	}
	for _, item := range products {
		product, version := splitTech(item)
		if product == "" {
			continue
		}
		var existing store.Fingerprint
		query := tx.Where("target_type = 'WEB' AND web_endpoint_id = ? AND lower(product) = lower(?) AND source = 'httpx' AND COALESCE(version, '') = ?", endpoint.ID, product, version)
		err := query.First(&existing).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fingerprint := store.Fingerprint{TargetType: "WEB", WebEndpointID: &endpoint.ID, Category: "OTHER", Product: product,
				Version: version, Source: "httpx", Confidence: 80, IsActive: true, FirstSeenAt: now, LastSeenAt: now}
			if err := tx.Create(&fingerprint).Error; err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if err := tx.Model(&store.Fingerprint{}).Where("id = ?", existing.ID).Updates(map[string]any{"last_seen_at": now, "is_active": true}).Error; err != nil {
			return err
		}
	}
	if schemeOf(target.Value) == "https" {
		tlsTarget, err := scope.ParseTarget(net.JoinHostPort(target.Host, strconv.Itoa(target.Port)))
		if err != nil {
			return err
		}
		decision := scope.Evaluate(auth, tlsTarget, scope.ScanLevel(level), intrusive, time.Now())
		if err := insertCandidate(tx, task.ID, subtask.ID, &hostAssetID, "WEB_PROBE", tlsTarget, decision); err != nil {
			return err
		}
	}
	if err := insertCandidate(tx, task.ID, subtask.ID, &hostAssetID, "VULN_SCAN", target, decision); err != nil {
		return err
	}
	return nil
}

func (processor *Processor) ensureDomainAsset(tx *gorm.DB, domain string, task store.ScanTask, subtask store.ScanSubtask, decision scope.Result) (int64, error) {
	var asset store.Asset
	err := tx.Where("asset_type = 'DOMAIN' AND asset_value = ?", domain).First(&asset).Error
	status := scopeStatus(decision.Decision)
	now := time.Now()
	if errors.Is(err, gorm.ErrRecordNotFound) {
		root, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			return 0, err
		}
		asset = store.Asset{AssetType: "DOMAIN", AssetValue: domain, Source: "DISCOVERY", DiscoveryEngine: subtask.EngineCode,
			DiscoveredByTaskID: &task.ID, ScopeStatus: status, MatchedAuthorizationID: &task.AuthorizationID,
			ScopeCheckedAt: &now, Exposure: "UNKNOWN", Status: "ACTIVE", IsEnabled: true, CreatedBy: &task.CreatedBy, FirstSeenAt: now, LastSeenAt: now}
		if err := tx.Create(&asset).Error; err != nil {
			return 0, err
		}
		extension := store.AssetDomain{AssetID: asset.ID, FQDN: domain, RootDomain: root, DomainReversed: reverseLabels(domain), Level: int16(strings.Count(domain, ".") + 1)}
		if err := tx.Create(&extension).Error; err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	}
	return asset.ID, tx.Model(&store.Asset{}).Where("id = ?", asset.ID).Updates(map[string]any{
		"last_seen_at": now, "scope_status": status, "scope_checked_at": now, "matched_authorization_id": task.AuthorizationID,
	}).Error
}

func insertCandidate(tx *gorm.DB, taskID, parentID int64, assetID *int64, stage string, target scope.Target, decision scope.Result) error {
	var ruleID *int64
	if decision.RuleID > 0 {
		ruleID = &decision.RuleID
	}
	item := store.ScanTaskTarget{TaskID: taskID, Stage: stage, TargetType: string(target.Type), TargetValue: target.Value,
		AssetID: assetID, Origin: "DISCOVERED", DiscoveredBySubtaskID: &parentID, ScopeResult: string(decision.Decision),
		ScopeRuleID: ruleID, ScopeReason: decision.Reason}
	return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&item).Error
}

func ensureRelation(tx *gorm.DB, src, dst int64, kind, source string) error {
	now := time.Now()
	relation := store.AssetRelation{SrcAssetID: src, DstAssetID: dst, RelationType: kind, Source: source, IsActive: true, FirstSeenAt: now, LastSeenAt: now}
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "src_asset_id"}, {Name: "dst_asset_id"}, {Name: "relation_type"}},
		DoUpdates: clause.Assignments(map[string]any{"last_seen_at": now, "is_active": true}),
	}).Create(&relation).Error
}

func domainInWhitelist(domain string, subtask store.ScanSubtask) bool {
	for _, input := range subtask.Targets {
		target, err := scope.ParseTarget(input.TargetValue)
		if err == nil && target.Type == scope.TargetDomain && target.Host == domain {
			return true
		}
	}
	return false
}

func scopeStatus(decision scope.Decision) string {
	switch decision {
	case scope.Allow:
		return "IN_SCOPE"
	case scope.Deny:
		return "OUT_OF_SCOPE"
	default:
		return "PENDING_CONFIRM"
	}
}

func splitTech(value string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(value), ":", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], parts[1]
}

func reverseLabels(domain string) string {
	parts := strings.Split(domain, ".")
	for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
		parts[left], parts[right] = parts[right], parts[left]
	}
	return strings.Join(parts, ".")
}

func schemeOf(value string) string {
	if strings.HasPrefix(value, "https://") {
		return "https"
	}
	return "http"
}

func processorArtifactEngine(db *gorm.DB, artifactID int64) string {
	var artifact store.ScanArtifact
	if err := db.Select("engine").First(&artifact, artifactID).Error; err != nil {
		return ""
	}
	return artifact.Engine
}
