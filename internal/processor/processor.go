package processor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lib/pq"
	"go.uber.org/zap"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/orchestrator"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/storage"
	"github.com/qk-vuln/qk-vuln/internal/store"
	"github.com/qk-vuln/qk-vuln/pkg/model"
	"github.com/qk-vuln/qk-vuln/pkg/parser"
)

type Processor struct {
	db           *gorm.DB
	storage      *storage.Store
	orchestrator *orchestrator.Service
	logger       *zap.Logger
}

func New(db *gorm.DB, objectStore *storage.Store, orchestratorService *orchestrator.Service, logger *zap.Logger) *Processor {
	return &Processor{db: db, storage: objectStore, orchestrator: orchestratorService, logger: logger}
}

func (processor *Processor) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var artifacts []store.ScanArtifact
			if err := processor.db.Where("parse_status = 'PENDING'").Order("id").Limit(20).Find(&artifacts).Error; err != nil {
				processor.logger.Error("query pending artifacts", zap.Error(err))
				continue
			}
			for _, artifact := range artifacts {
				if err := processor.ProcessArtifact(ctx, artifact.ID); err != nil {
					processor.logger.Error("process artifact", zap.Int64("artifact_id", artifact.ID), zap.Error(err))
				}
			}
			var tasks []store.ScanTask
			if err := processor.db.Select("id").Where("status = 'RUNNING'").Limit(100).Find(&tasks).Error; err == nil {
				for _, task := range tasks {
					if err := processor.orchestrator.Finalize(task.ID); err != nil {
						processor.logger.Error("finalize scan task", zap.Int64("task_id", task.ID), zap.Error(err))
					}
				}
			}
		}
	}
}

func (processor *Processor) ProcessArtifact(ctx context.Context, artifactID int64) error {
	result := processor.db.Model(&store.ScanArtifact{}).Where("id = ? AND parse_status = 'PENDING'", artifactID).Updates(map[string]any{
		"parse_status": "PARSING", "parser_version": "1.0.0",
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return nil
	}
	if err := processor.process(ctx, artifactID); err != nil {
		now := time.Now()
		processor.db.Model(&store.ScanArtifact{}).Where("id = ?", artifactID).Updates(map[string]any{"parse_status": "FAILED", "parse_error": err.Error(), "parsed_at": now})
		var artifact store.ScanArtifact
		if processor.db.First(&artifact, artifactID).Error == nil {
			processor.db.Model(&store.ScanSubtask{}).Where("id = ?", artifact.SubtaskID).Update("result_status", "FAILED")
			processor.db.Create(&store.ScanLog{LoggedAt: now, TaskID: parentTask(processor.db, artifact.SubtaskID), SubtaskID: &artifact.SubtaskID,
				Level: "ERROR", Source: "PROCESSOR", Message: "artifact processing failed", Context: store.JSONB("{}")})
			processor.orchestrator.Finalize(parentTask(processor.db, artifact.SubtaskID))
		}
		return err
	}
	return nil
}

func (processor *Processor) process(ctx context.Context, artifactID int64) error {
	engine := processorArtifactEngine(processor.db, artifactID)
	if engine == "nuclei" {
		return processor.processVulnerabilities(ctx, artifactID)
	}
	if engine == "tlsx" {
		return processor.processCertificates(ctx, artifactID)
	}
	if engine == "subfinder" || engine == "dnsx" || engine == "httpx" {
		return processor.processDiscovery(ctx, artifactID)
	}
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
	observedAt := artifact.CreatedAt
	batch := make([]model.PortRecord, 0, 500)
	parsed := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := processor.db.Transaction(func(tx *gorm.DB) error {
			for _, record := range batch {
				if err := processor.validateRecord(record, subtask, auth, policy.Level, policy.IsIntrusive); err != nil {
					return err
				}
				if err := processor.persistPort(tx, record, task.ID, subtask.ID); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		parsed += len(batch)
		batch = batch[:0]
		return nil
	}
	if err := parser.Parse(subtask.EngineCode, object, observedAt, func(record model.PortRecord) error {
		batch = append(batch, record)
		if len(batch) == 500 {
			return flush()
		}
		return nil
	}); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	now := time.Now()
	err = processor.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.ScanArtifact{}).Where("id = ?", artifact.ID).Updates(map[string]any{
			"parse_status": "DONE", "parsed_records": parsed, "parsed_at": now, "record_count": parsed,
		}).Error; err != nil {
			return err
		}
		return tx.Model(&store.ScanSubtask{}).Where("id = ?", subtask.ID).Updates(map[string]any{"result_status": "DONE", "stats": store.JSONB(fmt.Sprintf(`{"records":%d}`, parsed))}).Error
	})
	if err != nil {
		return err
	}
	return processor.orchestrator.AfterProcessing(subtask.ID)
}

func (processor *Processor) validateRecord(record model.PortRecord, subtask store.ScanSubtask, auth scope.Authorization, level string, intrusive bool) error {
	if !record.IP.IsValid() || record.Port < 1 || record.Port > 65535 {
		return fmt.Errorf("invalid parsed port record")
	}
	matched := false
	for _, targetModel := range subtask.Targets {
		target, err := scope.ParseTarget(targetModel.TargetValue)
		if err != nil {
			return err
		}
		if subtask.EngineCode == "nmap" {
			matched = target.Type == scope.TargetHostPort && target.Addr == record.IP && target.Port == record.Port
		} else {
			matched = (target.Type == scope.TargetIP && target.Addr == record.IP) || (target.Type == scope.TargetCIDR && target.Prefix.Contains(record.IP))
		}
		if matched {
			break
		}
	}
	if !matched {
		return fmt.Errorf("scope violation: result %s:%d is outside subtask whitelist", record.IP, record.Port)
	}
	rawTarget := record.IP.String()
	if subtask.EngineCode == "nmap" {
		rawTarget = netip.AddrPortFrom(record.IP, uint16(record.Port)).String()
	}
	target, err := scope.ParseTarget(rawTarget)
	if err != nil {
		return err
	}
	if result := scope.Evaluate(auth, target, scope.ScanLevel(level), intrusive, time.Now()); result.Decision != scope.Allow {
		return fmt.Errorf("scope violation: result authorization denied")
	}
	return nil
}

func (processor *Processor) persistPort(tx *gorm.DB, record model.PortRecord, taskID, subtaskID int64) error {
	assetID, err := processor.ensureIPAsset(tx, record.IP, taskID)
	if err != nil {
		return err
	}
	var isTLS *bool
	if record.Engine == "nmap" {
		value := strings.Contains(strings.ToLower(record.ServiceName), "https") || strings.Contains(strings.ToLower(record.ServiceName), "ssl")
		isTLS = &value
	}
	port := store.Port{
		IPAssetID: assetID, IP: record.IP.String(), Port: record.Port, Protocol: record.Protocol, State: "OPEN",
		ServiceName: record.ServiceName, Product: record.Product, Version: record.Version, ExtraInfo: record.ExtraInfo,
		CPE: pq.StringArray(record.CPE), IsTLS: isTLS, ServiceConfidence: record.ServiceConfidence, ServiceSource: record.Engine,
		Status: "ACTIVE", FirstSeenAt: record.ObservedAt, LastSeenAt: record.ObservedAt, LastTaskID: &taskID,
	}
	if record.Engine == "nmap" {
		port.ServiceChangedAt = &record.ObservedAt
	}
	if err := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "ip_asset_id"}, {Name: "port"}, {Name: "protocol"}},
		DoUpdates: clause.Assignments(map[string]any{
			"state": "OPEN", "status": "ACTIVE", "closed_at": nil,
			"service_name": gorm.Expr("COALESCE(NULLIF(EXCLUDED.service_name, ''), qk_port.service_name)"),
			"product":      gorm.Expr("COALESCE(NULLIF(EXCLUDED.product, ''), qk_port.product)"),
			"version":      gorm.Expr("COALESCE(NULLIF(EXCLUDED.version, ''), qk_port.version)"),
			"extra_info":   gorm.Expr("COALESCE(NULLIF(EXCLUDED.extra_info, ''), qk_port.extra_info)"),
			"cpe":          gorm.Expr("COALESCE(EXCLUDED.cpe, qk_port.cpe)"), "is_tls": gorm.Expr("COALESCE(EXCLUDED.is_tls, qk_port.is_tls)"),
			"service_confidence": gorm.Expr("COALESCE(EXCLUDED.service_confidence, qk_port.service_confidence)"),
			"service_source":     gorm.Expr("COALESCE(NULLIF(EXCLUDED.service_source, ''), qk_port.service_source)"),
			"service_changed_at": gorm.Expr("COALESCE(EXCLUDED.service_changed_at, qk_port.service_changed_at)"),
			"last_seen_at":       gorm.Expr("EXCLUDED.last_seen_at"), "last_task_id": gorm.Expr("EXCLUDED.last_task_id"),
		}),
	}).Create(&port).Error; err != nil {
		return err
	}
	observation := store.PortObservation{ObservedAt: record.ObservedAt, PortID: port.ID, TaskID: taskID, SubtaskID: subtaskID,
		IP: record.IP.String(), Port: record.Port, Protocol: record.Protocol, State: record.State,
		ServiceName: record.ServiceName, Product: record.Product, Version: record.Version, Engine: record.Engine, Raw: store.JSONB(record.Raw)}
	return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&observation).Error
}

func (processor *Processor) ensureIPAsset(tx *gorm.DB, addr netip.Addr, taskID int64) (int64, error) {
	return processor.ensureIPAssetDecision(tx, addr, taskID, scope.Result{Decision: scope.Allow})
}

func (processor *Processor) ensureIPAssetDecision(tx *gorm.DB, addr netip.Addr, taskID int64, decision scope.Result) (int64, error) {
	var task store.ScanTask
	if err := tx.First(&task, taskID).Error; err != nil {
		return 0, err
	}
	var asset store.Asset
	err := tx.Where("asset_type = 'IP' AND asset_value = ?", addr.String()).First(&asset).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		exposure := "PUBLIC"
		if addr.IsPrivate() || addr.IsLoopback() {
			exposure = "INTERNAL"
		}
		asset = store.Asset{AssetType: "IP", AssetValue: addr.String(), Source: "DISCOVERY", DiscoveryEngine: "worker",
			DiscoveredByTaskID: &taskID, ScopeStatus: scopeStatus(decision.Decision), MatchedAuthorizationID: &task.AuthorizationID,
			Exposure: exposure, Status: "ACTIVE", IsEnabled: true, CreatedBy: &task.CreatedBy}
		if err := tx.Create(&asset).Error; err != nil {
			return 0, err
		}
		version := int16(6)
		if addr.Is4() {
			version = 4
		}
		if err := tx.Create(&store.AssetIP{AssetID: asset.ID, IP: addr.String(), IPVersion: version, IsPrivate: addr.IsPrivate() || addr.IsLoopback()}).Error; err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	}
	now := time.Now()
	updates := map[string]any{"last_seen_at": now, "scope_status": scopeStatus(decision.Decision), "scope_checked_at": now, "matched_authorization_id": task.AuthorizationID}
	if decision.Decision == scope.Allow {
		updates["last_scanned_at"] = now
	}
	if err := tx.Model(&store.Asset{}).Where("id = ?", asset.ID).Updates(updates).Error; err != nil {
		return 0, err
	}
	return asset.ID, nil
}

func parentTask(db *gorm.DB, subtaskID int64) int64 {
	var subtask store.ScanSubtask
	if err := db.Select("task_id").First(&subtask, subtaskID).Error; err != nil {
		return 0
	}
	return subtask.TaskID
}
