package orchestrator

import (
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

type candidateGroup struct {
	stage  string
	engine string
	params json.RawMessage
	items  []store.ScanTaskTarget
}

func (service *Service) createNextFromCandidates(tx *gorm.DB, parent store.ScanSubtask, task store.ScanTask) ([]int64, error) {
	var candidates []store.ScanTaskTarget
	if err := tx.Where("discovered_by_subtask_id = ? AND subtask_id IS NULL AND scope_result = 'ALLOW'", parent.ID).Order("stage, id").Find(&candidates).Error; err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	var snapshot struct {
		Config struct {
			Discovery   json.RawMessage `json:"discovery"`
			PortScan    json.RawMessage `json:"port_scan"`
			WebProbe    json.RawMessage `json:"web_probe"`
			VulnScan    json.RawMessage `json:"vuln_scan"`
			BatchSize   map[string]int  `json:"batch_size"`
			Timeout     map[string]int  `json:"timeout_seconds"`
			MaxAttempts int16           `json:"max_attempts"`
		} `json:"config"`
	}
	if err := json.Unmarshal(task.PolicySnapshot, &snapshot); err != nil {
		return nil, err
	}
	authModel, err := authorization.NewService(tx).Get(task.AuthorizationID)
	if err != nil {
		return nil, err
	}
	groups := make(map[string]*candidateGroup)
	for _, candidate := range candidates {
		engine, params, enabled := nextStageConfig(candidate.Stage, candidate.TargetType, snapshot.Config.Discovery, snapshot.Config.PortScan, snapshot.Config.WebProbe, snapshot.Config.VulnScan)
		if !enabled {
			continue
		}
		params, err = limitStageParams(params, candidate.Stage, authModel)
		if err != nil {
			return nil, err
		}
		key := candidate.Stage + ":" + engine
		if groups[key] == nil {
			groups[key] = &candidateGroup{stage: candidate.Stage, engine: engine, params: params}
		}
		groups[key].items = append(groups[key].items, candidate)
	}
	var queued []int64
	for _, group := range groups {
		batchSize := snapshot.Config.BatchSize[group.stage]
		if batchSize <= 0 {
			batchSize = 100
		}
		for batchNo, start := 1, 0; start < len(group.items); batchNo, start = batchNo+1, start+batchSize {
			end := start + batchSize
			if end > len(group.items) {
				end = len(group.items)
			}
			batch := group.items[start:end]
			status := "PENDING"
			var queuedAt *time.Time
			if task.Status == "RUNNING" {
				status = "QUEUED"
				now := time.Now()
				queuedAt = &now
			}
			timeout := snapshot.Config.Timeout[group.stage]
			if timeout <= 0 {
				timeout = 1800
			}
			attempts := snapshot.Config.MaxAttempts
			if attempts <= 0 {
				attempts = 3
			}
			next := store.ScanSubtask{TaskID: task.ID, Stage: group.stage, EngineCode: group.engine, BatchNo: batchNo, ParentSubtaskID: &parent.ID,
				IdempotencyKey: fmt.Sprintf("%d:%s:%s:parent:%d:batch:%d", task.ID, group.stage, group.engine, parent.ID, batchNo), Status: status,
				Priority: parent.Priority, Zone: parent.Zone, Params: store.JSONB(group.params), TargetCount: len(batch), MaxAttempts: attempts,
				TimeoutSeconds: timeout, QueuedAt: queuedAt, ResultStatus: "NONE"}
			if err := tx.Create(&next).Error; err != nil {
				return nil, err
			}
			ids := make([]int64, 0, len(batch))
			for _, item := range batch {
				ids = append(ids, item.ID)
			}
			if err := tx.Model(&store.ScanTaskTarget{}).Where("id IN ? AND subtask_id IS NULL", ids).Update("subtask_id", next.ID).Error; err != nil {
				return nil, err
			}
			if err := tx.Model(&store.ScanTask{}).Where("id = ?", task.ID).Update("total_subtasks", gorm.Expr("total_subtasks + 1")).Error; err != nil {
				return nil, err
			}
			if status == "QUEUED" {
				queued = append(queued, next.ID)
			}
		}
	}
	return queued, nil
}

func limitStageParams(raw json.RawMessage, stage string, auth *store.Authorization) (json.RawMessage, error) {
	var params map[string]any
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, err
	}
	if params == nil {
		params = make(map[string]any)
	}
	if stage == "PORT_SCAN" {
		if rate, ok := params["rate"].(float64); ok && rate > float64(auth.MaxPPS) {
			params["rate"] = auth.MaxPPS
		}
	}
	if stage == "WEB_PROBE" || stage == "VULN_SCAN" {
		if rate, ok := params["rate_limit"].(float64); ok && rate > float64(auth.MaxHTTPRPS) {
			params["rate_limit"] = auth.MaxHTTPRPS
		}
	}
	return json.Marshal(params)
}

func nextStageConfig(stage, targetType string, discovery, portScan, webProbe, vulnScan json.RawMessage) (string, json.RawMessage, bool) {
	var params json.RawMessage
	engine := ""
	switch stage {
	case "DNS_RESOLVE":
		engine, params = "dnsx", discovery
	case "PORT_SCAN":
		engine, params = "naabu", portScan
	case "WEB_PROBE":
		params = webProbe
		if targetType == "HOST_PORT" {
			engine = "tlsx"
		} else {
			engine = "httpx"
		}
	case "VULN_SCAN":
		engine, params = "nuclei", vulnScan
	}
	if stage == "DNS_RESOLVE" {
		return engine, params, true
	}
	var settings struct {
		Enabled bool `json:"enabled"`
	}
	enabled := engine != "" && json.Unmarshal(params, &settings) == nil && settings.Enabled
	return engine, params, enabled
}
