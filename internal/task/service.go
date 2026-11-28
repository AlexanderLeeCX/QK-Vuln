package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/dispatch"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

var (
	ErrNotFound       = errors.New("scan task not found")
	ErrInvalidRequest = errors.New("invalid scan task request")
	ErrInvalidState   = errors.New("invalid scan task state")
	ErrScopeViolation = errors.New("scan target is not authorized")
)

type CreateInput struct {
	Name            string   `json:"name" binding:"required,max=255"`
	AuthorizationID int64    `json:"authorization_id" binding:"required"`
	ProjectID       *int64   `json:"project_id"`
	PolicyID        int64    `json:"policy_id" binding:"required"`
	Priority        int16    `json:"priority"`
	Targets         []string `json:"targets" binding:"required,min=1,max=1000"`
}

type PolicyConfig struct {
	Discovery struct {
		Enabled       bool `json:"enabled"`
		SubdomainEnum bool `json:"subdomain_enum"`
	} `json:"discovery"`
	PortScan      json.RawMessage `json:"port_scan"`
	ServiceDetect json.RawMessage `json:"service_detect"`
	WebProbe      json.RawMessage `json:"web_probe"`
	VulnScan      json.RawMessage `json:"vuln_scan"`
	BatchSize     map[string]int  `json:"batch_size"`
	Timeout       map[string]int  `json:"timeout_seconds"`
	MaxAttempts   int16           `json:"max_attempts"`
}

type Service struct {
	db         *gorm.DB
	auth       *authorization.Service
	dispatcher *dispatch.Dispatcher
	logger     *zap.Logger
}

func NewService(db *gorm.DB, authService *authorization.Service, dispatcher *dispatch.Dispatcher, logger *zap.Logger) *Service {
	return &Service{db: db, auth: authService, dispatcher: dispatcher, logger: logger}
}

type plannedTarget struct {
	target   scope.Target
	decision scope.Result
	assetID  *int64
}

type plan struct {
	stage   string
	engine  string
	targets []plannedTarget
}

func (service *Service) Create(input CreateInput, creatorID int64) (*store.ScanTask, error) {
	if input.Priority == 0 {
		input.Priority = 5
	}
	if input.Priority < 1 || input.Priority > 9 {
		return nil, fmt.Errorf("%w: priority must be between 1 and 9", ErrInvalidRequest)
	}
	var policy store.ScanPolicy
	if err := service.db.Where("id = ? AND is_enabled = true", input.PolicyID).First(&policy).Error; err != nil {
		return nil, fmt.Errorf("%w: scan policy not found or disabled", ErrInvalidRequest)
	}
	var config PolicyConfig
	if err := json.Unmarshal(policy.Config, &config); err != nil {
		return nil, fmt.Errorf("decode scan policy: %w", err)
	}
	authModel, err := service.auth.Get(input.AuthorizationID)
	if err != nil {
		return nil, err
	}
	if input.ProjectID == nil {
		input.ProjectID = authModel.ProjectID
	} else if authModel.ProjectID != nil && *input.ProjectID != *authModel.ProjectID {
		return nil, fmt.Errorf("%w: project does not match authorization", ErrInvalidRequest)
	}
	auth, err := authorization.ToScope(authModel)
	if err != nil {
		return nil, err
	}
	if udpEnabled(config.PortScan) && !authModel.AllowUDP {
		return nil, fmt.Errorf("%w: UDP scanning is not authorized", ErrScopeViolation)
	}
	unique := make(map[string]scope.Target)
	for _, raw := range input.Targets {
		target, err := scope.ParseTarget(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
		if target.Type == scope.TargetHostPort {
			return nil, fmt.Errorf("%w: host:port is not accepted as a top-level scan target", ErrInvalidRequest)
		}
		unique[string(target.Type)+"\x00"+target.Value] = target
	}
	now := time.Now()
	assets, err := service.findAssets(unique)
	if err != nil {
		return nil, err
	}
	plans := make(map[string]*plan)
	for _, target := range unique {
		decision := scope.Evaluate(auth, target, scope.ScanLevel(policy.Level), policy.IsIntrusive, now)
		if decision.Decision != scope.Allow {
			return nil, fmt.Errorf("%w: %s (%s)", ErrScopeViolation, target.Value, decision.Reason)
		}
		item := plannedTarget{target: target, decision: decision, assetID: assets[string(target.Type)+"\x00"+target.Value]}
		for _, initial := range initialStages(target.Type, config, authModel.AllowSubdomainEnum) {
			key := initial.stage + ":" + initial.engine
			if plans[key] == nil {
				plans[key] = &plan{stage: initial.stage, engine: initial.engine}
			}
			plans[key].targets = append(plans[key].targets, item)
		}
	}
	if len(plans) == 0 {
		return nil, fmt.Errorf("%w: policy produced no initial scan stage", ErrInvalidRequest)
	}
	snapshot, err := json.Marshal(map[string]any{
		"level": policy.Level, "is_intrusive": policy.IsIntrusive, "requires_approval": policy.RequiresApproval,
		"version": policy.Version, "config": json.RawMessage(policy.Config),
	})
	if err != nil {
		return nil, err
	}
	status := "RUNNING"
	if policy.RequiresApproval || policy.Level == string(scope.Deep) {
		status = "PENDING_APPROVAL"
	}
	task := store.ScanTask{
		TaskNo: strings.ReplaceAll(uuid.NewString(), "-", ""), Name: strings.TrimSpace(input.Name), TaskType: "ONE_TIME",
		AuthorizationID: input.AuthorizationID, ProjectID: input.ProjectID, PolicyID: policy.ID, PolicyVersion: policy.Version,
		PolicySnapshot: store.JSONB(snapshot), Status: status, Priority: input.Priority, TotalTargets: len(unique),
		StageProgress: store.JSONB("{}"), ResultSummary: store.JSONB("{}"), CreatedBy: creatorID,
	}
	if status == "RUNNING" {
		task.StartedAt = &now
	}
	var subtaskIDs []int64
	err = service.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&task).Error; err != nil {
			return err
		}
		task.TaskNo = fmt.Sprintf("T%s-%06d", now.Format("20060102"), task.ID)
		if err := tx.Model(&store.ScanTask{}).Where("id = ?", task.ID).Update("task_no", task.TaskNo).Error; err != nil {
			return err
		}
		stageProgress := make(map[string]map[string]int)
		for _, currentPlan := range plans {
			batchSize := config.BatchSize[currentPlan.stage]
			if batchSize <= 0 {
				batchSize = 100
			}
			for batchNo, start := 1, 0; start < len(currentPlan.targets); batchNo, start = batchNo+1, start+batchSize {
				end := start + batchSize
				if end > len(currentPlan.targets) {
					end = len(currentPlan.targets)
				}
				batch := currentPlan.targets[start:end]
				params, err := stageParams(config, currentPlan.stage, authModel)
				if err != nil {
					return err
				}
				timeout := config.Timeout[currentPlan.stage]
				if timeout <= 0 {
					timeout = 1800
				}
				maxAttempts := config.MaxAttempts
				if maxAttempts <= 0 {
					maxAttempts = 3
				}
				subtaskStatus := "QUEUED"
				var queuedAt *time.Time
				if status == "PENDING_APPROVAL" {
					subtaskStatus = "PENDING"
				} else {
					queuedAt = &now
				}
				subtask := store.ScanSubtask{
					TaskID: task.ID, Stage: currentPlan.stage, EngineCode: currentPlan.engine, BatchNo: batchNo,
					IdempotencyKey: fmt.Sprintf("%d:%s:%s:%d", task.ID, currentPlan.stage, currentPlan.engine, batchNo),
					Status:         subtaskStatus, Priority: input.Priority, Zone: "default", Params: store.JSONB(params), TargetCount: len(batch),
					MaxAttempts: maxAttempts, TimeoutSeconds: timeout, QueuedAt: queuedAt, ResultStatus: "NONE",
				}
				if err := tx.Create(&subtask).Error; err != nil {
					return err
				}
				subtaskIDs = append(subtaskIDs, subtask.ID)
				for _, item := range batch {
					ruleID := item.decision.RuleID
					target := store.ScanTaskTarget{
						TaskID: task.ID, Stage: currentPlan.stage, TargetType: string(item.target.Type), TargetValue: item.target.Value,
						AssetID: item.assetID, Origin: "INPUT", ScopeResult: string(scope.Allow), ScopeRuleID: &ruleID,
						ScopeReason: item.decision.Reason, SubtaskID: &subtask.ID, CreatedAt: now,
					}
					if err := tx.Create(&target).Error; err != nil {
						return err
					}
				}
				progress := stageProgress[currentPlan.stage]
				if progress == nil {
					progress = map[string]int{"total": 0, "done": 0, "failed": 0}
				}
				progress["total"]++
				stageProgress[currentPlan.stage] = progress
			}
		}
		progressJSON, _ := json.Marshal(stageProgress)
		return tx.Model(&store.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]any{
			"total_subtasks": len(subtaskIDs), "stage_progress": store.JSONB(progressJSON),
		}).Error
	})
	if err != nil {
		return nil, err
	}
	service.writeLog(task.ID, nil, "INFO", "ORCHESTRATOR", "scan task created")
	if status == "RUNNING" {
		service.dispatchAll(subtaskIDs)
	}
	return service.Get(task.ID)
}

func (service *Service) Get(id int64) (*store.ScanTask, error) {
	var task store.ScanTask
	if err := service.db.First(&task, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &task, nil
}

func (service *Service) List(status string, projectID int64, page, pageSize int) ([]store.ScanTask, int64, error) {
	query := service.db.Model(&store.ScanTask{})
	if status != "" {
		query = query.Where("status = ?", status)
	}
	if projectID > 0 {
		query = query.Where("project_id = ?", projectID)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []store.ScanTask
	err := query.Order("id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error
	return items, total, err
}

func (service *Service) Subtasks(taskID int64) ([]store.ScanSubtask, error) {
	if _, err := service.Get(taskID); err != nil {
		return nil, err
	}
	var items []store.ScanSubtask
	err := service.db.Preload("Targets").Where("task_id = ?", taskID).Order("id").Find(&items).Error
	return items, err
}

func (service *Service) Logs(taskID int64, limit int) ([]store.ScanLog, error) {
	if _, err := service.Get(taskID); err != nil {
		return nil, err
	}
	var items []store.ScanLog
	err := service.db.Where("task_id = ?", taskID).Order("logged_at DESC").Limit(limit).Find(&items).Error
	return items, err
}

func (service *Service) Policies() ([]store.ScanPolicy, error) {
	var items []store.ScanPolicy
	err := service.db.Where("is_enabled = true").Order("id").Find(&items).Error
	return items, err
}

func (service *Service) Engines() ([]store.ScanEngine, error) {
	var items []store.ScanEngine
	err := service.db.Where("is_enabled = true").Order("id").Find(&items).Error
	return items, err
}

func (service *Service) Approve(id, approverID int64) (*store.ScanTask, error) {
	task, err := service.Get(id)
	if err != nil {
		return nil, err
	}
	if task.CreatedBy == approverID {
		return nil, authorization.ErrSelfApproval
	}
	if task.Status != "PENDING_APPROVAL" {
		return nil, fmt.Errorf("%w: task is %s", ErrInvalidState, task.Status)
	}
	now := time.Now()
	var subtaskIDs []int64
	err = service.db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&store.ScanTask{}).Where("id = ? AND status = 'PENDING_APPROVAL'", id).Updates(map[string]any{
			"status": "RUNNING", "approved_by": approverID, "approved_at": now, "started_at": now,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrInvalidState
		}
		var subtasks []store.ScanSubtask
		if err := tx.Where("task_id = ? AND status = 'PENDING'", id).Find(&subtasks).Error; err != nil {
			return err
		}
		for _, subtask := range subtasks {
			if err := tx.Model(&store.ScanSubtask{}).Where("id = ? AND status = 'PENDING'", subtask.ID).Updates(map[string]any{
				"status": "QUEUED", "queued_at": now,
			}).Error; err != nil {
				return err
			}
			subtaskIDs = append(subtaskIDs, subtask.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	service.writeLog(id, nil, "INFO", "ORCHESTRATOR", "scan task approved and started")
	service.dispatchAll(subtaskIDs)
	return service.Get(id)
}

func (service *Service) Pause(id, operatorID int64) (*store.ScanTask, error) {
	return service.simpleTransition(id, "RUNNING", "PAUSED", operatorID, "scan task paused")
}

func (service *Service) Resume(id, operatorID int64) (*store.ScanTask, error) {
	_, err := service.simpleTransition(id, "PAUSED", "RUNNING", operatorID, "scan task resumed")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := service.db.Model(&store.ScanSubtask{}).Where("task_id = ? AND status = 'PENDING' AND next_retry_at IS NULL", id).Updates(map[string]any{
		"status": "QUEUED", "queued_at": now,
	}).Error; err != nil {
		return nil, err
	}
	var subtasks []store.ScanSubtask
	if err := service.db.Where("task_id = ? AND status = 'QUEUED'", id).Find(&subtasks).Error; err != nil {
		return nil, err
	}
	for _, subtask := range subtasks {
		subtaskIDs := []int64{subtask.ID}
		service.dispatchAll(subtaskIDs)
	}
	return service.Get(id)
}

func (service *Service) Cancel(id, operatorID int64) (*store.ScanTask, error) {
	task, err := service.Get(id)
	if err != nil {
		return nil, err
	}
	if task.Status != "PENDING_APPROVAL" && task.Status != "PENDING" && task.Status != "RUNNING" && task.Status != "PAUSED" {
		return nil, fmt.Errorf("%w: task is %s", ErrInvalidState, task.Status)
	}
	now := time.Now()
	err = service.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.ScanTask{}).Where("id = ?", id).Updates(map[string]any{
			"status": "CANCELLED", "cancelled_by": operatorID, "finished_at": now,
		}).Error; err != nil {
			return err
		}
		return tx.Model(&store.ScanSubtask{}).Where("task_id = ? AND status IN ?", id, []string{"PENDING", "QUEUED", "RUNNING"}).Updates(map[string]any{
			"status": "CANCELLED", "error_type": "CANCELLED", "finished_at": now,
		}).Error
	})
	if err != nil {
		return nil, err
	}
	service.writeLog(id, nil, "WARN", "ORCHESTRATOR", "scan task cancelled")
	return service.Get(id)
}

func (service *Service) simpleTransition(id int64, from, to string, operatorID int64, message string) (*store.ScanTask, error) {
	result := service.db.Model(&store.ScanTask{}).Where("id = ? AND status = ?", id, from).Update("status", to)
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		if _, err := service.Get(id); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: expected %s", ErrInvalidState, from)
	}
	service.writeLog(id, nil, "INFO", "ORCHESTRATOR", message)
	return service.Get(id)
}

func (service *Service) dispatchAll(ids []int64) {
	for _, id := range ids {
		if err := service.dispatcher.Dispatch(context.Background(), id); err != nil {
			service.logger.Error("failed to dispatch subtask", zap.Int64("subtask_id", id), zap.Error(err))
		}
	}
}

func (service *Service) writeLog(taskID int64, subtaskID *int64, level, source, message string) {
	if err := service.db.Create(&store.ScanLog{LoggedAt: time.Now(), TaskID: taskID, SubtaskID: subtaskID, Level: level, Source: source, Message: message, Context: store.JSONB("{}")}).Error; err != nil {
		service.logger.Error("write scan log", zap.Error(err), zap.Int64("task_id", taskID))
	}
}

func (service *Service) findAssets(targets map[string]scope.Target) (map[string]*int64, error) {
	values := make([]string, 0, len(targets))
	for _, target := range targets {
		values = append(values, target.Value)
	}
	var assets []store.Asset
	if err := service.db.Where("asset_value IN ?", values).Find(&assets).Error; err != nil {
		return nil, err
	}
	result := make(map[string]*int64)
	for _, item := range assets {
		id := item.ID
		result[item.AssetType+"\x00"+item.AssetValue] = &id
	}
	return result, nil
}

type initialStage struct {
	stage  string
	engine string
}

func initialStages(targetType scope.TargetType, config PolicyConfig, allowSubdomain bool) []initialStage {
	var stages []initialStage
	switch targetType {
	case scope.TargetDomain:
		if config.Discovery.Enabled && config.Discovery.SubdomainEnum && allowSubdomain {
			stages = append(stages, initialStage{stage: "DISCOVERY", engine: "subfinder"})
		}
		stages = append(stages, initialStage{stage: "DNS_RESOLVE", engine: "dnsx"})
	case scope.TargetIP, scope.TargetCIDR:
		if sectionEnabled(config.PortScan) {
			stages = append(stages, initialStage{stage: "PORT_SCAN", engine: "naabu"})
		}
	case scope.TargetURL:
		if sectionEnabled(config.WebProbe) {
			stages = append(stages, initialStage{stage: "WEB_PROBE", engine: "httpx"})
		}
	}
	return stages
}

func sectionEnabled(raw json.RawMessage) bool {
	var section struct {
		Enabled bool `json:"enabled"`
	}
	return json.Unmarshal(raw, &section) == nil && section.Enabled
}

func udpEnabled(raw json.RawMessage) bool {
	var section struct {
		UDP struct {
			Enabled bool `json:"enabled"`
		} `json:"udp"`
	}
	return json.Unmarshal(raw, &section) == nil && section.UDP.Enabled
}

func stageParams(config PolicyConfig, stage string, auth *store.Authorization) ([]byte, error) {
	var raw json.RawMessage
	switch stage {
	case "DISCOVERY", "DNS_RESOLVE":
		raw, _ = json.Marshal(config.Discovery)
	case "PORT_SCAN":
		raw = config.PortScan
	case "SERVICE_DETECT":
		raw = config.ServiceDetect
	case "WEB_PROBE":
		raw = config.WebProbe
	case "VULN_SCAN":
		raw = config.VulnScan
	}
	var params map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, err
		}
	}
	if params == nil {
		params = make(map[string]any)
	}
	if stage == "PORT_SCAN" {
		if rate, ok := numberValue(params["rate"]); ok && rate > float64(auth.MaxPPS) {
			params["rate"] = auth.MaxPPS
		}
	}
	if stage == "WEB_PROBE" || stage == "VULN_SCAN" {
		if rate, ok := numberValue(params["rate_limit"]); ok && rate > float64(auth.MaxHTTPRPS) {
			params["rate_limit"] = auth.MaxHTTPRPS
		}
	}
	return json.Marshal(params)
}

func numberValue(value any) (float64, bool) {
	number, ok := value.(float64)
	return number, ok
}
