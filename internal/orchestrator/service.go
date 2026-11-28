package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"go.uber.org/zap"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/dispatch"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

type Service struct {
	db         *gorm.DB
	dispatcher *dispatch.Dispatcher
	logger     *zap.Logger
}

func NewService(db *gorm.DB, dispatcher *dispatch.Dispatcher, logger *zap.Logger) *Service {
	return &Service{db: db, dispatcher: dispatcher, logger: logger}
}

func (service *Service) AfterProcessing(subtaskID int64) error {
	var nextIDs []int64
	shouldDispatch := false
	err := service.db.Transaction(func(tx *gorm.DB) error {
		var parent store.ScanSubtask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&parent, subtaskID).Error; err != nil {
			return err
		}
		if parent.NextStageEmitted {
			return nil
		}
		var task store.ScanTask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&task, parent.TaskID).Error; err != nil {
			return err
		}
		if task.Status == "CANCELLED" {
			return tx.Model(&store.ScanSubtask{}).Where("id = ?", parent.ID).Update("next_stage_emitted", true).Error
		}
		if parent.Stage == "PORT_SCAN" && parent.EngineCode == "naabu" {
			var snapshot struct {
				Config struct {
					ServiceDetect json.RawMessage `json:"service_detect"`
					Timeout       map[string]int  `json:"timeout_seconds"`
					MaxAttempts   int16           `json:"max_attempts"`
				} `json:"config"`
			}
			if err := json.Unmarshal(task.PolicySnapshot, &snapshot); err != nil {
				return err
			}
			var settings struct {
				Enabled bool `json:"enabled"`
			}
			if err := json.Unmarshal(snapshot.Config.ServiceDetect, &settings); err != nil {
				return err
			}
			if settings.Enabled {
				var observations []store.PortObservation
				if err := tx.Where("subtask_id = ?", parent.ID).Order("ip, port").Find(&observations).Error; err != nil {
					return err
				}
				if len(observations) > 0 {
					authModel, err := authorization.NewService(tx).Get(task.AuthorizationID)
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
					status := "PENDING"
					var queuedAt *time.Time
					if task.Status == "RUNNING" {
						status = "QUEUED"
						now := time.Now()
						queuedAt = &now
						shouldDispatch = true
					}
					timeout := snapshot.Config.Timeout["SERVICE_DETECT"]
					if timeout <= 0 {
						timeout = 3600
					}
					attempts := snapshot.Config.MaxAttempts
					if attempts <= 0 {
						attempts = 3
					}
					next := store.ScanSubtask{
						TaskID: task.ID, Stage: "SERVICE_DETECT", EngineCode: "nmap", BatchNo: parent.BatchNo, ParentSubtaskID: &parent.ID,
						IdempotencyKey: fmt.Sprintf("%d:SERVICE_DETECT:nmap:parent:%d", task.ID, parent.ID), Status: status,
						Priority: parent.Priority, Zone: parent.Zone, Params: store.JSONB(snapshot.Config.ServiceDetect), TargetCount: len(observations),
						MaxAttempts: attempts, TimeoutSeconds: timeout, QueuedAt: queuedAt, ResultStatus: "NONE",
					}
					if err := tx.Create(&next).Error; err != nil {
						return err
					}
					nextIDs = append(nextIDs, next.ID)
					for _, observation := range observations {
						addr, err := netip.ParseAddr(observation.IP)
						if err != nil {
							return fmt.Errorf("invalid stored IP address: %w", err)
						}
						targetValue := netip.AddrPortFrom(addr, uint16(observation.Port)).String()
						target, err := scope.ParseTarget(targetValue)
						if err != nil {
							return err
						}
						decision := scope.Evaluate(auth, target, scope.ScanLevel(policy.Level), policy.IsIntrusive, time.Now())
						if decision.Decision != scope.Allow {
							return fmt.Errorf("service target failed scope check: %s", targetValue)
						}
						ruleID := decision.RuleID
						item := store.ScanTaskTarget{TaskID: task.ID, Stage: "SERVICE_DETECT", TargetType: "HOST_PORT", TargetValue: targetValue,
							AssetID: observationPortAsset(tx, observation), Origin: "DISCOVERED", DiscoveredBySubtaskID: &parent.ID,
							ScopeResult: "ALLOW", ScopeRuleID: &ruleID, ScopeReason: decision.Reason, SubtaskID: &next.ID}
						if err := tx.Create(&item).Error; err != nil {
							return err
						}
					}
					if err := tx.Model(&store.ScanTask{}).Where("id = ?", task.ID).Update("total_subtasks", gorm.Expr("total_subtasks + 1")).Error; err != nil {
						return err
					}
				}
			}
		}
		if parent.Stage == "DISCOVERY" || parent.Stage == "DNS_RESOLVE" || parent.Stage == "WEB_PROBE" {
			ids, err := service.createNextFromCandidates(tx, parent, task)
			if err != nil {
				return err
			}
			if len(ids) > 0 {
				nextIDs = append(nextIDs, ids...)
				shouldDispatch = true
			}
		}
		return tx.Model(&store.ScanSubtask{}).Where("id = ?", parent.ID).Update("next_stage_emitted", true).Error
	})
	if err != nil {
		return err
	}
	if shouldDispatch {
		for _, nextID := range nextIDs {
			if err := service.dispatcher.Dispatch(context.Background(), nextID); err != nil {
				service.logger.Error("dispatch next stage", zap.Int64("subtask_id", nextID), zap.Error(err))
			}
		}
	}
	return service.Finalize(parentTaskID(service.db, subtaskID))
}

func (service *Service) Finalize(taskID int64) error {
	if taskID == 0 {
		return nil
	}
	return service.db.Transaction(func(tx *gorm.DB) error {
		var task store.ScanTask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&task, taskID).Error; err != nil {
			return err
		}
		if task.Status != "RUNNING" {
			return nil
		}
		var active int64
		if err := tx.Model(&store.ScanSubtask{}).Where("task_id = ? AND (status IN ? OR result_status IN ?)", taskID,
			[]string{"PENDING", "QUEUED", "RUNNING"}, []string{"PENDING", "PROCESSING"}).Count(&active).Error; err != nil {
			return err
		}
		if active > 0 {
			return nil
		}
		var subtasks []store.ScanSubtask
		if err := tx.Where("task_id = ?", taskID).Find(&subtasks).Error; err != nil {
			return err
		}
		done, failed := 0, 0
		progress := make(map[string]map[string]int)
		for _, subtask := range subtasks {
			stage := progress[subtask.Stage]
			if stage == nil {
				stage = map[string]int{"total": 0, "done": 0, "failed": 0}
			}
			stage["total"]++
			if subtask.Status == "SUCCEEDED" && subtask.ResultStatus == "DONE" {
				done++
				stage["done"]++
			}
			if subtask.Status == "FAILED" || subtask.Status == "TIMEOUT" || subtask.ResultStatus == "FAILED" {
				failed++
				stage["failed"]++
			}
			progress[subtask.Stage] = stage
		}
		status := "COMPLETED"
		if failed > 0 && done > 0 {
			status = "PARTIAL"
		} else if failed > 0 {
			status = "FAILED"
		}
		var ports int64
		if err := tx.Model(&store.PortObservation{}).Where("task_id = ?", taskID).Distinct("port_id").Count(&ports).Error; err != nil {
			return err
		}
		var webEndpoints int64
		if err := tx.Model(&store.WebEndpoint{}).Where("last_task_id = ?", taskID).Count(&webEndpoints).Error; err != nil {
			return err
		}
		progressJSON, _ := json.Marshal(progress)
		summary, _ := json.Marshal(map[string]any{"ports": ports, "web_endpoints": webEndpoints})
		return tx.Model(&store.ScanTask{}).Where("id = ?", taskID).Updates(map[string]any{
			"status": status, "total_subtasks": len(subtasks), "done_subtasks": done, "failed_subtasks": failed,
			"stage_progress": store.JSONB(progressJSON), "result_summary": store.JSONB(summary), "finished_at": time.Now(),
		}).Error
	})
}

func observationPortAsset(tx *gorm.DB, observation store.PortObservation) *int64 {
	var port store.Port
	if err := tx.First(&port, observation.PortID).Error; err != nil {
		return nil
	}
	return &port.IPAssetID
}

func parentTaskID(db *gorm.DB, subtaskID int64) int64 {
	var subtask store.ScanSubtask
	if err := db.Select("task_id").First(&subtask, subtaskID).Error; err != nil {
		return 0
	}
	return subtask.TaskID
}
