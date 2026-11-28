package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

type Dispatcher struct {
	db     *gorm.DB
	redis  *redis.Client
	logger *zap.Logger
}

func New(db *gorm.DB, redisClient *redis.Client, logger *zap.Logger) *Dispatcher {
	return &Dispatcher{db: db, redis: redisClient, logger: logger}
}

func (dispatcher *Dispatcher) Dispatch(ctx context.Context, subtaskID int64) error {
	var subtask store.ScanSubtask
	if err := dispatcher.db.Preload("Targets").First(&subtask, subtaskID).Error; err != nil {
		return err
	}
	if subtask.Status != "QUEUED" {
		return nil
	}
	var task store.ScanTask
	if err := dispatcher.db.First(&task, subtask.TaskID).Error; err != nil {
		return err
	}
	if task.Status != "RUNNING" {
		return nil
	}
	authModel, err := authorization.NewService(dispatcher.db).Get(task.AuthorizationID)
	if err != nil {
		return err
	}
	auth, err := authorization.ToScope(authModel)
	if err != nil {
		return err
	}
	var snapshot struct {
		Level       string `json:"level"`
		IsIntrusive bool   `json:"is_intrusive"`
	}
	if err := json.Unmarshal(task.PolicySnapshot, &snapshot); err != nil {
		return fmt.Errorf("decode task policy snapshot: %w", err)
	}
	for _, targetModel := range subtask.Targets {
		target, err := scope.ParseTarget(targetModel.TargetValue)
		if err != nil {
			return dispatcher.rejectScope(subtask, targetModel.TargetValue, "invalid target")
		}
		result := scope.Evaluate(auth, target, scope.ScanLevel(snapshot.Level), snapshot.IsIntrusive, time.Now())
		if result.Decision != scope.Allow {
			return dispatcher.rejectScope(subtask, targetModel.TargetValue, result.Reason)
		}
	}
	priority := "normal"
	if subtask.Priority <= 3 {
		priority = "high"
	} else if subtask.Priority >= 7 {
		priority = "low"
	}
	stream := fmt.Sprintf("qk:dispatch:%s:%s:%s", subtask.Zone, subtask.EngineCode, priority)
	return dispatcher.redis.XAdd(ctx, &redis.XAddArgs{
		Stream: stream,
		MaxLen: 10000,
		Approx: true,
		Values: map[string]any{"subtask_id": subtask.ID},
	}).Err()
}

func (dispatcher *Dispatcher) rejectScope(subtask store.ScanSubtask, target, reason string) error {
	errorType := "SCOPE_VIOLATION"
	now := time.Now()
	if err := dispatcher.db.Model(&store.ScanSubtask{}).Where("id = ? AND status = 'QUEUED'", subtask.ID).Updates(map[string]any{
		"status": "FAILED", "error_type": errorType, "error_message": "target failed authorization recheck", "finished_at": now,
	}).Error; err != nil {
		return err
	}
	log := store.ScanLog{LoggedAt: now, TaskID: subtask.TaskID, SubtaskID: &subtask.ID, Level: "ERROR", Source: "SCOPE", Message: "subtask blocked by authorization recheck", Context: store.JSONB(fmt.Sprintf(`{"target":%q,"reason":%q}`, target, reason))}
	if err := dispatcher.db.Create(&log).Error; err != nil {
		return err
	}
	dispatcher.logger.Warn("subtask scope recheck denied", zap.Int64("subtask_id", subtask.ID), zap.String("target", target), zap.String("reason", reason))
	return nil
}

func (dispatcher *Dispatcher) Reconcile(ctx context.Context) error {
	if err := dispatcher.db.Model(&store.WorkerNode{}).Where("status = 'ONLINE' AND last_heartbeat_at < ?", time.Now().Add(-60*time.Second)).Update("status", "OFFLINE").Error; err != nil {
		return err
	}
	if err := dispatcher.recoverLeases(); err != nil {
		return err
	}
	if err := dispatcher.releaseRetries(); err != nil {
		return err
	}
	var subtasks []store.ScanSubtask
	if err := dispatcher.db.Where("status = 'QUEUED' AND queued_at < ?", time.Now().Add(-2*time.Minute)).Order("id").Limit(500).Find(&subtasks).Error; err != nil {
		return err
	}
	var errs []error
	for _, subtask := range subtasks {
		if err := dispatcher.Dispatch(ctx, subtask.ID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (dispatcher *Dispatcher) recoverLeases() error {
	var items []store.ScanSubtask
	if err := dispatcher.db.Where("status = 'RUNNING' AND lease_expires_at < ?", time.Now()).Limit(100).Find(&items).Error; err != nil {
		return err
	}
	for _, item := range items {
		now := time.Now()
		updates := map[string]any{"worker_id": nil, "lease_expires_at": nil, "error_type": "WORKER_LOST"}
		if item.Attempt < item.MaxAttempts {
			delay := 30 * time.Second * time.Duration(1<<min(int(item.Attempt)-1, 5))
			updates["status"] = "PENDING"
			updates["next_retry_at"] = now.Add(delay)
		} else {
			updates["status"] = "FAILED"
			updates["finished_at"] = now
		}
		if err := dispatcher.db.Model(&store.ScanSubtask{}).Where("id = ? AND status = 'RUNNING' AND attempt = ?", item.ID, item.Attempt).Updates(updates).Error; err != nil {
			return err
		}
	}
	return nil
}

func (dispatcher *Dispatcher) releaseRetries() error {
	var items []store.ScanSubtask
	if err := dispatcher.db.Where("status = 'PENDING' AND next_retry_at IS NOT NULL AND next_retry_at <= ?", time.Now()).Limit(100).Find(&items).Error; err != nil {
		return err
	}
	for _, item := range items {
		result := dispatcher.db.Model(&store.ScanSubtask{}).Where("id = ? AND status = 'PENDING'", item.ID).Updates(map[string]any{
			"status": "QUEUED", "queued_at": time.Now(), "next_retry_at": nil, "error_type": nil,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 1 {
			if err := dispatcher.Dispatch(context.Background(), item.ID); err != nil {
				dispatcher.logger.Error("retry dispatch failed", zap.Int64("subtask_id", item.ID), zap.Error(err))
			}
		}
	}
	return nil
}

func (dispatcher *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := dispatcher.Reconcile(ctx); err != nil {
				dispatcher.logger.Error("dispatch reconciliation failed", zap.Error(err))
			}
		}
	}
}
