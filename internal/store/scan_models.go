package store

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
)

type JSONB []byte

func (value JSONB) Value() (driver.Value, error) {
	if len(value) == 0 {
		return []byte("{}"), nil
	}
	if !json.Valid(value) {
		return nil, fmt.Errorf("invalid JSONB value")
	}
	return []byte(value), nil
}

func (value *JSONB) Scan(raw any) error {
	if raw == nil {
		*value = JSONB("{}")
		return nil
	}
	bytes, ok := raw.([]byte)
	if !ok {
		return fmt.Errorf("invalid JSONB database value")
	}
	*value = append((*value)[:0], bytes...)
	return nil
}

func (value JSONB) MarshalJSON() ([]byte, error) {
	if len(value) == 0 {
		return []byte("{}"), nil
	}
	return value, nil
}

type ScanEngine struct {
	ID                    int64          `json:"id"`
	Code                  string         `json:"code"`
	Name                  string         `json:"name"`
	EngineType            string         `json:"engine_type"`
	Stages                pq.StringArray `gorm:"type:text[]" json:"stages"`
	RequiredVersion       string         `json:"required_version"`
	DefaultConfig         JSONB          `gorm:"type:jsonb" json:"default_config"`
	MaxGlobalConcurrency  int            `json:"max_global_concurrency"`
	DefaultTimeoutSeconds int            `json:"default_timeout_seconds"`
	IsEnabled             bool           `json:"is_enabled"`
	Description           string         `json:"description"`
	CreatedAt             time.Time      `json:"created_at"`
	UpdatedAt             time.Time      `json:"updated_at"`
}

func (ScanEngine) TableName() string { return "qk_scan_engine" }

type ScanPolicy struct {
	ID               int64          `json:"id"`
	Code             string         `json:"code"`
	Name             string         `json:"name"`
	Level            string         `json:"level"`
	Config           JSONB          `gorm:"type:jsonb" json:"config"`
	Version          int            `json:"version"`
	IsBuiltin        bool           `json:"is_builtin"`
	IsIntrusive      bool           `json:"is_intrusive"`
	RequiresApproval bool           `json:"requires_approval"`
	IsEnabled        bool           `json:"is_enabled"`
	Description      string         `json:"description"`
	CreatedBy        *int64         `json:"created_by"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	DeletedAt        gorm.DeletedAt `json:"-"`
}

func (ScanPolicy) TableName() string { return "qk_scan_policy" }

type ScanTask struct {
	ID              int64      `json:"id"`
	TaskNo          string     `json:"task_no"`
	Name            string     `json:"name"`
	TaskType        string     `json:"task_type"`
	AuthorizationID int64      `json:"authorization_id"`
	ProjectID       *int64     `json:"project_id"`
	PolicyID        int64      `json:"policy_id"`
	PolicyVersion   int        `json:"policy_version"`
	PolicySnapshot  JSONB      `gorm:"type:jsonb" json:"policy_snapshot"`
	Status          string     `json:"status"`
	Priority        int16      `json:"priority"`
	ScheduledAt     *time.Time `json:"scheduled_at"`
	TotalTargets    int        `json:"total_targets"`
	TotalSubtasks   int        `json:"total_subtasks"`
	DoneSubtasks    int        `json:"done_subtasks"`
	FailedSubtasks  int        `json:"failed_subtasks"`
	StageProgress   JSONB      `gorm:"type:jsonb" json:"stage_progress"`
	ResultSummary   JSONB      `gorm:"type:jsonb" json:"result_summary"`
	ApprovedBy      *int64     `json:"approved_by"`
	ApprovedAt      *time.Time `json:"approved_at"`
	RejectReason    string     `json:"reject_reason"`
	StartedAt       *time.Time `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at"`
	CancelledBy     *int64     `json:"cancelled_by"`
	ErrorMessage    string     `json:"error_message"`
	CreatedBy       int64      `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

func (ScanTask) TableName() string { return "qk_scan_task" }

type ScanSubtask struct {
	ID               int64            `json:"id"`
	TaskID           int64            `json:"task_id"`
	Stage            string           `json:"stage"`
	EngineCode       string           `json:"engine_code"`
	BatchNo          int              `json:"batch_no"`
	ParentSubtaskID  *int64           `json:"parent_subtask_id"`
	IdempotencyKey   string           `json:"idempotency_key"`
	Status           string           `json:"status"`
	Priority         int16            `json:"priority"`
	Zone             string           `json:"zone"`
	Params           JSONB            `gorm:"type:jsonb" json:"params"`
	TargetCount      int              `json:"target_count"`
	InputFileID      *int64           `json:"input_file_id"`
	TemplateSetHash  *string          `json:"template_set_hash"`
	WorkerID         *int64           `json:"worker_id"`
	Attempt          int16            `json:"attempt"`
	MaxAttempts      int16            `json:"max_attempts"`
	TimeoutSeconds   int              `json:"timeout_seconds"`
	LeaseExpiresAt   *time.Time       `json:"lease_expires_at"`
	LastHeartbeatAt  *time.Time       `json:"last_heartbeat_at"`
	NextRetryAt      *time.Time       `json:"next_retry_at"`
	QueuedAt         *time.Time       `json:"queued_at"`
	StartedAt        *time.Time       `json:"started_at"`
	FinishedAt       *time.Time       `json:"finished_at"`
	Progress         int16            `json:"progress"`
	ExitCode         *int             `json:"exit_code"`
	ErrorType        *string          `json:"error_type"`
	ErrorMessage     string           `json:"error_message"`
	EngineVersion    string           `json:"engine_version"`
	Stats            JSONB            `gorm:"type:jsonb" json:"stats"`
	ResultStatus     string           `json:"result_status"`
	NextStageEmitted bool             `json:"next_stage_emitted"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
	Targets          []ScanTaskTarget `gorm:"foreignKey:SubtaskID" json:"targets,omitempty"`
}

func (ScanSubtask) TableName() string { return "qk_scan_subtask" }

type ScanTaskTarget struct {
	ID                    int64     `json:"id"`
	TaskID                int64     `json:"task_id"`
	Stage                 string    `json:"stage"`
	TargetType            string    `json:"target_type"`
	TargetValue           string    `json:"target_value"`
	AssetID               *int64    `json:"asset_id"`
	FindingID             *int64    `json:"finding_id"`
	Origin                string    `json:"origin"`
	DiscoveredBySubtaskID *int64    `json:"discovered_by_subtask_id"`
	ScopeResult           string    `json:"scope_result"`
	ScopeRuleID           *int64    `json:"scope_rule_id"`
	ScopeReason           string    `json:"scope_reason"`
	SubtaskID             *int64    `json:"subtask_id"`
	CreatedAt             time.Time `json:"created_at"`
}

func (ScanTaskTarget) TableName() string { return "qk_scan_task_target" }

type ScanLog struct {
	ID        int64     `json:"id"`
	LoggedAt  time.Time `json:"logged_at"`
	TaskID    int64     `json:"task_id"`
	SubtaskID *int64    `json:"subtask_id"`
	WorkerID  *int64    `json:"worker_id"`
	Level     string    `json:"level"`
	Source    string    `json:"source"`
	Message   string    `json:"message"`
	Context   JSONB     `gorm:"type:jsonb" json:"context"`
}

func (ScanLog) TableName() string { return "qk_scan_log" }
