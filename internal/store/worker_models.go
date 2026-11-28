package store

import (
	"time"

	"github.com/lib/pq"
)

type WorkerNode struct {
	ID              int64      `json:"id"`
	NodeCode        string     `json:"node_code"`
	Name            string     `json:"name"`
	Zone            string     `json:"zone"`
	Hostname        string     `json:"hostname"`
	EgressIP        *string    `json:"egress_ip"`
	AgentVersion    string     `json:"agent_version"`
	Capabilities    JSONB      `gorm:"type:jsonb" json:"capabilities"`
	Labels          JSONB      `gorm:"type:jsonb" json:"labels"`
	MaxConcurrency  int        `json:"max_concurrency"`
	RunningCount    int        `json:"running_count"`
	Status          string     `json:"status"`
	CertFingerprint string     `json:"cert_fingerprint"`
	CertExpiresAt   *time.Time `json:"cert_expires_at"`
	ResourceStats   JSONB      `gorm:"type:jsonb" json:"resource_stats"`
	RegisteredAt    time.Time  `json:"registered_at"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

func (WorkerNode) TableName() string { return "qk_worker_node" }

type FileObject struct {
	ID          int64      `json:"id"`
	Bucket      string     `json:"bucket"`
	ObjectKey   string     `json:"object_key"`
	FileName    string     `json:"file_name"`
	ContentType string     `json:"content_type"`
	SizeBytes   int64      `json:"size_bytes"`
	SHA256      string     `gorm:"column:sha256" json:"sha256"`
	Category    string     `json:"category"`
	ExpireAt    *time.Time `json:"expire_at"`
	CreatedBy   *int64     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (FileObject) TableName() string { return "qk_file_object" }

type ScanArtifact struct {
	ID            int64      `json:"id"`
	SubtaskID     int64      `json:"subtask_id"`
	Attempt       int16      `json:"attempt"`
	ArtifactType  string     `json:"artifact_type"`
	Format        string     `json:"format"`
	FileID        int64      `json:"file_id"`
	Engine        string     `json:"engine"`
	EngineVersion string     `json:"engine_version"`
	RecordCount   int        `json:"record_count"`
	ParseStatus   string     `json:"parse_status"`
	ParserVersion string     `json:"parser_version"`
	ParsedRecords int        `json:"parsed_records"`
	ParseError    string     `json:"parse_error"`
	ParsedAt      *time.Time `json:"parsed_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

func (ScanArtifact) TableName() string { return "qk_scan_artifact" }

type Port struct {
	ID                int64          `json:"id"`
	IPAssetID         int64          `json:"ip_asset_id"`
	IP                string         `gorm:"type:inet" json:"ip"`
	Port              int            `json:"port"`
	Protocol          string         `json:"protocol"`
	State             string         `json:"state"`
	ServiceName       string         `json:"service_name"`
	Product           string         `json:"product"`
	Version           string         `json:"version"`
	ExtraInfo         string         `json:"extra_info"`
	CPE               pq.StringArray `gorm:"type:text[]" json:"cpe"`
	Hint              string         `gorm:"column:os_hint" json:"os_hint"`
	IsTLS             *bool          `json:"is_tls"`
	Banner            string         `json:"banner"`
	ServiceConfidence *int16         `json:"service_confidence"`
	ServiceSource     string         `json:"service_source"`
	CertID            *int64         `json:"cert_id"`
	Status            string         `json:"status"`
	FirstSeenAt       time.Time      `json:"first_seen_at"`
	LastSeenAt        time.Time      `json:"last_seen_at"`
	ClosedAt          *time.Time     `json:"closed_at"`
	LastTaskID        *int64         `json:"last_task_id"`
	ServiceChangedAt  *time.Time     `json:"service_changed_at"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

func (Port) TableName() string { return "qk_port" }

type PortObservation struct {
	ID          int64     `json:"id"`
	ObservedAt  time.Time `json:"observed_at"`
	PortID      int64     `json:"port_id"`
	TaskID      int64     `json:"task_id"`
	SubtaskID   int64     `json:"subtask_id"`
	IP          string    `gorm:"type:inet" json:"ip"`
	Port        int       `json:"port"`
	Protocol    string    `json:"protocol"`
	State       string    `json:"state"`
	ServiceName string    `json:"service_name"`
	Product     string    `json:"product"`
	Version     string    `json:"version"`
	Engine      string    `json:"engine"`
	Raw         JSONB     `gorm:"type:jsonb" json:"raw"`
}

func (PortObservation) TableName() string { return "qk_port_observation" }
