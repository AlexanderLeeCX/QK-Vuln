package store

import (
	"time"

	"github.com/lib/pq"
)

type Vulnerability struct {
	ID              int64          `json:"id"`
	VulnKey         string         `json:"vuln_key"`
	Title           string         `json:"title"`
	Description     string         `json:"description"`
	Category        string         `json:"category"`
	CVEIDs          pq.StringArray `gorm:"column:cve_ids;type:text[]" json:"cve_ids"`
	CWEIDs          pq.StringArray `gorm:"column:cwe_ids;type:text[]" json:"cwe_ids"`
	DefaultSeverity string         `json:"default_severity"`
	CVSSScore       *float64       `json:"cvss_score"`
	CVSSVector      string         `json:"cvss_vector"`
	Remediation     string         `json:"remediation"`
	ReferenceLinks  JSONB          `gorm:"type:jsonb" json:"reference_links"`
	Tags            pq.StringArray `gorm:"type:text[]" json:"tags"`
	Source          string         `json:"source"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

func (Vulnerability) TableName() string { return "qk_vulnerability" }

type VulnTemplate struct {
	ID                 int64          `json:"id"`
	EngineCode         string         `json:"engine_code"`
	TemplateID         string         `json:"template_id"`
	ContentHash        string         `json:"content_hash"`
	Name               string         `json:"name"`
	Severity           string         `json:"severity"`
	ProtocolType       string         `json:"protocol_type"`
	Tags               pq.StringArray `gorm:"type:text[]" json:"tags"`
	Author             string         `json:"author"`
	Source             string         `json:"source"`
	RepoVersion        string         `json:"repo_version"`
	FilePath           string         `json:"file_path"`
	IsSigned           bool           `json:"is_signed"`
	IsIntrusive        bool           `json:"is_intrusive"`
	VulnerabilityID    *int64         `json:"vulnerability_id"`
	ReviewStatus       string         `json:"review_status"`
	ReviewedBy         *int64         `json:"reviewed_by"`
	ReviewedAt         *time.Time     `json:"reviewed_at"`
	ReviewComment      string         `json:"review_comment"`
	IsEnabled          bool           `json:"is_enabled"`
	IsCurrent          bool           `json:"is_current"`
	FalsePositiveCount int            `json:"false_positive_count"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

func (VulnTemplate) TableName() string { return "qk_vuln_template" }

type VulnFinding struct {
	ID                 int64      `json:"id"`
	Fingerprint        string     `json:"fingerprint"`
	VulnerabilityID    int64      `json:"vulnerability_id"`
	TemplateID         *int64     `json:"template_id"`
	EngineCode         string     `json:"engine_code"`
	RuleID             string     `json:"rule_id"`
	AssetID            int64      `json:"asset_id"`
	PortID             *int64     `json:"port_id"`
	WebEndpointID      *int64     `json:"web_endpoint_id"`
	ProjectID          *int64     `json:"project_id"`
	Host               string     `json:"host"`
	IP                 *string    `gorm:"type:inet" json:"ip"`
	Port               *int       `json:"port"`
	Protocol           string     `json:"protocol"`
	URL                string     `json:"url"`
	MatcherName        string     `json:"matcher_name"`
	Title              string     `json:"title"`
	Severity           string     `json:"severity"`
	CVSSScore          *float64   `json:"cvss_score"`
	RiskScore          float64    `json:"risk_score"`
	RiskLevel          string     `json:"risk_level"`
	RiskDirty          bool       `json:"risk_dirty"`
	VerificationStatus string     `json:"verification_status"`
	Status             string     `json:"status"`
	SuppressedHash     *string    `json:"suppressed_hash"`
	FirstFoundAt       time.Time  `json:"first_found_at"`
	LastFoundAt        time.Time  `json:"last_found_at"`
	FoundCount         int        `json:"found_count"`
	MissCount          int16      `json:"miss_count"`
	LastTaskID         *int64     `json:"last_task_id"`
	LatestOccurrenceID *int64     `json:"latest_occurrence_id"`
	AssigneeUserID     *int64     `json:"assignee_user_id"`
	DueAt              *time.Time `json:"due_at"`
	FixedAt            *time.Time `json:"fixed_at"`
	FixSource          *string    `json:"fix_source"`
	RiskAcceptUntil    *time.Time `json:"risk_accept_until"`
	RiskAcceptReason   string     `json:"risk_accept_reason"`
	ClosedReason       string     `json:"closed_reason"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

func (VulnFinding) TableName() string { return "qk_vuln_finding" }

type VulnOccurrence struct {
	ID             int64     `json:"id"`
	ObservedAt     time.Time `json:"observed_at"`
	FindingID      int64     `json:"finding_id"`
	TaskID         int64     `json:"task_id"`
	SubtaskID      int64     `json:"subtask_id"`
	ArtifactID     int64     `json:"artifact_id"`
	EngineVersion  string    `json:"engine_version"`
	TemplateHash   string    `json:"template_hash"`
	MatchedAt      string    `json:"matched_at"`
	Extracted      JSONB     `gorm:"type:jsonb" json:"extracted"`
	Request        string    `json:"request"`
	Response       string    `json:"response"`
	CurlCommand    string    `json:"curl_command"`
	EvidenceFileID *int64    `json:"evidence_file_id"`
}

func (VulnOccurrence) TableName() string { return "qk_vuln_occurrence" }

type VulnFindingActivity struct {
	ID               int64     `json:"id"`
	FindingID        int64     `json:"finding_id"`
	Action           string    `json:"action"`
	FromValue        string    `json:"from_value"`
	ToValue          string    `json:"to_value"`
	Comment          string    `json:"comment"`
	AttachmentFileID *int64    `json:"attachment_file_id"`
	OperatorID       *int64    `json:"operator_id"`
	TaskID           *int64    `json:"task_id"`
	CreatedAt        time.Time `json:"created_at"`
}

func (VulnFindingActivity) TableName() string { return "qk_vuln_finding_activity" }
