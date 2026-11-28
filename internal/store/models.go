package store

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/scope"
)

type User struct {
	ID                int64
	Username          string
	DisplayName       string
	Email             *string
	PasswordHash      string `json:"-"`
	Status            string
	FailedLoginCount  int
	LockedUntil       *time.Time
	PasswordChangedAt *time.Time
	LastLoginAt       *time.Time
	LastLoginIP       *string
	CreatedBy         *int64
	CreatedAt         time.Time
	UpdatedAt         time.Time
	DeletedAt         gorm.DeletedAt
	Roles             []Role `gorm:"many2many:qk_user_role;joinForeignKey:user_id;joinReferences:role_id"`
}

func (User) TableName() string { return "qk_user" }

type Role struct {
	ID          int64
	Code        string
	Name        string
	Permissions pq.StringArray `gorm:"type:text[]"`
	IsBuiltin   bool
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (Role) TableName() string { return "qk_role" }

type Project struct {
	ID           int64
	Code         string
	Name         string
	Department   string
	OwnerUserID  *int64
	OwnerName    string
	OwnerContact string
	Criticality  string
	Description  string
	Status       string
	CreatedBy    *int64
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    gorm.DeletedAt
}

func (Project) TableName() string { return "qk_project" }

type TimeWindowList []scope.TimeWindow

func (list TimeWindowList) Value() (driver.Value, error) {
	if list == nil {
		return nil, nil
	}
	return json.Marshal(list)
}

func (list *TimeWindowList) Scan(value any) error {
	if value == nil {
		*list = nil
		return nil
	}
	bytes, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("invalid time windows value")
	}
	return json.Unmarshal(bytes, list)
}

type Authorization struct {
	ID                 int64
	AuthNo             string
	Title              string
	ProjectID          *int64
	GrantorOrg         string
	GrantorContact     string
	BasisFileID        *int64
	ValidFrom          time.Time
	ValidTo            time.Time
	Status             string
	MaxScanLevel       string
	AllowSubdomainEnum bool
	AllowUDP           bool
	AllowIntrusive     bool
	AllowActiveWebScan bool
	AllowInternal      bool
	MaxPPS             int
	MaxHTTPRPS         int
	MaxConcurrency     int
	TimeWindows        TimeWindowList `gorm:"type:jsonb"`
	EmergencyStopped   bool
	EmergencyStoppedBy *int64
	EmergencyStoppedAt *time.Time
	ApplicantID        *int64
	ApprovedBy         *int64
	ApprovedAt         *time.Time
	Remark             string
	CreatedAt          time.Time
	UpdatedAt          time.Time
	Rules              []AuthorizationScope `gorm:"foreignKey:AuthorizationID"`
}

func (Authorization) TableName() string { return "qk_authorization" }

type AuthorizationScope struct {
	ID              int64
	AuthorizationID int64
	Effect          string
	RuleType        string
	RuleValue       string
	Network         *string
	Domain          *string
	DomainReversed  *string
	Ports           *string
	Remark          string
	CreatedAt       time.Time
}

func (AuthorizationScope) TableName() string { return "qk_authorization_scope" }

type Asset struct {
	ID                     int64
	AssetType              string
	AssetValue             string
	AssetName              string
	ProjectID              *int64
	OwnerUserID            *int64
	Criticality            *string
	Source                 string
	DiscoveryEngine        string
	DiscoveredByTaskID     *int64
	ScopeStatus            string
	MatchedAuthorizationID *int64
	ScopeCheckedAt         *time.Time
	ScopeConfirmedBy       *int64
	Exposure               string
	Status                 string
	IsEnabled              bool
	FirstSeenAt            time.Time
	LastSeenAt             time.Time
	LastScannedAt          *time.Time
	Remark                 string
	CreatedBy              *int64
	CreatedAt              time.Time
	UpdatedAt              time.Time
	DeletedAt              gorm.DeletedAt
}

func (Asset) TableName() string { return "qk_asset" }

type AssetDomain struct {
	AssetID        int64
	FQDN           string
	RootDomain     string
	DomainReversed string
	Level          int16
	IsWildcard     bool
	IsResolvable   *bool
	LastResolvedAt *time.Time
}

func (AssetDomain) TableName() string { return "qk_asset_domain" }

type AssetIP struct {
	AssetID   int64
	IP        string `gorm:"type:inet"`
	IPVersion int16
	IsPrivate bool
	IsCDN     bool
}

func (AssetIP) TableName() string { return "qk_asset_ip" }

type AssetNetwork struct {
	AssetID   int64
	Network   string `gorm:"type:cidr"`
	IPVersion int16
	PrefixLen int16
}

func (AssetNetwork) TableName() string { return "qk_asset_network" }

type AuditLog struct {
	ID           int64
	OccurredAt   time.Time
	UserID       *int64
	Username     string
	Action       string
	ResourceType string
	ResourceID   string
	Result       string
	Detail       string `gorm:"type:jsonb"`
	ClientIP     string `gorm:"type:inet"`
	UserAgent    string
	TraceID      string
}

func (AuditLog) TableName() string { return "qk_audit_log" }
