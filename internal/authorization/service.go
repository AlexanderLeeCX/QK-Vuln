package authorization

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

var (
	ErrNotFound       = errors.New("authorization not found")
	ErrInvalidRequest = errors.New("invalid authorization request")
	ErrSelfApproval   = errors.New("applicant cannot approve their own authorization")
)

type RuleInput struct {
	Effect    string `json:"effect" binding:"required"`
	RuleType  string `json:"rule_type" binding:"required"`
	RuleValue string `json:"rule_value" binding:"required"`
	Ports     string `json:"ports"`
	Remark    string `json:"remark"`
}

type CreateInput struct {
	AuthNo             string             `json:"auth_no" binding:"required,max=64"`
	Title              string             `json:"title" binding:"required,max=255"`
	ProjectID          *int64             `json:"project_id"`
	GrantorOrg         string             `json:"grantor_org" binding:"required,max=255"`
	GrantorContact     string             `json:"grantor_contact" binding:"max=255"`
	ValidFrom          time.Time          `json:"valid_from" binding:"required"`
	ValidTo            time.Time          `json:"valid_to" binding:"required"`
	MaxScanLevel       string             `json:"max_scan_level"`
	AllowSubdomainEnum *bool              `json:"allow_subdomain_enum"`
	AllowUDP           bool               `json:"allow_udp"`
	AllowIntrusive     bool               `json:"allow_intrusive"`
	AllowActiveWebScan bool               `json:"allow_active_web_scan"`
	AllowInternal      bool               `json:"allow_internal"`
	MaxPPS             int                `json:"max_pps"`
	MaxHTTPRPS         int                `json:"max_http_rps"`
	MaxConcurrency     int                `json:"max_concurrency"`
	TimeWindows        []scope.TimeWindow `json:"time_windows"`
	Remark             string             `json:"remark" binding:"max=1024"`
	Rules              []RuleInput        `json:"rules" binding:"required,min=1,dive"`
}

type Service struct {
	db *gorm.DB
}

func NewService(db *gorm.DB) *Service { return &Service{db: db} }

func (service *Service) Create(input CreateInput, applicantID int64) (*store.Authorization, error) {
	if !input.ValidTo.After(input.ValidFrom) || len(input.Rules) > 1000 {
		return nil, fmt.Errorf("%w: invalid validity period or rule count", ErrInvalidRequest)
	}
	if err := scope.ValidateTimeWindows(input.TimeWindows); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	level := scope.ScanLevel(input.MaxScanLevel)
	if level == "" {
		level = scope.Standard
	}
	if level != scope.Quick && level != scope.Standard && level != scope.Deep {
		return nil, fmt.Errorf("%w: invalid scan level", ErrInvalidRequest)
	}
	defaults := func(value, fallback int) int {
		if value == 0 {
			return fallback
		}
		return value
	}
	allowSubdomainEnum := true
	if input.AllowSubdomainEnum != nil {
		allowSubdomainEnum = *input.AllowSubdomainEnum
	}
	auth := store.Authorization{
		AuthNo: strings.TrimSpace(input.AuthNo), Title: strings.TrimSpace(input.Title), ProjectID: input.ProjectID,
		GrantorOrg: strings.TrimSpace(input.GrantorOrg), GrantorContact: input.GrantorContact,
		ValidFrom: input.ValidFrom, ValidTo: input.ValidTo, Status: "DRAFT", MaxScanLevel: string(level),
		AllowSubdomainEnum: allowSubdomainEnum, AllowUDP: input.AllowUDP, AllowIntrusive: input.AllowIntrusive,
		AllowActiveWebScan: input.AllowActiveWebScan, AllowInternal: input.AllowInternal,
		MaxPPS: defaults(input.MaxPPS, 1000), MaxHTTPRPS: defaults(input.MaxHTTPRPS, 50), MaxConcurrency: defaults(input.MaxConcurrency, 10),
		TimeWindows: store.TimeWindowList(input.TimeWindows), ApplicantID: &applicantID, Remark: input.Remark,
	}
	includeCount := 0
	for _, item := range input.Rules {
		rule, err := scope.NormalizeRule(scope.Rule{Effect: scope.Effect(item.Effect), Type: scope.RuleType(item.RuleType), Value: item.RuleValue})
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
		ports, err := scope.ParsePortRanges(item.Ports)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
		model := store.AuthorizationScope{Effect: string(rule.Effect), RuleType: string(rule.Type), RuleValue: rule.Value, Ports: nullableString(item.Ports), Remark: item.Remark}
		if rule.Network.IsValid() {
			network := rule.Network.String()
			model.Network = &network
		}
		if rule.Domain != "" {
			model.Domain = &rule.Domain
			reversed := reverseDomain(rule.Domain)
			model.DomainReversed = &reversed
		}
		if len(ports) > 0 {
			model.Ports = &item.Ports
		}
		auth.Rules = append(auth.Rules, model)
		if rule.Effect == scope.Include {
			includeCount++
		}
	}
	if includeCount == 0 || auth.MaxPPS <= 0 || auth.MaxHTTPRPS <= 0 || auth.MaxConcurrency <= 0 {
		return nil, fmt.Errorf("%w: at least one inclusion and positive limits are required", ErrInvalidRequest)
	}
	if err := service.db.Create(&auth).Error; err != nil {
		return nil, err
	}
	return service.Get(auth.ID)
}

func (service *Service) Get(id int64) (*store.Authorization, error) {
	var auth store.Authorization
	if err := service.db.Preload("Rules").First(&auth, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &auth, nil
}

func (service *Service) List(status string, projectID int64, page, pageSize int) ([]store.Authorization, int64, error) {
	query := service.db.Model(&store.Authorization{})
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
	var items []store.Authorization
	err := query.Preload("Rules").Order("id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error
	return items, total, err
}

func (service *Service) Approve(id, approverID int64) (*store.Authorization, error) {
	auth, err := service.Get(id)
	if err != nil {
		return nil, err
	}
	if auth.ApplicantID != nil && *auth.ApplicantID == approverID {
		return nil, ErrSelfApproval
	}
	if auth.Status != "DRAFT" && auth.Status != "PENDING_APPROVAL" {
		return nil, fmt.Errorf("%w: authorization cannot be approved in %s", ErrInvalidRequest, auth.Status)
	}
	now := time.Now()
	if err := service.db.Model(&store.Authorization{}).Where("id = ? AND status IN ?", id, []string{"DRAFT", "PENDING_APPROVAL"}).Updates(map[string]any{
		"status": "ACTIVE", "approved_by": approverID, "approved_at": now,
	}).Error; err != nil {
		return nil, err
	}
	return service.Get(id)
}

func (service *Service) EmergencyStop(id, operatorID int64) (*store.Authorization, error) {
	if _, err := service.Get(id); err != nil {
		return nil, err
	}
	now := time.Now()
	if err := service.db.Model(&store.Authorization{}).Where("id = ?", id).Updates(map[string]any{
		"emergency_stopped": true, "emergency_stopped_by": operatorID, "emergency_stopped_at": now, "status": "SUSPENDED",
	}).Error; err != nil {
		return nil, err
	}
	return service.Get(id)
}

func (service *Service) Check(id int64, rawTarget string, level scope.ScanLevel, intrusive bool, now time.Time) (scope.Result, error) {
	auth, err := service.Get(id)
	if err != nil {
		return scope.Result{}, err
	}
	target, err := scope.ParseTarget(rawTarget)
	if err != nil {
		return scope.Result{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	converted, err := ToScope(auth)
	if err != nil {
		return scope.Result{}, err
	}
	return scope.Evaluate(converted, target, level, intrusive, now), nil
}

func ToScope(auth *store.Authorization) (scope.Authorization, error) {
	converted := scope.Authorization{
		ID: auth.ID, Status: auth.Status, ValidFrom: auth.ValidFrom, ValidTo: auth.ValidTo,
		MaxScanLevel: scope.ScanLevel(auth.MaxScanLevel), AllowIntrusive: auth.AllowIntrusive,
		AllowInternal: auth.AllowInternal, EmergencyStopped: auth.EmergencyStopped, TimeWindows: []scope.TimeWindow(auth.TimeWindows),
	}
	for _, model := range auth.Rules {
		ports, err := scope.ParsePortRanges(valueOf(model.Ports))
		if err != nil {
			return scope.Authorization{}, err
		}
		converted.Rules = append(converted.Rules, scope.Rule{ID: model.ID, Effect: scope.Effect(model.Effect), Type: scope.RuleType(model.RuleType), Value: model.RuleValue, PortList: ports})
	}
	return converted, nil
}

func reverseDomain(domain string) string {
	parts := strings.Split(domain, ".")
	for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
		parts[left], parts[right] = parts[right], parts[left]
	}
	return strings.Join(parts, ".")
}

func nullableString(value string) *string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return &value
}

func valueOf(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
