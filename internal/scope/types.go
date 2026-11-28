package scope

import (
	"net/netip"
	"time"
)

type TargetType string

const (
	TargetDomain   TargetType = "DOMAIN"
	TargetIP       TargetType = "IP"
	TargetCIDR     TargetType = "CIDR"
	TargetURL      TargetType = "URL"
	TargetHostPort TargetType = "HOST_PORT"
)

type Target struct {
	Type   TargetType
	Value  string
	Host   string
	Path   string
	Port   int
	Addr   netip.Addr
	Prefix netip.Prefix
}

type Effect string

const (
	Include Effect = "INCLUDE"
	Exclude Effect = "EXCLUDE"
)

type RuleType string

const (
	RuleDomainExact  RuleType = "DOMAIN_EXACT"
	RuleDomainSuffix RuleType = "DOMAIN_SUFFIX"
	RuleIP           RuleType = "IP"
	RuleCIDR         RuleType = "CIDR"
	RuleURLPrefix    RuleType = "URL_PREFIX"
)

type PortRange struct {
	From int
	To   int
}

type Rule struct {
	ID       int64
	Effect   Effect
	Type     RuleType
	Value    string
	Domain   string
	Network  netip.Prefix
	Scheme   string
	Port     int
	Path     string
	PortList []PortRange
}

type ScanLevel string

const (
	Quick    ScanLevel = "QUICK"
	Standard ScanLevel = "STANDARD"
	Deep     ScanLevel = "DEEP"
)

type Decision string

const (
	Allow          Decision = "ALLOW"
	Deny           Decision = "DENY"
	PendingConfirm Decision = "PENDING_CONFIRM"
)

type TimeWindow struct {
	Days  []int  `json:"days" mapstructure:"days"`
	Start string `json:"start" mapstructure:"start"`
	End   string `json:"end" mapstructure:"end"`
	TZ    string `json:"tz" mapstructure:"tz"`
}

type Authorization struct {
	ID               int64
	Status           string
	ValidFrom        time.Time
	ValidTo          time.Time
	MaxScanLevel     ScanLevel
	AllowIntrusive   bool
	AllowInternal    bool
	EmergencyStopped bool
	TimeWindows      []TimeWindow
	Rules            []Rule
}

type Result struct {
	Decision Decision `json:"decision"`
	RuleID   int64    `json:"rule_id,omitempty"`
	Reason   string   `json:"reason"`
}
