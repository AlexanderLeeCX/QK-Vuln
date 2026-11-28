package store

import "time"

type AssetRelation struct {
	ID           int64     `json:"id"`
	SrcAssetID   int64     `json:"src_asset_id"`
	DstAssetID   int64     `json:"dst_asset_id"`
	RelationType string    `json:"relation_type"`
	Source       string    `json:"source"`
	IsActive     bool      `json:"is_active"`
	FirstSeenAt  time.Time `json:"first_seen_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
}

func (AssetRelation) TableName() string { return "qk_asset_relation" }

type DNSRecord struct {
	ID            int64     `json:"id"`
	DomainAssetID int64     `json:"domain_asset_id"`
	RecordType    string    `json:"record_type"`
	RecordValue   string    `json:"record_value"`
	TTL           *int      `json:"ttl"`
	IsActive      bool      `json:"is_active"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

func (DNSRecord) TableName() string { return "qk_dns_record" }

type WebEndpoint struct {
	ID             int64     `json:"id"`
	URL            string    `json:"url"`
	URLHash        string    `gorm:"column:url_hash" json:"url_hash"`
	Scheme         string    `json:"scheme"`
	Host           string    `json:"host"`
	Port           int       `json:"port"`
	Path           string    `json:"path"`
	HostAssetID    *int64    `json:"host_asset_id"`
	PortID         *int64    `json:"port_id"`
	IP             *string   `gorm:"type:inet" json:"ip"`
	StatusCode     *int16    `json:"status_code"`
	Title          string    `json:"title"`
	ContentType    string    `json:"content_type"`
	ContentLength  *int64    `json:"content_length"`
	Webserver      string    `json:"webserver"`
	Location       string    `json:"location"`
	BodyHash       string    `json:"body_hash"`
	FaviconHash    string    `json:"favicon_hash"`
	Tech           JSONB     `gorm:"type:jsonb" json:"tech"`
	CDNName        string    `json:"cdn_name"`
	WAFName        string    `json:"waf_name"`
	ResponseTimeMS *int      `json:"response_time_ms"`
	CertID         *int64    `json:"cert_id"`
	TLSVersion     string    `json:"tls_version"`
	Cipher         string    `json:"cipher"`
	TLSVerified    *bool     `json:"tls_verified"`
	Status         string    `json:"status"`
	FirstSeenAt    time.Time `json:"first_seen_at"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	LastTaskID     *int64    `json:"last_task_id"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (WebEndpoint) TableName() string { return "qk_web_endpoint" }

type Fingerprint struct {
	ID            int64     `json:"id"`
	TargetType    string    `json:"target_type"`
	PortID        *int64    `json:"port_id"`
	WebEndpointID *int64    `json:"web_endpoint_id"`
	Category      string    `json:"category"`
	Vendor        string    `json:"vendor"`
	Product       string    `json:"product"`
	Version       string    `json:"version"`
	CPE           string    `json:"cpe"`
	Source        string    `json:"source"`
	Confidence    int16     `json:"confidence"`
	IsActive      bool      `json:"is_active"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

func (Fingerprint) TableName() string { return "qk_fingerprint" }
