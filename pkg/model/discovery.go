package model

const (
	RecordSubdomain = "SUBDOMAIN"
	RecordDNS       = "DNS"
	RecordWeb       = "WEB"
)

type DiscoveryRecord struct {
	Kind      string
	Subdomain *SubdomainRecord
	DNS       *DNSRecord
	Web       *WebRecord
}

type SubdomainRecord struct {
	Domain string
	Raw    []byte
}

type DNSRecord struct {
	Domain     string
	RecordType string
	Value      string
	Raw        []byte
}

type WebRecord struct {
	URL            string
	Host           string
	IP             string
	Port           int
	Scheme         string
	Path           string
	StatusCode     int
	Title          string
	ContentType    string
	ContentLength  int64
	Webserver      string
	Location       string
	BodyHash       string
	FaviconHash    string
	Tech           []string
	CDNName        string
	ResponseTimeMS int
	Raw            []byte
}
