package model

type VulnRecord struct {
	RuleID      string
	RuleHash    string
	Name        string
	Description string
	Severity    string
	CVEs        []string
	CWEs        []string
	CVSSScore   *float64
	CVSSVector  string
	References  []string
	Remediation string
	Tags        []string
	Host        string
	IP          string
	Port        int
	Protocol    string
	URL         string
	MatcherName string
	MatchedAt   string
	Extracted   []string
	Request     string
	Response    string
	CurlCommand string
	Raw         []byte
}
