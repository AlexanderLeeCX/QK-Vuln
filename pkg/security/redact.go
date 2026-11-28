package security

import "regexp"

var (
	sensitiveHeaders = regexp.MustCompile(`(?i)(Authorization|Cookie|Set-Cookie|X-Api-Key):\s*[^\r\n]+`)
	jwtPattern       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	awsPattern       = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	privateKeyBlock  = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----`)
	credentialField  = regexp.MustCompile(`(?i)(password|passwd|token|secret)(["'\s:=]+)([^&\s,}"']+)`)
)

func RedactEvidence(value string, limit int) string {
	value = sensitiveHeaders.ReplaceAllString(value, `$1: ***`)
	value = jwtPattern.ReplaceAllString(value, "***")
	value = awsPattern.ReplaceAllString(value, "***")
	value = privateKeyBlock.ReplaceAllString(value, "*** PRIVATE KEY REMOVED ***")
	value = credentialField.ReplaceAllString(value, `$1$2***`)
	if limit > 0 && len(value) > limit {
		value = value[:limit]
	}
	return value
}
