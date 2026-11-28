package vuln

import (
	"math"
	"strings"
)

type RiskInput struct {
	Severity     string
	CVSS         *float64
	Criticality  string
	Exposure     string
	Verification string
	KEV          bool
	EPSS         *float64
}

func Calculate(input RiskInput) (float64, string) {
	base := 0.0
	if input.CVSS != nil {
		base = *input.CVSS
	} else {
		switch strings.ToUpper(input.Severity) {
		case "CRITICAL":
			base = 9.5
		case "HIGH":
			base = 7.5
		case "MEDIUM":
			base = 5.0
		case "LOW":
			base = 2.5
		}
	}
	criticality := 0.8
	switch input.Criticality {
	case "CORE":
		criticality = 1.2
	case "IMPORTANT":
		criticality = 1.0
	}
	exposure := 1.0
	switch input.Exposure {
	case "PUBLIC":
		exposure = 1.1
	case "INTERNAL":
		exposure = 0.8
	}
	confidence := 0.8
	switch input.Verification {
	case "CONFIRMED":
		confidence = 1.0
	case "LIKELY":
		confidence = 0.9
	}
	score := base * criticality * exposure * confidence
	if input.KEV {
		score += 1.5
	}
	if input.EPSS != nil && *input.EPSS >= 0.5 {
		score += 1.0
	}
	score = math.Min(10, score)
	score = math.Round(score*100) / 100
	switch {
	case score >= 9:
		return score, "CRITICAL"
	case score >= 7:
		return score, "HIGH"
	case score >= 4:
		return score, "MEDIUM"
	case score > 0:
		return score, "LOW"
	default:
		return 0, "INFO"
	}
}
