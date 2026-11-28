package parser

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/qk-vuln/qk-vuln/pkg/model"
)

type stringList []string

func (list *stringList) UnmarshalJSON(data []byte) error {
	var single string
	if len(data) > 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		if single == "" {
			*list = nil
		} else {
			*list = strings.Split(single, ",")
		}
		return nil
	}
	var values []string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	*list = values
	return nil
}

func ParseNuclei(reader io.Reader, emit func(model.VulnRecord) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var raw struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name           string     `json:"name"`
				Description    string     `json:"description"`
				Severity       string     `json:"severity"`
				Remediation    string     `json:"remediation"`
				Reference      stringList `json:"reference"`
				Tags           stringList `json:"tags"`
				Classification struct {
					CVEID       stringList `json:"cve-id"`
					CWEID       stringList `json:"cwe-id"`
					CVSSScore   *float64   `json:"cvss-score"`
					CVSSMetrics string     `json:"cvss-metrics"`
				} `json:"classification"`
			} `json:"info"`
			Host        string      `json:"host"`
			IP          string      `json:"ip"`
			Port        json.Number `json:"port"`
			MatchedAt   string      `json:"matched-at"`
			MatcherName string      `json:"matcher-name"`
			Extracted   []string    `json:"extracted-results"`
			Request     string      `json:"request"`
			Response    string      `json:"response"`
			CurlCommand string      `json:"curl-command"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			return err
		}
		if raw.TemplateID == "" || raw.Info.Name == "" {
			return fmt.Errorf("Nuclei result missing template ID or name")
		}
		port := 0
		if raw.Port != "" {
			parsed, err := strconv.Atoi(raw.Port.String())
			if err != nil {
				return fmt.Errorf("invalid Nuclei port")
			}
			port = parsed
		}
		cves := []string(raw.Info.Classification.CVEID)
		matchedAt := raw.MatchedAt
		if matchedAt == "" {
			matchedAt = raw.Host
		}
		record := model.VulnRecord{RuleID: raw.TemplateID, Name: raw.Info.Name, Description: raw.Info.Description,
			Severity: strings.ToUpper(raw.Info.Severity), CVEs: cves, CWEs: raw.Info.Classification.CWEID,
			CVSSScore: raw.Info.Classification.CVSSScore, CVSSVector: raw.Info.Classification.CVSSMetrics,
			References: raw.Info.Reference, Remediation: raw.Info.Remediation, Tags: raw.Info.Tags,
			Host: raw.Host, IP: raw.IP, Port: port, MatchedAt: matchedAt, MatcherName: raw.MatcherName,
			Extracted: raw.Extracted, Request: raw.Request, Response: raw.Response, CurlCommand: raw.CurlCommand,
			Raw: append([]byte(nil), line...)}
		if err := emit(record); err != nil {
			return err
		}
	}
	return scanner.Err()
}
