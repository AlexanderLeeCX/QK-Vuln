package parser

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/qk-vuln/qk-vuln/pkg/model"
)

func ParseDiscovery(engine string, reader io.Reader, emit func(model.DiscoveryRecord) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var record model.DiscoveryRecord
		var err error
		switch engine {
		case "subfinder":
			record, err = parseSubfinder(line)
		case "dnsx":
			err = parseDNSx(line, &record, emit)
			if err == nil && record.Kind == "" {
				continue
			}
		case "httpx":
			record, err = parseHTTPX(line)
		default:
			err = fmt.Errorf("unsupported discovery parser %s", engine)
		}
		if err != nil {
			return err
		}
		if engine == "dnsx" {
			continue
		}
		if err := emit(record); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func parseSubfinder(line []byte) (model.DiscoveryRecord, error) {
	var raw struct {
		Host      string `json:"host"`
		Subdomain string `json:"subdomain"`
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		return model.DiscoveryRecord{}, err
	}
	if raw.Host == "" {
		raw.Host = raw.Subdomain
	}
	if raw.Host == "" {
		return model.DiscoveryRecord{}, fmt.Errorf("subfinder result has no host")
	}
	return model.DiscoveryRecord{Kind: model.RecordSubdomain, Subdomain: &model.SubdomainRecord{Domain: strings.ToLower(raw.Host), Raw: append([]byte(nil), line...)}}, nil
}

func parseDNSx(line []byte, record *model.DiscoveryRecord, emit func(model.DiscoveryRecord) error) error {
	var raw struct {
		Host  string   `json:"host"`
		A     []string `json:"a"`
		AAAA  []string `json:"aaaa"`
		CNAME []string `json:"cname"`
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		return err
	}
	if raw.Host == "" {
		return fmt.Errorf("dnsx result has no host")
	}
	for _, item := range []struct {
		kind   string
		values []string
	}{{"A", raw.A}, {"AAAA", raw.AAAA}, {"CNAME", raw.CNAME}} {
		for _, value := range item.values {
			if strings.TrimSpace(value) == "" {
				continue
			}
			copy := append([]byte(nil), line...)
			if err := emit(model.DiscoveryRecord{Kind: model.RecordDNS, DNS: &model.DNSRecord{Domain: strings.TrimSuffix(strings.ToLower(raw.Host), "."), RecordType: item.kind, Value: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), "."), Raw: copy}}); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseHTTPX(line []byte) (model.DiscoveryRecord, error) {
	var raw struct {
		URL           string      `json:"url"`
		Host          string      `json:"host"`
		Port          json.Number `json:"port"`
		Scheme        string      `json:"scheme"`
		Path          string      `json:"path"`
		StatusCode    int         `json:"status_code"`
		Title         string      `json:"title"`
		ContentType   string      `json:"content_type"`
		ContentLength int64       `json:"content_length"`
		Webserver     string      `json:"webserver"`
		Location      string      `json:"location"`
		BodyHash      string      `json:"body_hash"`
		FaviconHash   string      `json:"favicon_hash"`
		Tech          []string    `json:"tech"`
		CDNName       string      `json:"cdn_name"`
		IP            string      `json:"ip"`
		A             []string    `json:"a"`
		Time          string      `json:"time"`
		Hash          struct {
			BodySHA256 string `json:"body_sha256"`
		} `json:"hash"`
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		return model.DiscoveryRecord{}, err
	}
	if raw.URL == "" {
		return model.DiscoveryRecord{}, fmt.Errorf("httpx result has no URL")
	}
	if raw.IP == "" {
		if _, err := netip.ParseAddr(raw.Host); err == nil {
			raw.IP = raw.Host
		} else if len(raw.A) > 0 {
			if _, err := netip.ParseAddr(raw.A[0]); err == nil {
				raw.IP = raw.A[0]
			}
		}
	}
	if raw.BodyHash == "" {
		raw.BodyHash = raw.Hash.BodySHA256
	}
	responseTimeMS := 0
	if duration, err := time.ParseDuration(raw.Time); err == nil {
		responseTimeMS = int(duration.Milliseconds())
	}
	port := 0
	if raw.Port != "" {
		parsed, err := strconv.Atoi(raw.Port.String())
		if err != nil {
			return model.DiscoveryRecord{}, fmt.Errorf("invalid httpx port")
		}
		port = parsed
	}
	return model.DiscoveryRecord{Kind: model.RecordWeb, Web: &model.WebRecord{URL: raw.URL, Host: raw.Host, IP: raw.IP, Port: port,
		Scheme: raw.Scheme, Path: raw.Path, StatusCode: raw.StatusCode, Title: raw.Title, ContentType: raw.ContentType,
		ContentLength: raw.ContentLength, Webserver: raw.Webserver, Location: raw.Location, BodyHash: raw.BodyHash,
		FaviconHash: raw.FaviconHash, Tech: raw.Tech, CDNName: raw.CDNName, ResponseTimeMS: responseTimeMS, Raw: append([]byte(nil), line...)}}, nil
}
