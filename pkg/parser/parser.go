package parser

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/qk-vuln/qk-vuln/pkg/model"
)

func Parse(engine string, reader io.Reader, observedAt time.Time, emit func(model.PortRecord) error) error {
	switch engine {
	case "naabu":
		return parseNaabu(reader, observedAt, emit)
	case "nmap":
		return parseNmap(reader, observedAt, emit)
	default:
		return fmt.Errorf("unsupported parser engine %s", engine)
	}
}

func parseNaabu(reader io.Reader, observedAt time.Time, emit func(model.PortRecord) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var raw struct {
			IP       string `json:"ip"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			return err
		}
		if raw.IP == "" {
			raw.IP = raw.Host
		}
		addr, err := netip.ParseAddr(raw.IP)
		if err != nil || raw.Port < 1 || raw.Port > 65535 {
			return fmt.Errorf("invalid Naabu result")
		}
		protocol := strings.ToUpper(raw.Protocol)
		if protocol == "" {
			protocol = "TCP"
		}
		if protocol != "TCP" && protocol != "UDP" {
			return fmt.Errorf("invalid Naabu protocol")
		}
		if err := emit(model.PortRecord{IP: addr.Unmap(), Port: raw.Port, Protocol: protocol, State: "OPEN", ObservedAt: observedAt, Engine: "naabu", Raw: append([]byte(nil), line...)}); err != nil {
			return err
		}
	}
	return scanner.Err()
}

type nmapHost struct {
	Addresses []struct {
		Address string `xml:"addr,attr"`
		Type    string `xml:"addrtype,attr"`
	} `xml:"address"`
	Ports []struct {
		Protocol string `xml:"protocol,attr"`
		PortID   int    `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name       string   `xml:"name,attr"`
			Product    string   `xml:"product,attr"`
			Version    string   `xml:"version,attr"`
			ExtraInfo  string   `xml:"extrainfo,attr"`
			Confidence int      `xml:"conf,attr"`
			CPE        []string `xml:"cpe"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

func parseNmap(reader io.Reader, observedAt time.Time, emit func(model.PortRecord) error) error {
	decoder := xml.NewDecoder(io.LimitReader(reader, 100<<20))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "host" {
			continue
		}
		var host nmapHost
		if err := decoder.DecodeElement(&host, &start); err != nil {
			return err
		}
		var addr netip.Addr
		for _, address := range host.Addresses {
			if address.Type == "ipv4" || address.Type == "ipv6" {
				parsed, err := netip.ParseAddr(address.Address)
				if err == nil {
					addr = parsed.Unmap()
					break
				}
			}
		}
		if !addr.IsValid() {
			continue
		}
		for _, port := range host.Ports {
			if port.State.State != "open" || port.PortID < 1 || port.PortID > 65535 {
				continue
			}
			protocol := strings.ToUpper(port.Protocol)
			if protocol != "TCP" && protocol != "UDP" {
				continue
			}
			var confidence *int16
			if port.Service.Confidence > 0 {
				value := int16(port.Service.Confidence * 10)
				confidence = &value
			}
			raw, _ := json.Marshal(port)
			if err := emit(model.PortRecord{IP: addr, Port: port.PortID, Protocol: protocol, State: "OPEN",
				ServiceName: port.Service.Name, Product: port.Service.Product, Version: port.Service.Version,
				ExtraInfo: port.Service.ExtraInfo, CPE: port.Service.CPE, ServiceConfidence: confidence,
				ObservedAt: observedAt, Engine: "nmap", Raw: raw}); err != nil {
				return err
			}
		}
	}
}
