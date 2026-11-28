package scope

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\x00\r\n\t ") {
		return Target{}, fmt.Errorf("target is empty, too long, or contains invalid characters")
	}
	if strings.Contains(raw, "://") {
		return parseURL(raw)
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		prefix = prefix.Masked()
		return Target{Type: TargetCIDR, Value: prefix.String(), Host: prefix.Addr().String(), Addr: prefix.Addr(), Prefix: prefix}, nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		addr = addr.Unmap()
		return Target{Type: TargetIP, Value: addr.String(), Host: addr.String(), Addr: addr}, nil
	}
	if addrPort, err := netip.ParseAddrPort(raw); err == nil {
		addr := addrPort.Addr().Unmap()
		return Target{Type: TargetHostPort, Value: addrPort.String(), Host: addr.String(), Addr: addr, Port: int(addrPort.Port())}, nil
	}
	if strings.Contains(raw, ":") {
		host, portText, err := net.SplitHostPort(raw)
		if err != nil {
			return Target{}, fmt.Errorf("invalid host and port")
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return Target{}, fmt.Errorf("invalid target port")
		}
		host, err = NormalizeDomain(host)
		if err != nil {
			return Target{}, fmt.Errorf("invalid host: %w", err)
		}
		return Target{Type: TargetHostPort, Value: net.JoinHostPort(host, strconv.Itoa(port)), Host: host, Port: port}, nil
	}
	domain, err := NormalizeDomain(raw)
	if err != nil {
		return Target{}, err
	}
	return Target{Type: TargetDomain, Value: domain, Host: domain}, nil
}

func NormalizeDomain(raw string) (string, error) {
	raw = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if raw == "" || len(raw) > 253 || strings.Contains(raw, "*") {
		return "", fmt.Errorf("invalid domain")
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", fmt.Errorf("invalid domain: %w", err)
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain must contain at least two labels")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", fmt.Errorf("invalid domain character")
			}
		}
	}
	return ascii, nil
}

func parseURL(raw string) (Target, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" {
		return Target{}, fmt.Errorf("invalid URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return Target{}, fmt.Errorf("only HTTP and HTTPS URLs are supported")
	}
	u.Fragment = ""
	u.RawFragment = ""
	host := u.Hostname()
	var addr netip.Addr
	if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
		addr = parsed.Unmap()
		host = addr.String()
	} else {
		host, err = NormalizeDomain(host)
		if err != nil {
			return Target{}, fmt.Errorf("invalid URL host: %w", err)
		}
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return Target{}, fmt.Errorf("invalid URL port")
		}
	}
	u.Host = host
	if addr.Is6() {
		u.Host = "[" + host + "]"
	}
	if (u.Scheme == "http" && port != 80) || (u.Scheme == "https" && port != 443) {
		u.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return Target{Type: TargetURL, Value: u.String(), Host: host, Path: u.EscapedPath(), Port: port, Addr: addr}, nil
}

func NormalizeRule(rule Rule) (Rule, error) {
	if rule.Effect != Include && rule.Effect != Exclude {
		return Rule{}, fmt.Errorf("invalid rule effect")
	}
	rule.Value = strings.TrimSpace(rule.Value)
	switch rule.Type {
	case RuleDomainExact, RuleDomainSuffix:
		value := rule.Value
		if rule.Type == RuleDomainSuffix {
			value = strings.TrimPrefix(strings.TrimPrefix(value, "*."), ".")
		}
		domain, err := NormalizeDomain(value)
		if err != nil {
			return Rule{}, err
		}
		rule.Domain = domain
		rule.Value = domain
	case RuleIP:
		addr, err := netip.ParseAddr(rule.Value)
		if err != nil {
			return Rule{}, fmt.Errorf("invalid IP rule")
		}
		addr = addr.Unmap()
		rule.Network = netip.PrefixFrom(addr, addr.BitLen())
		rule.Value = addr.String()
	case RuleCIDR:
		prefix, err := netip.ParsePrefix(rule.Value)
		if err != nil {
			return Rule{}, fmt.Errorf("invalid CIDR rule")
		}
		rule.Network = prefix.Masked()
		rule.Value = rule.Network.String()
	case RuleURLPrefix:
		target, err := parseURL(rule.Value)
		if err != nil {
			return Rule{}, err
		}
		u, _ := url.Parse(target.Value)
		rule.Domain = target.Host
		rule.Scheme = u.Scheme
		rule.Port = target.Port
		rule.Path = target.Path
		rule.Value = target.Value
	default:
		return Rule{}, fmt.Errorf("invalid rule type")
	}
	return rule, nil
}

func ParsePortRanges(raw string) ([]PortRange, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var ranges []PortRange
	for _, item := range strings.Split(raw, ",") {
		bounds := strings.Split(strings.TrimSpace(item), "-")
		if len(bounds) > 2 {
			return nil, fmt.Errorf("invalid port range")
		}
		from, err := strconv.Atoi(bounds[0])
		if err != nil || from < 1 || from > 65535 {
			return nil, fmt.Errorf("invalid port range")
		}
		to := from
		if len(bounds) == 2 {
			to, err = strconv.Atoi(bounds[1])
			if err != nil || to < from || to > 65535 {
				return nil, fmt.Errorf("invalid port range")
			}
		}
		ranges = append(ranges, PortRange{From: from, To: to})
	}
	return ranges, nil
}
