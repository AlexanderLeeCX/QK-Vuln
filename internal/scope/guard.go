package scope

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var alwaysDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
}

var internalOnlyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

func Evaluate(auth Authorization, target Target, level ScanLevel, intrusive bool, now time.Time) Result {
	if auth.Status != "ACTIVE" {
		return DenyResult("authorization is not active")
	}
	if auth.EmergencyStopped {
		return DenyResult("authorization is emergency stopped")
	}
	if now.Before(auth.ValidFrom) || !now.Before(auth.ValidTo) {
		return DenyResult("authorization is outside its validity period")
	}
	if levelRank(level) > levelRank(auth.MaxScanLevel) || levelRank(level) == 0 {
		return DenyResult("scan level exceeds authorization")
	}
	if intrusive && !auth.AllowIntrusive {
		return DenyResult("intrusive scanning is not authorized")
	}
	if !withinTimeWindows(auth.TimeWindows, now) {
		return DenyResult("outside authorized time window")
	}
	if target.Addr.IsValid() {
		if reason := addressDenyReason(target.Addr, auth.AllowInternal); reason != "" {
			return DenyResult(reason)
		}
	}
	if target.Type == TargetCIDR {
		if reason := prefixDenyReason(target.Prefix, auth.AllowInternal); reason != "" {
			return DenyResult(reason)
		}
	}

	normalized := make([]Rule, 0, len(auth.Rules))
	for _, original := range auth.Rules {
		rule, err := NormalizeRule(original)
		if err != nil {
			return DenyResult("authorization contains an invalid rule")
		}
		normalized = append(normalized, rule)
	}
	for _, rule := range normalized {
		if rule.Effect == Exclude && ruleMatches(rule, target) {
			return Result{Decision: Deny, RuleID: rule.ID, Reason: "matched exclusion rule"}
		}
	}
	for _, rule := range normalized {
		if rule.Effect == Include && ruleMatches(rule, target) {
			return Result{Decision: Allow, RuleID: rule.ID, Reason: "matched inclusion rule"}
		}
	}
	return Result{Decision: PendingConfirm, Reason: "target is not covered by an inclusion rule"}
}

func DenyResult(reason string) Result {
	return Result{Decision: Deny, Reason: reason}
}

func levelRank(level ScanLevel) int {
	switch level {
	case Quick:
		return 1
	case Standard:
		return 2
	case Deep:
		return 3
	default:
		return 0
	}
}

func addressDenyReason(addr netip.Addr, allowInternal bool) string {
	addr = addr.Unmap()
	for _, prefix := range alwaysDeniedPrefixes {
		if prefix.Contains(addr) {
			return "target address is reserved or multicast"
		}
	}
	if !allowInternal {
		for _, prefix := range internalOnlyPrefixes {
			if prefix.Contains(addr) {
				return "private, local, documentation, or metadata address requires explicit internal authorization"
			}
		}
	}
	return ""
}

func prefixDenyReason(prefix netip.Prefix, allowInternal bool) string {
	for _, denied := range alwaysDeniedPrefixes {
		if prefix.Overlaps(denied) {
			return "target network overlaps a reserved or multicast range"
		}
	}
	if !allowInternal {
		for _, denied := range internalOnlyPrefixes {
			if prefix.Overlaps(denied) {
				return "target network overlaps a private, local, documentation, or metadata range"
			}
		}
	}
	return ""
}

func ruleMatches(rule Rule, target Target) bool {
	if target.Port != 0 && !portAllowed(rule.PortList, target.Port) {
		return false
	}
	switch rule.Type {
	case RuleDomainExact:
		return target.Addr.IsValid() == false && strings.EqualFold(rule.Domain, target.Host)
	case RuleDomainSuffix:
		return target.Addr.IsValid() == false && (target.Host == rule.Domain || strings.HasSuffix(target.Host, "."+rule.Domain))
	case RuleIP, RuleCIDR:
		if target.Type == TargetCIDR {
			if rule.Effect == Exclude {
				return target.Prefix.Overlaps(rule.Network)
			}
			if rule.Type == RuleIP {
				return false
			}
			return rule.Network.Bits() <= target.Prefix.Bits() && rule.Network.Contains(target.Prefix.Addr())
		}
		return target.Addr.IsValid() && rule.Network.Contains(target.Addr)
	case RuleURLPrefix:
		if target.Type != TargetURL || target.Host != rule.Domain || target.Port != rule.Port {
			return false
		}
		u, err := ParseTarget(target.Value)
		if err != nil || !strings.HasPrefix(u.Value, rule.Scheme+"://") {
			return false
		}
		return strings.HasPrefix(target.Path, rule.Path)
	default:
		return false
	}
}

func portAllowed(ranges []PortRange, port int) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, item := range ranges {
		if port >= item.From && port <= item.To {
			return true
		}
	}
	return false
}

func withinTimeWindows(windows []TimeWindow, now time.Time) bool {
	if len(windows) == 0 {
		return true
	}
	for _, window := range windows {
		location, err := time.LoadLocation(window.TZ)
		if err != nil {
			continue
		}
		local := now.In(location)
		start, err := minutesOfDay(window.Start)
		if err != nil {
			continue
		}
		end, err := minutesOfDay(window.End)
		if err != nil {
			continue
		}
		current := local.Hour()*60 + local.Minute()
		day := int(local.Weekday())
		if day == 0 {
			day = 7
		}
		if start == end {
			if containsDay(window.Days, day) {
				return true
			}
			continue
		}
		if start < end && current >= start && current < end && containsDay(window.Days, day) {
			return true
		}
		if start > end {
			if current >= start && containsDay(window.Days, day) {
				return true
			}
			if current < end && containsDay(window.Days, previousDay(day)) {
				return true
			}
		}
	}
	return false
}

func minutesOfDay(value string) (int, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid time")
	}
	hour, err := strconv.Atoi(parts[0])
	if err != nil || hour < 0 || hour > 23 {
		return 0, fmt.Errorf("invalid hour")
	}
	minute, err := strconv.Atoi(parts[1])
	if err != nil || minute < 0 || minute > 59 {
		return 0, fmt.Errorf("invalid minute")
	}
	return hour*60 + minute, nil
}

func containsDay(days []int, day int) bool {
	for _, candidate := range days {
		if candidate == day {
			return true
		}
	}
	return false
}

func previousDay(day int) int {
	if day == 1 {
		return 7
	}
	return day - 1
}
