package model

import (
	"net/netip"
	"time"
)

type PortRecord struct {
	IP                netip.Addr
	Port              int
	Protocol          string
	State             string
	ServiceName       string
	Product           string
	Version           string
	ExtraInfo         string
	CPE               []string
	ObservedAt        time.Time
	Engine            string
	ServiceConfidence *int16
	Raw               []byte
}
