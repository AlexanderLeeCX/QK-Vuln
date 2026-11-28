package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Nmap struct {
	Path string
}

func (adapter Nmap) Code() string { return "nmap" }
func (adapter Nmap) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "--version")
}

func (adapter Nmap) Prepare(spec *workerv1.SubtaskSpec, workDir, _ string) (*Command, error) {
	var params struct {
		VersionIntensity int    `json:"version_intensity"`
		HostTimeout      string `json:"host_timeout"`
	}
	if err := json.Unmarshal(spec.ParamsJson, &params); err != nil {
		return nil, err
	}
	ips := make(map[string]bool)
	ports := make(map[int]bool)
	for _, raw := range spec.Targets {
		target, err := netip.ParseAddrPort(raw)
		if err != nil || target.Port() == 0 {
			return nil, fmt.Errorf("invalid Nmap target %q", raw)
		}
		ips[target.Addr().String()] = true
		ports[int(target.Port())] = true
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("nmap requires targets")
	}
	ipList := make([]string, 0, len(ips))
	for ip := range ips {
		ipList = append(ipList, ip)
	}
	sort.Strings(ipList)
	portList := make([]int, 0, len(ports))
	for port := range ports {
		portList = append(portList, port)
	}
	sort.Ints(portList)
	portStrings := make([]string, 0, len(portList))
	for _, port := range portList {
		portStrings = append(portStrings, strconv.Itoa(port))
	}
	input := filepath.Join(workDir, "ips.txt")
	if err := os.WriteFile(input, []byte(strings.Join(ipList, "\n")+"\n"), 0600); err != nil {
		return nil, err
	}
	output := filepath.Join(workDir, "out.xml")
	intensity := params.VersionIntensity
	if intensity == 0 {
		intensity = 7
	}
	if intensity < 1 || intensity > 9 {
		return nil, fmt.Errorf("invalid Nmap version intensity")
	}
	hostTimeout := params.HostTimeout
	if hostTimeout == "" {
		hostTimeout = "10m"
	}
	args := []string{"-sV", "-Pn", "-n", "--version-intensity", strconv.Itoa(intensity), "--host-timeout", hostTimeout,
		"--max-retries", "2", "-p", strings.Join(portStrings, ","), "-oX", output, "-iL", input}
	return &Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "XML"}, nil
}
