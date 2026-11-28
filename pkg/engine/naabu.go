package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Naabu struct {
	Path string
}

func (adapter Naabu) Code() string { return "naabu" }
func (adapter Naabu) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "-version")
}

func (adapter Naabu) Prepare(spec *workerv1.SubtaskSpec, workDir, _ string) (*Command, error) {
	if len(spec.Targets) == 0 {
		return nil, fmt.Errorf("naabu requires targets")
	}
	var params struct {
		Ports    string `json:"ports"`
		ScanType string `json:"scan_type"`
		Rate     int    `json:"rate"`
	}
	if err := json.Unmarshal(spec.ParamsJson, &params); err != nil {
		return nil, err
	}
	targets := filepath.Join(workDir, "targets.txt")
	if err := os.WriteFile(targets, []byte(strings.Join(spec.Targets, "\n")+"\n"), 0600); err != nil {
		return nil, err
	}
	output := filepath.Join(workDir, "out.jsonl")
	args := []string{"-list", targets, "-json", "-o", output, "-silent", "-Pn", "-retries", "2"}
	switch params.Ports {
	case "", "top-1000":
		args = append(args, "-top-ports", "1000")
	case "top-100":
		args = append(args, "-top-ports", "100")
	case "full":
		args = append(args, "-p", "-")
	default:
		if len(params.Ports) > 256 || strings.ContainsAny(params.Ports, ";&|") {
			return nil, fmt.Errorf("invalid naabu port configuration")
		}
		args = append(args, "-p", params.Ports)
	}
	scanType := "s"
	if strings.EqualFold(params.ScanType, "CONNECT") {
		scanType = "c"
	}
	args = append(args, "-scan-type", scanType)
	if params.Rate <= 0 {
		params.Rate = 1000
	}
	args = append(args, "-rate", strconv.Itoa(params.Rate))
	return &Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "JSONL"}, nil
}
