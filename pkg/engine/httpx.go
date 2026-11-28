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

type HTTPX struct{ Path string }

func (adapter HTTPX) Code() string { return "httpx" }
func (adapter HTTPX) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "-version")
}
func (adapter HTTPX) Prepare(spec *workerv1.SubtaskSpec, workDir, proxyURL string) (*Command, error) {
	if len(spec.Targets) == 0 || proxyURL == "" {
		return nil, fmt.Errorf("httpx requires targets and a controlled egress proxy")
	}
	var params struct {
		RateLimit       int  `json:"rate_limit"`
		FollowRedirects bool `json:"follow_redirects"`
	}
	if err := json.Unmarshal(spec.ParamsJson, &params); err != nil {
		return nil, err
	}
	if params.RateLimit <= 0 {
		params.RateLimit = 50
	}
	input := filepath.Join(workDir, "targets.txt")
	if err := os.WriteFile(input, []byte(strings.Join(spec.Targets, "\n")+"\n"), 0600); err != nil {
		return nil, err
	}
	output := filepath.Join(workDir, "out.jsonl")
	args := []string{"-l", input, "-json", "-o", output, "-sc", "-title", "-server", "-td", "-ip", "-cdn", "-cname",
		"-tls-grab", "-favicon", "-hash", "sha256", "-rl", strconv.Itoa(params.RateLimit), "-t", "50", "-timeout", "10",
		"-http-proxy", proxyURL, "-silent"}
	if params.FollowRedirects {
		args = append(args, "-follow-redirects")
	}
	return &Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "JSONL"}, nil
}
