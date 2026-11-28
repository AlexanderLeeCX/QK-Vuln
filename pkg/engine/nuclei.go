package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Nuclei struct {
	Path          string
	TemplateDir   string
	PublicKeyFile string
}

func (adapter Nuclei) Code() string { return "nuclei" }
func (adapter Nuclei) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "-version")
}

func (adapter Nuclei) Prepare(spec *workerv1.SubtaskSpec, workDir, proxyURL string) (*Command, error) {
	if len(spec.Targets) == 0 || proxyURL == "" {
		return nil, fmt.Errorf("nuclei requires targets and a controlled egress proxy")
	}
	if err := adapter.verifyTemplates(); err != nil {
		return nil, err
	}
	var params struct {
		Severity    []string `json:"severity"`
		Tags        []string `json:"tags"`
		ExcludeTags []string `json:"exclude_tags"`
		RateLimit   int      `json:"rate_limit"`
		Concurrency int      `json:"concurrency"`
	}
	if err := json.Unmarshal(spec.ParamsJson, &params); err != nil {
		return nil, err
	}
	if params.RateLimit <= 0 {
		params.RateLimit = 50
	}
	if params.Concurrency <= 0 {
		params.Concurrency = 25
	}
	input := filepath.Join(workDir, "targets.txt")
	if err := os.WriteFile(input, []byte(strings.Join(spec.Targets, "\n")+"\n"), 0600); err != nil {
		return nil, err
	}
	output := filepath.Join(workDir, "out.jsonl")
	args := []string{"-l", input, "-t", adapter.TemplateDir, "-jsonl", "-o", output, "-rl", strconv.Itoa(params.RateLimit),
		"-c", strconv.Itoa(params.Concurrency), "-timeout", "10", "-retries", "1", "-no-interactsh", "-duc", "-proxy", proxyURL,
		"-irr", "-silent", "-no-color"}
	if len(params.Severity) > 0 {
		args = append(args, "-severity", strings.Join(params.Severity, ","))
	}
	if len(params.Tags) > 0 {
		args = append(args, "-tags", strings.Join(params.Tags, ","))
	}
	excludeTags := params.ExcludeTags
	if len(excludeTags) == 0 {
		excludeTags = []string{"dos", "intrusive", "fuzz", "bruteforce"}
	}
	args = append(args, "-etags", strings.Join(excludeTags, ","))
	return &Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "JSONL"}, nil
}

func (adapter Nuclei) verifyTemplates() error {
	keyData, err := os.ReadFile(adapter.PublicKeyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return fmt.Errorf("invalid Nuclei template public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("template key is not Ed25519")
	}
	templates, err := filepath.Glob(filepath.Join(adapter.TemplateDir, "*.yaml"))
	if err != nil {
		return err
	}
	if len(templates) == 0 {
		return fmt.Errorf("no approved Nuclei templates")
	}
	for _, path := range templates {
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		signature, err := os.ReadFile(path + ".sig")
		if err != nil {
			return fmt.Errorf("unsigned template %s: %w", path, err)
		}
		if !ed25519.Verify(publicKey, content, signature) {
			return fmt.Errorf("template signature verification failed: %s", path)
		}
		lower := strings.ToLower(string(content))
		if strings.Contains(lower, "\ncode:") || strings.Contains(lower, "\nheadless:") {
			return fmt.Errorf("code or headless template is forbidden: %s", path)
		}
	}
	return nil
}
