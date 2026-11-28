package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type DNSx struct {
	Path     string
	Resolver string
}

func (adapter DNSx) Code() string { return "dnsx" }
func (adapter DNSx) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "-version")
}
func (adapter DNSx) Prepare(spec *workerv1.SubtaskSpec, workDir, _ string) (*Command, error) {
	if len(spec.Targets) == 0 {
		return nil, fmt.Errorf("dnsx requires domains")
	}
	input := filepath.Join(workDir, "domains.txt")
	if err := os.WriteFile(input, []byte(strings.Join(spec.Targets, "\n")+"\n"), 0600); err != nil {
		return nil, err
	}
	output := filepath.Join(workDir, "out.jsonl")
	args := []string{"-l", input, "-a", "-aaaa", "-cname", "-resp", "-json", "-o", output, "-retry", "2", "-silent"}
	if adapter.Resolver != "" {
		resolvers := filepath.Join(workDir, "resolvers.txt")
		if err := os.WriteFile(resolvers, []byte(adapter.Resolver+"\n"), 0600); err != nil {
			return nil, err
		}
		args = append(args, "-r", resolvers)
	}
	return &Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "JSONL"}, nil
}
