package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Subfinder struct{ Path string }

func (adapter Subfinder) Code() string { return "subfinder" }
func (adapter Subfinder) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "-version")
}
func (adapter Subfinder) Prepare(spec *workerv1.SubtaskSpec, workDir, _ string) (*Command, error) {
	if len(spec.Targets) == 0 {
		return nil, fmt.Errorf("subfinder requires root domains")
	}
	input := filepath.Join(workDir, "roots.txt")
	if err := os.WriteFile(input, []byte(strings.Join(spec.Targets, "\n")+"\n"), 0600); err != nil {
		return nil, err
	}
	output := filepath.Join(workDir, "out.jsonl")
	args := []string{"-dL", input, "-all", "-json", "-o", output, "-silent", "-max-time", "1"}
	return &Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "JSONL"}, nil
}
