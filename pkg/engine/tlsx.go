package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/qk-vuln/qk-vuln/internal/scope"
	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type TLSX struct{ Path string }

func (adapter TLSX) Code() string { return "tlsx" }
func (adapter TLSX) Version(ctx context.Context) (string, error) {
	return version(ctx, adapter.Path, "-version")
}
func (adapter TLSX) Prepare(_ *workerv1.SubtaskSpec, _, _ string) (*Command, error) {
	return nil, fmt.Errorf("tlsx requires authorized DNS resolution")
}

func (adapter TLSX) PrepareResolved(ctx context.Context, spec *workerv1.SubtaskSpec, workDir string, resolve ResolveFunc) ([]Command, error) {
	if len(spec.Targets) == 0 {
		return nil, fmt.Errorf("tlsx requires targets")
	}
	commands := make([]Command, 0, len(spec.Targets))
	for index, raw := range spec.Targets {
		target, err := scope.ParseTarget(raw)
		if err != nil || (target.Type != scope.TargetHostPort && target.Type != scope.TargetURL) {
			return nil, fmt.Errorf("invalid tlsx target %q", raw)
		}
		addresses, err := resolve(ctx, target.Host, target.Port)
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("tlsx target resolution denied: %w", err)
		}
		input := filepath.Join(workDir, "target-"+strconv.Itoa(index)+".txt")
		address := net.JoinHostPort(addresses[0].String(), strconv.Itoa(target.Port))
		if err := os.WriteFile(input, []byte(address+"\n"), 0600); err != nil {
			return nil, err
		}
		output := filepath.Join(workDir, "out-"+strconv.Itoa(index)+".jsonl")
		args := []string{"-l", input, "-json", "-o", output, "-tv", "-cipher", "-hash", "sha256", "-cert", "-duc", "-silent"}
		if !target.Addr.IsValid() {
			args = append(args, "-sni", target.Host)
		}
		commands = append(commands, Command{Path: adapter.Path, Args: args, OutputFile: output, Format: "JSONL"})
	}
	return commands, nil
}
