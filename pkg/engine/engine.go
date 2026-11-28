package engine

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Command struct {
	Path       string
	Args       []string
	OutputFile string
	Format     string
}

type Adapter interface {
	Code() string
	Version(ctx context.Context) (string, error)
	Prepare(spec *workerv1.SubtaskSpec, workDir, proxyURL string) (*Command, error)
}

type ResolveFunc func(ctx context.Context, host string, port int) ([]netip.Addr, error)

type ResolvedAdapter interface {
	PrepareResolved(ctx context.Context, spec *workerv1.SubtaskSpec, workDir string, resolve ResolveFunc) ([]Command, error)
}

func version(ctx context.Context, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(strings.Split(string(output), "\n")[0])
	if len(line) > 128 {
		line = line[:128]
	}
	return line, nil
}
