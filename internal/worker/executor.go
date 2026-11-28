package worker

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/qk-vuln/qk-vuln/pkg/engine"
	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Result struct {
	OutputPath string
	SHA256     string
	Records    int
	Size       int64
}

func execute(ctx context.Context, spec *workerv1.SubtaskSpec, adapter engine.Adapter, baseDir string) (*Result, error) {
	workDir := filepath.Join(baseDir, strconv.FormatInt(spec.SubtaskId, 10)+"-"+strconv.Itoa(int(spec.Attempt)))
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return nil, err
	}
	var commands []engine.Command
	if resolvedAdapter, ok := adapter.(engine.ResolvedAdapter); ok {
		guard, err := newEgressGuard(spec)
		if err != nil {
			return nil, err
		}
		commands, err = resolvedAdapter.PrepareResolved(ctx, spec, workDir, guard.authorizedAddresses)
		if err != nil {
			return nil, err
		}
	} else {
		proxyURL := ""
		if spec.Engine == "httpx" || spec.Engine == "nuclei" {
			var shutdown func()
			var err error
			proxyURL, shutdown, err = startEgressProxy(ctx, spec)
			if err != nil {
				return nil, err
			}
			defer shutdown()
		}
		command, err := adapter.Prepare(spec, workDir, proxyURL)
		if err != nil {
			return nil, err
		}
		commands = []engine.Command{*command}
	}
	if len(commands) == 0 {
		return nil, fmt.Errorf("engine produced no commands")
	}
	timeout := time.Duration(spec.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	outputPaths := make([]string, 0, len(commands))
	for index, command := range commands {
		if !filepath.IsAbs(command.Path) {
			return nil, fmt.Errorf("engine path must be absolute")
		}
		if err := runCommand(ctx, command, workDir, index); err != nil {
			return nil, err
		}
		outputPaths = append(outputPaths, command.OutputFile)
	}
	outputPath := outputPaths[0]
	if len(outputPaths) > 1 {
		outputPath = filepath.Join(workDir, "out.jsonl")
		if err := combineOutputs(outputPath, outputPaths); err != nil {
			return nil, err
		}
	}
	return inspectResult(outputPath, commands[0].Format)
}

func runCommand(ctx context.Context, command engine.Command, workDir string, index int) error {
	process := exec.Command(command.Path, command.Args...)
	process.Dir = workDir
	process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, err := os.OpenFile(filepath.Join(workDir, "stderr-"+strconv.Itoa(index)+".log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer stderr.Close()
	process.Stdout = stderr
	process.Stderr = stderr
	if err := process.Start(); err != nil {
		return err
	}
	wait := make(chan error, 1)
	go func() { wait <- process.Wait() }()
	select {
	case err = <-wait:
	case <-ctx.Done():
		_ = syscall.Kill(-process.Process.Pid, syscall.SIGTERM)
		select {
		case <-wait:
		case <-time.After(10 * time.Second):
			_ = syscall.Kill(-process.Process.Pid, syscall.SIGKILL)
			<-wait
		}
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("engine exited: %w", err)
	}
	if _, err := os.Stat(command.OutputFile); os.IsNotExist(err) {
		return os.WriteFile(command.OutputFile, nil, 0600)
	}
	return nil
}

func combineOutputs(output string, inputs []string) error {
	file, err := os.OpenFile(output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	for _, input := range inputs {
		source, err := os.Open(input)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(file, source)
		source.Close()
		if copyErr != nil {
			return copyErr
		}
		if _, err := file.Write([]byte("\n")); err != nil {
			return err
		}
	}
	return nil
}

func inspectResult(outputPath, format string) (*Result, error) {
	file, err := os.Open(outputPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	hash := sha256.New()
	records := 0
	reader := io.TeeReader(file, hash)
	if format == "JSONL" {
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for scanner.Scan() {
			if len(scanner.Bytes()) > 0 {
				records++
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	} else if _, err := io.Copy(io.Discard, reader); err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	return &Result{OutputPath: outputPath, SHA256: hex.EncodeToString(hash.Sum(nil)), Records: records, Size: info.Size()}, nil
}
