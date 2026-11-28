package worker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/qk-vuln/qk-vuln/internal/config"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/pkg/engine"
	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type runningTask struct {
	attempt int32
	cancel  context.CancelFunc
}

type Agent struct {
	config   *config.WorkerConfig
	client   workerv1.WorkerGatewayClient
	logger   *zap.Logger
	adapters map[string]engine.Adapter
	versions map[string]string
	running  map[int64]runningTask
	mutex    sync.Mutex
}

func NewAgent(cfg *config.WorkerConfig, logger *zap.Logger) (*Agent, error) {
	caPEM, err := os.ReadFile(cfg.CACert)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid worker CA")
	}
	certificate, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	connection, err := grpc.NewClient(cfg.GatewayAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
	})))
	if err != nil {
		return nil, err
	}
	adapters := make(map[string]engine.Adapter)
	for code, path := range cfg.Engines {
		switch code {
		case "naabu":
			adapters[code] = engine.Naabu{Path: path}
		case "nmap":
			adapters[code] = engine.Nmap{Path: path}
		case "subfinder":
			adapters[code] = engine.Subfinder{Path: path}
		case "dnsx":
			adapters[code] = engine.DNSx{Path: path, Resolver: cfg.DNSResolvers}
		case "httpx":
			adapters[code] = engine.HTTPX{Path: path}
		case "tlsx":
			adapters[code] = engine.TLSX{Path: path}
		case "nuclei":
			adapters[code] = engine.Nuclei{Path: path, TemplateDir: cfg.NucleiTemplateDir, PublicKeyFile: cfg.NucleiPublicKey}
		}
	}
	return &Agent{config: cfg, client: workerv1.NewWorkerGatewayClient(connection), logger: logger,
		adapters: adapters, versions: make(map[string]string), running: make(map[int64]runningTask)}, nil
}

func (agent *Agent) Run(ctx context.Context) error {
	for code, adapter := range agent.adapters {
		version, err := adapter.Version(ctx)
		if err != nil {
			return fmt.Errorf("detect %s version: %w", code, err)
		}
		agent.versions[code] = version
	}
	hostname, _ := os.Hostname()
	for {
		_, err := agent.client.Register(ctx, &workerv1.RegisterRequest{NodeCode: agent.config.NodeCode, Name: agent.config.NodeName,
			Zone: agent.config.Zone, Hostname: hostname, AgentVersion: "0.1.0", Engines: agent.versions, MaxConcurrency: int32(agent.config.MaxConcurrency)})
		if err == nil {
			break
		}
		agent.logger.Warn("worker registration failed", zap.Error(err))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	agent.logger.Info("worker registered", zap.String("node", agent.config.NodeCode), zap.Int("engines", len(agent.adapters)))
	go agent.heartbeatLoop(ctx)
	for ctx.Err() == nil {
		if agent.runningCount() >= agent.config.MaxConcurrency {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		engines := make([]string, 0, len(agent.adapters))
		for code := range agent.adapters {
			engines = append(engines, code)
		}
		response, err := agent.client.PullTask(ctx, &workerv1.PullTaskRequest{NodeCode: agent.config.NodeCode, Zone: agent.config.Zone, Engines: engines})
		if err != nil {
			agent.logger.Warn("pull task failed", zap.Error(err))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(3 * time.Second):
			}
			continue
		}
		if !response.HasTask {
			continue
		}
		spec := response.Task
		taskContext, cancel := context.WithCancel(ctx)
		agent.mutex.Lock()
		agent.running[spec.SubtaskId] = runningTask{attempt: spec.Attempt, cancel: cancel}
		agent.mutex.Unlock()
		go func() {
			defer cancel()
			defer agent.removeRunning(spec.SubtaskId)
			agent.executeTask(taskContext, spec)
		}()
	}
	return nil
}

func (agent *Agent) executeTask(ctx context.Context, spec *workerv1.SubtaskSpec) {
	defer os.RemoveAll(filepath.Join(agent.config.WorkDir, strconv.FormatInt(spec.SubtaskId, 10)+"-"+strconv.Itoa(int(spec.Attempt))))
	logger := agent.logger.With(zap.Int64("subtask_id", spec.SubtaskId), zap.Int32("attempt", spec.Attempt), zap.String("engine", spec.Engine))
	completeError := func(errorType string, err error) {
		logger.Error("engine task failed", zap.String("error_type", errorType), zap.Error(err))
		reportContext, reportCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer reportCancel()
		_, reportErr := agent.client.CompleteTask(reportContext, &workerv1.CompleteRequest{NodeCode: agent.config.NodeCode,
			SubtaskId: spec.SubtaskId, Attempt: spec.Attempt, ErrorType: errorType, ErrorMessage: truncate(err.Error(), 2000)})
		if reportErr != nil {
			logger.Error("report task failure", zap.Error(reportErr))
		}
	}
	if err := agent.checkScope(spec); err != nil {
		completeError("SCOPE_VIOLATION", err)
		return
	}
	adapter := agent.adapters[spec.Engine]
	if adapter == nil {
		completeError("INVALID_SPEC", fmt.Errorf("unsupported engine %s", spec.Engine))
		return
	}
	agent.client.ReportProgress(ctx, &workerv1.ProgressRequest{NodeCode: agent.config.NodeCode, SubtaskId: spec.SubtaskId, Attempt: spec.Attempt, Progress: 5, Message: "engine started"})
	result, err := execute(ctx, spec, adapter, agent.config.WorkDir)
	if err != nil {
		errorType := "ENGINE_ERROR"
		if ctx.Err() == context.DeadlineExceeded {
			errorType = "TIMEOUT"
		} else if ctx.Err() == context.Canceled {
			errorType = "CANCELLED"
		}
		completeError(errorType, err)
		return
	}
	agent.client.ReportProgress(ctx, &workerv1.ProgressRequest{NodeCode: agent.config.NodeCode, SubtaskId: spec.SubtaskId, Attempt: spec.Attempt, Progress: 85, Message: "uploading artifact"})
	if err := agent.uploadAndComplete(ctx, spec, result); err != nil {
		logger.Error("upload or complete task", zap.Error(err))
		return
	}
	logger.Info("subtask completed", zap.Int("records", result.Records))
}

func (agent *Agent) checkScope(spec *workerv1.SubtaskSpec) error {
	var auth scope.Authorization
	if err := json.Unmarshal(spec.ScopeSnapshot, &auth); err != nil {
		return err
	}
	for _, raw := range spec.Targets {
		target, err := scope.ParseTarget(raw)
		if err != nil {
			return err
		}
		if result := scope.Evaluate(auth, target, scope.ScanLevel(spec.ScanLevel), spec.Intrusive, time.Now()); result.Decision != scope.Allow {
			return fmt.Errorf("worker scope denied %s: %s", raw, result.Reason)
		}
	}
	return nil
}

func (agent *Agent) uploadAndComplete(ctx context.Context, spec *workerv1.SubtaskSpec, result *Result) error {
	format := strings.ToLower(strings.TrimPrefix(filepath.Ext(result.OutputPath), "."))
	upload, err := agent.client.RequestUpload(ctx, &workerv1.UploadRequest{NodeCode: agent.config.NodeCode, SubtaskId: spec.SubtaskId,
		Attempt: spec.Attempt, ArtifactType: "RAW_OUTPUT", Format: format, FileName: filepath.Base(result.OutputPath), SizeBytes: result.Size})
	if err != nil {
		return err
	}
	file, err := os.Open(result.OutputPath)
	if err != nil {
		return err
	}
	defer file.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, upload.UploadUrl, file)
	if err != nil {
		return err
	}
	request.ContentLength = result.Size
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Content-Length", strconv.FormatInt(result.Size, 10))
	if result.Size == 0 {
		request.Body = http.NoBody
	}
	client := &http.Client{Timeout: 60 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("artifact upload returned %d: %s", response.StatusCode, truncate(string(body), 500))
	}
	if readErr != nil {
		return readErr
	}
	_, err = agent.client.CompleteTask(ctx, &workerv1.CompleteRequest{NodeCode: agent.config.NodeCode, SubtaskId: spec.SubtaskId,
		Attempt: spec.Attempt, FileId: upload.FileId, ObjectKey: upload.ObjectKey, Sha256: result.SHA256, RecordCount: int32(result.Records),
		EngineVersion: agent.versions[spec.Engine]})
	return err
}

func (agent *Agent) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			agent.mutex.Lock()
			running := make([]*workerv1.RunningSubtask, 0, len(agent.running))
			for id, item := range agent.running {
				running = append(running, &workerv1.RunningSubtask{SubtaskId: id, Attempt: item.attempt, Progress: 0})
			}
			available := agent.config.MaxConcurrency - len(agent.running)
			agent.mutex.Unlock()
			response, err := agent.client.Heartbeat(ctx, &workerv1.HeartbeatRequest{NodeCode: agent.config.NodeCode, Running: running, AvailableSlots: int32(available)})
			if err != nil {
				agent.logger.Warn("heartbeat failed", zap.Error(err))
				continue
			}
			for _, id := range response.CancelSubtaskIds {
				agent.mutex.Lock()
				if item, ok := agent.running[id]; ok {
					item.cancel()
				}
				agent.mutex.Unlock()
			}
		}
	}
}

func (agent *Agent) runningCount() int {
	agent.mutex.Lock()
	defer agent.mutex.Unlock()
	return len(agent.running)
}

func (agent *Agent) removeRunning(id int64) {
	agent.mutex.Lock()
	delete(agent.running, id)
	agent.mutex.Unlock()
}

func truncate(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}
