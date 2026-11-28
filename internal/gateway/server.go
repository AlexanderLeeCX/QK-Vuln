package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/storage"
	"github.com/qk-vuln/qk-vuln/internal/store"
	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type Gateway struct {
	workerv1.UnimplementedWorkerGatewayServer
	db      *gorm.DB
	redis   *redis.Client
	storage *storage.Store
	logger  *zap.Logger
	caCert  string
	cert    string
	key     string
}

func New(db *gorm.DB, redisClient *redis.Client, objectStore *storage.Store, logger *zap.Logger, caCert, cert, key string) *Gateway {
	return &Gateway{db: db, redis: redisClient, storage: objectStore, logger: logger, caCert: caCert, cert: cert, key: key}
}

func (gateway *Gateway) ListenAndServe(ctx context.Context, address string) error {
	certificate, err := tls.LoadX509KeyPair(gateway.cert, gateway.key)
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(gateway.caCert)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("invalid gateway CA certificate")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{certificate}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
	})))
	workerv1.RegisterWorkerGatewayServer(server, gateway)
	go func() {
		<-ctx.Done()
		server.GracefulStop()
	}()
	gateway.logger.Info("Worker Gateway listening", zap.String("addr", address))
	return server.Serve(listener)
}

func (gateway *Gateway) Register(ctx context.Context, request *workerv1.RegisterRequest) (*workerv1.RegisterResponse, error) {
	certificate, err := gateway.authorize(ctx, request.NodeCode)
	if err != nil {
		return nil, err
	}
	if request.MaxConcurrency < 1 || request.MaxConcurrency > 100 || request.Zone == "" || len(request.Engines) == 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid worker registration")
	}
	capabilities, _ := json.Marshal(map[string]any{"engines": request.Engines})
	fingerprint := sha256.Sum256(certificate.Raw)
	now := time.Now()
	worker := store.WorkerNode{
		NodeCode: request.NodeCode, Name: request.Name, Zone: request.Zone, Hostname: request.Hostname,
		AgentVersion: request.AgentVersion, Capabilities: store.JSONB(capabilities), Labels: store.JSONB("{}"),
		MaxConcurrency: int(request.MaxConcurrency), Status: "ONLINE", CertFingerprint: hex.EncodeToString(fingerprint[:]),
		CertExpiresAt: &certificate.NotAfter, LastHeartbeatAt: &now, ResourceStats: store.JSONB("{}"),
	}
	if err := gateway.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "node_code"}},
		DoUpdates: clause.AssignmentColumns([]string{"name", "zone", "hostname", "agent_version", "capabilities", "max_concurrency", "status", "cert_fingerprint", "cert_expires_at", "last_heartbeat_at", "updated_at"}),
	}).Create(&worker).Error; err != nil {
		return nil, status.Error(codes.Internal, "failed to register worker")
	}
	return &workerv1.RegisterResponse{WorkerId: worker.ID}, nil
}

func (gateway *Gateway) Heartbeat(ctx context.Context, request *workerv1.HeartbeatRequest) (*workerv1.HeartbeatResponse, error) {
	worker, err := gateway.worker(ctx, request.NodeCode)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := gateway.db.Model(&store.WorkerNode{}).Where("id = ?", worker.ID).Updates(map[string]any{
		"status": "ONLINE", "last_heartbeat_at": now, "running_count": len(request.Running),
	}).Error; err != nil {
		return nil, status.Error(codes.Internal, "heartbeat failed")
	}
	response := &workerv1.HeartbeatResponse{Drain: worker.Status == "DRAINING" || worker.Status == "DISABLED"}
	for _, running := range request.Running {
		var subtask store.ScanSubtask
		if err := gateway.db.First(&subtask, running.SubtaskId).Error; err != nil {
			continue
		}
		if subtask.Status == "CANCELLED" {
			response.CancelSubtaskIds = append(response.CancelSubtaskIds, running.SubtaskId)
			continue
		}
		if subtask.WorkerID == nil || *subtask.WorkerID != worker.ID || subtask.Attempt != int16(running.Attempt) || subtask.Status != "RUNNING" {
			response.CancelSubtaskIds = append(response.CancelSubtaskIds, running.SubtaskId)
			continue
		}
		gateway.db.Model(&store.ScanSubtask{}).Where("id = ? AND attempt = ? AND status = 'RUNNING'", running.SubtaskId, running.Attempt).Updates(map[string]any{
			"lease_expires_at": now.Add(90 * time.Second), "last_heartbeat_at": now,
		})
	}
	return response, nil
}

func (gateway *Gateway) PullTask(ctx context.Context, request *workerv1.PullTaskRequest) (*workerv1.PullTaskResponse, error) {
	worker, err := gateway.worker(ctx, request.NodeCode)
	if err != nil {
		return nil, err
	}
	if worker.Status != "ONLINE" || worker.RunningCount >= worker.MaxConcurrency || request.Zone != worker.Zone || len(request.Engines) == 0 {
		return &workerv1.PullTaskResponse{HasTask: false}, nil
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		for _, priority := range []string{"high", "normal", "low"} {
			for _, engine := range request.Engines {
				stream := fmt.Sprintf("qk:dispatch:%s:%s:%s", request.Zone, engine, priority)
				if err := gateway.redis.XGroupCreateMkStream(ctx, stream, "qk-workers", "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
					return nil, status.Error(codes.Unavailable, "queue unavailable")
				}
				result, err := gateway.redis.XReadGroup(ctx, &redis.XReadGroupArgs{
					Group: "qk-workers", Consumer: request.NodeCode, Streams: []string{stream, ">"}, Count: 1, Block: time.Second,
				}).Result()
				if err != nil {
					if err == redis.Nil {
						continue
					}
					return nil, status.Error(codes.Unavailable, "queue read failed")
				}
				for _, streamResult := range result {
					for _, message := range streamResult.Messages {
						id, err := messageSubtaskID(message.Values)
						if err != nil {
							gateway.redis.XAck(ctx, stream, "qk-workers", message.ID)
							continue
						}
						spec, claimErr := gateway.claim(id, worker)
						gateway.redis.XAck(ctx, stream, "qk-workers", message.ID)
						if claimErr != nil {
							gateway.logger.Warn("failed to claim subtask", zap.Int64("subtask_id", id), zap.Error(claimErr))
							continue
						}
						if spec != nil {
							return &workerv1.PullTaskResponse{HasTask: true, Task: spec}, nil
						}
					}
				}
			}
		}
	}
	return &workerv1.PullTaskResponse{HasTask: false}, nil
}

func (gateway *Gateway) ReportProgress(ctx context.Context, request *workerv1.ProgressRequest) (*workerv1.Ack, error) {
	worker, err := gateway.worker(ctx, request.NodeCode)
	if err != nil {
		return nil, err
	}
	if request.Progress < 0 || request.Progress > 100 {
		return nil, status.Error(codes.InvalidArgument, "invalid progress")
	}
	result := gateway.db.Model(&store.ScanSubtask{}).Where("id = ? AND worker_id = ? AND attempt = ? AND status = 'RUNNING'", request.SubtaskId, worker.ID, request.Attempt).Updates(map[string]any{
		"progress": request.Progress, "last_heartbeat_at": time.Now(),
	})
	if result.Error != nil || result.RowsAffected != 1 {
		return nil, status.Error(codes.FailedPrecondition, "stale subtask lease")
	}
	return &workerv1.Ack{Accepted: true}, nil
}

func (gateway *Gateway) RequestUpload(ctx context.Context, request *workerv1.UploadRequest) (*workerv1.UploadResponse, error) {
	worker, subtask, err := gateway.execution(ctx, request.NodeCode, request.SubtaskId, request.Attempt)
	if err != nil {
		return nil, err
	}
	if request.SizeBytes < 0 || request.SizeBytes > 100<<20 || request.ArtifactType != "RAW_OUTPUT" {
		return nil, status.Error(codes.InvalidArgument, "invalid artifact")
	}
	extension := strings.ToLower(request.Format)
	if extension != "jsonl" && extension != "xml" {
		return nil, status.Error(codes.InvalidArgument, "unsupported artifact format")
	}
	key := fmt.Sprintf("raw/%s/%d/%d/%d/%s.%s", time.Now().Format("2006/01"), subtask.TaskID, subtask.ID, subtask.Attempt, subtask.EngineCode, extension)
	file := store.FileObject{Bucket: gateway.storage.Bucket(), ObjectKey: key, FileName: filepath.Base(request.FileName), ContentType: "application/octet-stream", SizeBytes: request.SizeBytes, Category: "RAW_OUTPUT"}
	if err := gateway.db.Create(&file).Error; err != nil {
		return nil, status.Error(codes.Internal, "failed to register artifact")
	}
	uploadURL, err := gateway.storage.UploadURL(ctx, key)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "object storage unavailable")
	}
	_ = worker
	return &workerv1.UploadResponse{UploadUrl: uploadURL, ObjectKey: key, FileId: file.ID}, nil
}

func (gateway *Gateway) CompleteTask(ctx context.Context, request *workerv1.CompleteRequest) (*workerv1.Ack, error) {
	worker, subtask, err := gateway.execution(ctx, request.NodeCode, request.SubtaskId, request.Attempt)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if request.ErrorType != "" {
		state := "FAILED"
		if request.ErrorType == "TIMEOUT" {
			state = "TIMEOUT"
		} else if request.ErrorType == "CANCELLED" {
			state = "CANCELLED"
		}
		updates := map[string]any{
			"status": state, "error_type": request.ErrorType, "error_message": request.ErrorMessage, "finished_at": now,
			"worker_id": nil, "lease_expires_at": nil,
		}
		retryable := request.ErrorType == "ENGINE_ERROR" || request.ErrorType == "TIMEOUT" || request.ErrorType == "UPLOAD_FAILED"
		if retryable && subtask.Attempt < subtask.MaxAttempts {
			delay := 30 * time.Second * time.Duration(1<<min(int(subtask.Attempt)-1, 5))
			updates["status"] = "PENDING"
			updates["next_retry_at"] = now.Add(delay)
			updates["finished_at"] = nil
		}
		if err := gateway.db.Model(&store.ScanSubtask{}).Where("id = ? AND worker_id = ? AND attempt = ? AND status = 'RUNNING'", subtask.ID, worker.ID, subtask.Attempt).Updates(updates).Error; err != nil {
			return nil, status.Error(codes.Internal, "failed to complete subtask")
		}
		return &workerv1.Ack{Accepted: true}, nil
	}
	var file store.FileObject
	if err := gateway.db.First(&file, request.FileId).Error; err != nil || file.ObjectKey != request.ObjectKey {
		return nil, status.Error(codes.InvalidArgument, "artifact reference is invalid")
	}
	size, err := gateway.storage.Stat(ctx, file.ObjectKey)
	if err != nil || size > 100<<20 {
		return nil, status.Error(codes.InvalidArgument, "artifact is missing or too large")
	}
	object, err := gateway.storage.Download(ctx, file.ObjectKey)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "artifact download failed")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, object); err != nil {
		object.Close()
		return nil, status.Error(codes.InvalidArgument, "artifact read failed")
	}
	object.Close()
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), request.Sha256) {
		return nil, status.Error(codes.DataLoss, "artifact checksum mismatch")
	}
	if _, err := hex.DecodeString(request.Sha256); err != nil || len(request.Sha256) != 64 {
		return nil, status.Error(codes.InvalidArgument, "invalid checksum")
	}
	var artifact store.ScanArtifact
	err = gateway.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.FileObject{}).Where("id = ?", file.ID).Updates(map[string]any{"sha256": strings.ToLower(request.Sha256), "size_bytes": size}).Error; err != nil {
			return err
		}
		artifact = store.ScanArtifact{SubtaskID: subtask.ID, Attempt: subtask.Attempt, ArtifactType: "RAW_OUTPUT", Format: strings.ToUpper(filepath.Ext(file.ObjectKey)[1:]), FileID: file.ID, Engine: subtask.EngineCode, EngineVersion: request.EngineVersion, RecordCount: int(request.RecordCount), ParseStatus: "PENDING"}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&artifact).Error; err != nil {
			return err
		}
		if artifact.ID == 0 {
			if err := tx.Where("subtask_id = ? AND attempt = ? AND artifact_type = 'RAW_OUTPUT'", subtask.ID, subtask.Attempt).First(&artifact).Error; err != nil {
				return err
			}
		}
		result := tx.Model(&store.ScanSubtask{}).Where("id = ? AND worker_id = ? AND attempt = ? AND status = 'RUNNING'", subtask.ID, worker.ID, subtask.Attempt).Updates(map[string]any{
			"status": "SUCCEEDED", "result_status": "PENDING", "engine_version": request.EngineVersion, "exit_code": request.ExitCode,
			"progress": 100, "finished_at": now,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return fmt.Errorf("stale completion")
		}
		return nil
	})
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "subtask completion rejected")
	}
	return &workerv1.Ack{Accepted: true}, nil
}

func (gateway *Gateway) claim(id int64, worker *store.WorkerNode) (*workerv1.SubtaskSpec, error) {
	var spec *workerv1.SubtaskSpec
	err := gateway.db.Transaction(func(tx *gorm.DB) error {
		var subtask store.ScanSubtask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Preload("Targets").First(&subtask, id).Error; err != nil {
			return err
		}
		if subtask.Status != "QUEUED" {
			return nil
		}
		var task store.ScanTask
		if err := tx.First(&task, subtask.TaskID).Error; err != nil {
			return err
		}
		if task.Status != "RUNNING" {
			return nil
		}
		authModel, err := authorization.NewService(tx).Get(task.AuthorizationID)
		if err != nil {
			return err
		}
		auth, err := authorization.ToScope(authModel)
		if err != nil {
			return err
		}
		var policy struct {
			Level       string `json:"level"`
			IsIntrusive bool   `json:"is_intrusive"`
		}
		if err := json.Unmarshal(task.PolicySnapshot, &policy); err != nil {
			return err
		}
		targets := make([]string, 0, len(subtask.Targets))
		for _, model := range subtask.Targets {
			target, err := scope.ParseTarget(model.TargetValue)
			if err != nil {
				return err
			}
			if result := scope.Evaluate(auth, target, scope.ScanLevel(policy.Level), policy.IsIntrusive, time.Now()); result.Decision != scope.Allow {
				now := time.Now()
				if err := tx.Model(&store.ScanSubtask{}).Where("id = ? AND status = 'QUEUED'", subtask.ID).Updates(map[string]any{
					"status": "FAILED", "error_type": "SCOPE_VIOLATION", "error_message": "target failed gateway scope check", "finished_at": now,
				}).Error; err != nil {
					return err
				}
				return tx.Create(&store.ScanLog{LoggedAt: now, TaskID: task.ID, SubtaskID: &subtask.ID, Level: "ERROR", Source: "SCOPE",
					Message: "subtask blocked by gateway scope check", Context: store.JSONB("{}")}).Error
			}
			targets = append(targets, model.TargetValue)
		}
		now := time.Now()
		result := tx.Model(&store.ScanSubtask{}).Where("id = ? AND status = 'QUEUED'", subtask.ID).Updates(map[string]any{
			"status": "RUNNING", "worker_id": worker.ID, "attempt": subtask.Attempt + 1, "lease_expires_at": now.Add(90 * time.Second),
			"last_heartbeat_at": now, "started_at": now, "progress": 0,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return nil
		}
		snapshot, _ := json.Marshal(auth)
		spec = &workerv1.SubtaskSpec{
			TaskId: task.ID, SubtaskId: subtask.ID, Attempt: int32(subtask.Attempt + 1), Engine: subtask.EngineCode, Stage: subtask.Stage,
			ParamsJson: subtask.Params, Targets: targets, ScopeSnapshot: snapshot, ScanLevel: policy.Level, Intrusive: policy.IsIntrusive,
			TimeoutSeconds: int32(subtask.TimeoutSeconds),
		}
		return nil
	})
	return spec, err
}

func (gateway *Gateway) worker(ctx context.Context, nodeCode string) (*store.WorkerNode, error) {
	if _, err := gateway.authorize(ctx, nodeCode); err != nil {
		return nil, err
	}
	var worker store.WorkerNode
	if err := gateway.db.Where("node_code = ?", nodeCode).First(&worker).Error; err != nil {
		return nil, status.Error(codes.Unauthenticated, "worker is not registered")
	}
	return &worker, nil
}

func (gateway *Gateway) execution(ctx context.Context, nodeCode string, subtaskID int64, attempt int32) (*store.WorkerNode, *store.ScanSubtask, error) {
	worker, err := gateway.worker(ctx, nodeCode)
	if err != nil {
		return nil, nil, err
	}
	var subtask store.ScanSubtask
	if err := gateway.db.First(&subtask, subtaskID).Error; err != nil {
		return nil, nil, status.Error(codes.NotFound, "subtask not found")
	}
	if subtask.WorkerID == nil || *subtask.WorkerID != worker.ID || subtask.Attempt != int16(attempt) || subtask.Status != "RUNNING" {
		return nil, nil, status.Error(codes.FailedPrecondition, "subtask lease does not belong to worker")
	}
	return worker, &subtask, nil
}

func (gateway *Gateway) authorize(ctx context.Context, nodeCode string) (*x509.Certificate, error) {
	connection, ok := peer.FromContext(ctx)
	if !ok || connection.AuthInfo == nil {
		return nil, status.Error(codes.Unauthenticated, "mTLS identity is required")
	}
	tlsInfo, ok := connection.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.PeerCertificates) == 0 {
		return nil, status.Error(codes.Unauthenticated, "verified client certificate is required")
	}
	certificate := tlsInfo.State.PeerCertificates[0]
	if certificate.Subject.CommonName == "" || certificate.Subject.CommonName != nodeCode || time.Now().After(certificate.NotAfter) {
		return nil, status.Error(codes.PermissionDenied, "worker identity mismatch")
	}
	return certificate, nil
}

func messageSubtaskID(values map[string]any) (int64, error) {
	value, ok := values["subtask_id"]
	if !ok {
		return 0, fmt.Errorf("missing subtask ID")
	}
	return strconv.ParseInt(fmt.Sprint(value), 10, 64)
}
