package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/qk-vuln/qk-vuln/internal/api"
	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/config"
	"github.com/qk-vuln/qk-vuln/internal/dispatch"
	"github.com/qk-vuln/qk-vuln/internal/gateway"
	"github.com/qk-vuln/qk-vuln/internal/orchestrator"
	"github.com/qk-vuln/qk-vuln/internal/processor"
	"github.com/qk-vuln/qk-vuln/internal/storage"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

func main() {
	logger, err := zap.NewProduction()
	if err != nil {
		panic(err)
	}
	defer logger.Sync()
	if err := run(logger); err != nil {
		logger.Fatal("server stopped", zap.Error(err))
	}
}

func run(logger *zap.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	gin.SetMode(gin.ReleaseMode)
	if cfg.Migration.Enabled {
		if err := store.Migrate(cfg.Database.DSN, cfg.Migration.Path); err != nil {
			return err
		}
	}
	db, err := store.Open(cfg.Database.DSN)
	if err != nil {
		return err
	}
	redisClient := redis.NewClient(&redis.Options{Addr: cfg.Redis.Addr, Password: cfg.Redis.Password, DB: cfg.Redis.DB})
	defer redisClient.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := redisClient.Ping(ctx).Err(); err != nil {
		cancel()
		return fmt.Errorf("connect Redis: %w", err)
	}
	cancel()

	authService := auth.NewService(db, redisClient, cfg.Auth.JWTSecret, cfg.Auth.AccessTokenTTL, cfg.Auth.RefreshTokenTTL)
	if err := authService.BootstrapAdmin(cfg.Bootstrap.AdminUsername, cfg.Bootstrap.AdminPassword); err != nil {
		return fmt.Errorf("bootstrap administrator: %w", err)
	}
	dispatcherContext, stopDispatcher := context.WithCancel(context.Background())
	defer stopDispatcher()
	dispatcher := dispatch.New(db, redisClient, logger)
	go dispatcher.Run(dispatcherContext)
	orchestratorService := orchestrator.NewService(db, dispatcher, logger)
	objectStore, err := storage.New(cfg.Storage.Endpoint, cfg.Storage.AccessKey, cfg.Storage.SecretKey, cfg.Storage.Bucket, cfg.Storage.UseSSL)
	if err != nil {
		return err
	}
	storageContext, storageCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := objectStore.EnsureBucket(storageContext); err != nil {
		storageCancel()
		return fmt.Errorf("initialize object storage: %w", err)
	}
	storageCancel()
	go processor.New(db, objectStore, orchestratorService, logger).Run(dispatcherContext)
	workerGateway := gateway.New(db, redisClient, objectStore, logger, cfg.Gateway.CACert, cfg.Gateway.CertFile, cfg.Gateway.KeyFile)

	server := &http.Server{
		Addr:              cfg.HTTP.Addr,
		Handler:           api.NewRouter(db, redisClient, authService, logger),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errChannel := make(chan error, 2)
	go func() {
		logger.Info("QK-Vuln server listening", zap.String("addr", cfg.HTTP.Addr))
		errChannel <- server.ListenAndServe()
	}()
	go func() {
		if err := workerGateway.ListenAndServe(dispatcherContext, cfg.Gateway.Addr); err != nil {
			errChannel <- fmt.Errorf("Worker Gateway: %w", err)
		}
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case signal := <-signals:
		logger.Info("shutting down", zap.String("signal", signal.String()))
		shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer shutdownCancel()
		return server.Shutdown(shutdownContext)
	case err := <-errChannel:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
