package main

import (
	"context"
	"os/signal"
	"syscall"

	"go.uber.org/zap"

	"github.com/qk-vuln/qk-vuln/internal/config"
	"github.com/qk-vuln/qk-vuln/internal/worker"
)

func main() {
	logger, _ := zap.NewProduction()
	defer logger.Sync()
	cfg, err := config.LoadWorker()
	if err != nil {
		logger.Fatal("load worker config", zap.Error(err))
	}
	agent, err := worker.NewAgent(cfg, logger)
	if err != nil {
		logger.Fatal("initialize worker", zap.Error(err))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := agent.Run(ctx); err != nil && ctx.Err() == nil {
		logger.Fatal("worker stopped", zap.Error(err))
	}
}
