package api

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/asset"
	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/dispatch"
	"github.com/qk-vuln/qk-vuln/internal/task"
)

func NewRouter(db *gorm.DB, redisClient *redis.Client, authService *auth.Service, logger *zap.Logger) *gin.Engine {
	router := gin.New()
	router.Use(gin.Recovery())
	router.Use(func(c *gin.Context) {
		requestID := c.GetHeader("X-Request-ID")
		if requestID == "" || len(requestID) > 64 {
			requestID = uuid.NewString()
		}
		c.Writer.Header().Set("X-Request-ID", requestID)
		c.Set("qk.db", db)
		c.Set("qk.logger", logger)
		started := time.Now()
		c.Next()
		logger.Info("http request", zap.String("method", c.Request.Method), zap.String("path", c.Request.URL.Path),
			zap.Int("status", c.Writer.Status()), zap.Duration("duration", time.Since(started)), zap.String("request_id", requestID))
	})

	router.GET("/healthz", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		sqlDB, _ := db.DB()
		if err := sqlDB.PingContext(ctx); err != nil {
			respondError(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable")
			return
		}
		if err := redisClient.Ping(ctx).Err(); err != nil {
			respondError(c, http.StatusServiceUnavailable, "REDIS_UNAVAILABLE", "Redis unavailable")
			return
		}
		respondData(c, http.StatusOK, gin.H{"status": "ok"})
	})

	authHandler := &AuthHandler{service: authService}
	v1 := router.Group("/api/v1")
	v1.POST("/auth/login", authHandler.login)
	v1.POST("/auth/refresh", authHandler.refresh)
	v1.POST("/auth/logout", authHandler.logout)

	secured := v1.Group("")
	secured.Use(authService.Middleware())
	secured.GET("/auth/me", authHandler.me)

	users := &UserHandler{db: db}
	secured.GET("/users", auth.RequirePermission("user:read"), users.list)
	secured.POST("/users", auth.RequirePermission("user:write"), users.create)
	secured.GET("/roles", auth.RequirePermission("role:read"), users.roles)

	projects := &ProjectHandler{db: db}
	secured.GET("/projects", auth.RequirePermission("project:read"), projects.list)
	secured.POST("/projects", auth.RequirePermission("project:write"), projects.create)

	authorizationService := authorization.NewService(db)
	authorizations := &AuthorizationHandler{service: authorizationService}
	secured.GET("/authorizations", auth.RequirePermission("authorization:read"), authorizations.list)
	secured.POST("/authorizations", auth.RequirePermission("authorization:write"), authorizations.create)
	secured.GET("/authorizations/:id", auth.RequirePermission("authorization:read"), authorizations.get)
	secured.POST("/authorizations/:id/approve", auth.RequirePermission("authorization:approve"), authorizations.approve)
	secured.POST("/authorizations/:id/emergency-stop", auth.RequirePermission("estop:auth"), authorizations.emergencyStop)
	secured.GET("/authorizations/:id/check", auth.RequirePermission("authorization:read"), authorizations.check)

	assets := &AssetHandler{service: asset.NewService(db)}
	secured.GET("/assets", auth.RequirePermission("asset:read"), assets.list)
	secured.POST("/assets", auth.RequirePermission("asset:write"), assets.create)
	secured.POST("/assets/import", auth.RequirePermission("asset:write"), assets.importAssets)
	secured.GET("/assets/:id", auth.RequirePermission("asset:read"), assets.get)
	secured.PUT("/assets/:id", auth.RequirePermission("asset:write"), assets.update)
	secured.DELETE("/assets/:id", auth.RequirePermission("asset:write"), assets.delete)

	dispatcher := dispatch.New(db, redisClient, logger)
	tasks := &TaskHandler{service: task.NewService(db, authorizationService, dispatcher, logger)}
	secured.GET("/scan-policies", auth.RequirePermission("policy:read"), tasks.policies)
	secured.GET("/engines", auth.RequirePermission("engine:read"), tasks.engines)
	secured.POST("/scan-tasks", auth.RequirePermission("task:create"), tasks.create)
	secured.GET("/scan-tasks", auth.RequirePermission("task:read"), tasks.list)
	secured.GET("/scan-tasks/:id", auth.RequirePermission("task:read"), tasks.get)
	secured.GET("/scan-tasks/:id/subtasks", auth.RequirePermission("task:read"), tasks.subtasks)
	secured.GET("/scan-tasks/:id/logs", auth.RequirePermission("task:read"), tasks.logs)
	secured.POST("/scan-tasks/:id/approve", auth.RequirePermission("task:approve"), tasks.approve)
	secured.POST("/scan-tasks/:id/pause", auth.RequirePermission("task:control"), tasks.pause)
	secured.POST("/scan-tasks/:id/resume", auth.RequirePermission("task:control"), tasks.resume)
	secured.POST("/scan-tasks/:id/cancel", auth.RequirePermission("task:control"), tasks.cancel)

	exposure := &ExposureHandler{db: db}
	secured.GET("/ports", auth.RequirePermission("asset:read"), exposure.ports)
	secured.GET("/ports/:id/observations", auth.RequirePermission("asset:read"), exposure.observations)
	secured.GET("/web-endpoints", auth.RequirePermission("asset:read"), exposure.webEndpoints)
	secured.GET("/dns-records", auth.RequirePermission("asset:read"), exposure.dnsRecords)
	secured.GET("/fingerprints", auth.RequirePermission("asset:read"), exposure.fingerprints)
	secured.GET("/certificates", auth.RequirePermission("asset:read"), exposure.certificates)
	secured.GET("/workers", auth.RequirePermission("worker:read"), exposure.workers)

	findings := &FindingHandler{db: db}
	secured.GET("/findings", auth.RequirePermission("finding:read"), findings.list)
	secured.GET("/findings/:id", auth.RequirePermission("finding:read"), findings.get)
	secured.GET("/findings/:id/occurrences", auth.RequirePermission("evidence:read"), findings.occurrences)
	secured.GET("/findings/:id/activities", auth.RequirePermission("finding:read"), findings.activities)
	secured.POST("/findings/:id/verify", auth.RequirePermission("finding:write"), findings.verify)
	secured.POST("/findings/:id/status", auth.RequirePermission("finding:write"), findings.status)
	secured.GET("/vuln-templates", auth.RequirePermission("finding:read"), findings.templates)
	return router
}
