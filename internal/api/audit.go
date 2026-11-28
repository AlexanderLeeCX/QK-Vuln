package api

import (
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

func dbFromContext(c *gin.Context) *gorm.DB {
	value, _ := c.Get("qk.db")
	db, _ := value.(*gorm.DB)
	return db
}

func loggerFromContext(c *gin.Context) *zap.Logger {
	value, _ := c.Get("qk.logger")
	logger, _ := value.(*zap.Logger)
	return logger
}

func audit(c *gin.Context, action, resourceType string, resourceID int64, detail any) {
	principal := auth.CurrentPrincipal(c)
	if principal == nil {
		return
	}
	entry := store.AuditEntry{
		UserID: principal.User.ID, Username: principal.User.Username, Action: action,
		ResourceType: resourceType, ResourceID: resourceID, Detail: detail,
		ClientIP: c.ClientIP(), UserAgent: c.Request.UserAgent(), TraceID: c.GetHeader("X-Request-ID"),
	}
	if err := store.WriteAudit(dbFromContext(c), entry); err != nil {
		loggerFromContext(c).Error("write audit log", zap.Error(err), zap.String("action", action), zap.String("resource_type", resourceType))
	}
}
