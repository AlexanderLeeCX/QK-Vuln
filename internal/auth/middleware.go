package auth

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/store"
)

const principalKey = "qk.principal"

type Principal struct {
	User        *store.User
	Permissions []string
}

func (service *Service) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "UNAUTHORIZED", "message": "missing bearer token"}})
			return
		}
		claims, err := service.parseAccessToken(strings.TrimPrefix(header, "Bearer "))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "UNAUTHORIZED", "message": "invalid or expired token"}})
			return
		}
		user, err := service.UserByID(claims.UserID)
		if err != nil || user.Status != "ACTIVE" {
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "failed to load user"}})
				return
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "UNAUTHORIZED", "message": "user is not active"}})
			return
		}
		c.Set(principalKey, &Principal{User: user, Permissions: Permissions(user)})
		c.Next()
	}
}

func CurrentPrincipal(c *gin.Context) *Principal {
	value, _ := c.Get(principalKey)
	principal, _ := value.(*Principal)
	return principal
}

func RequirePermission(permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		principal := CurrentPrincipal(c)
		if principal == nil || !HasPermission(principal.User, permission) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "FORBIDDEN", "message": "permission denied"}})
			return
		}
		c.Next()
	}
}
