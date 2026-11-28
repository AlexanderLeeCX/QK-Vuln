package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/asset"
	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/task"
)

func respondData(c *gin.Context, status int, data any) {
	c.JSON(status, gin.H{"data": data})
}

func respondList(c *gin.Context, items any, total int64, page, pageSize int) {
	respondData(c, http.StatusOK, gin.H{"items": items, "meta": gin.H{"total": total, "page": page, "page_size": pageSize}})
}

func respondError(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}

func respondServiceError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound), errors.Is(err, asset.ErrNotFound), errors.Is(err, authorization.ErrNotFound), errors.Is(err, task.ErrNotFound):
		respondError(c, http.StatusNotFound, "NOT_FOUND", "resource not found")
	case errors.Is(err, asset.ErrAlreadyExists):
		respondError(c, http.StatusConflict, "ALREADY_EXISTS", "resource already exists")
	case errors.Is(err, authorization.ErrSelfApproval):
		respondError(c, http.StatusForbidden, "SELF_APPROVAL", "creator cannot approve their own request")
	case errors.Is(err, task.ErrScopeViolation):
		respondError(c, http.StatusUnprocessableEntity, "SCOPE_VIOLATION", err.Error())
	case errors.Is(err, task.ErrInvalidState):
		respondError(c, http.StatusConflict, "INVALID_STATE", err.Error())
	case errors.Is(err, asset.ErrInvalidRequest), errors.Is(err, authorization.ErrInvalidRequest), errors.Is(err, task.ErrInvalidRequest):
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
	default:
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
	}
}

func pageParameters(c *gin.Context) (int, int) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}

func idParameter(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid resource ID")
		return 0, false
	}
	return id, true
}

func logError(logger *zap.Logger, message string, err error) {
	if err != nil {
		logger.Error(message, zap.Error(err))
	}
}
