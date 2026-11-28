package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/authorization"
	"github.com/qk-vuln/qk-vuln/internal/scope"
)

type AuthorizationHandler struct {
	service *authorization.Service
}

func (handler *AuthorizationHandler) create(c *gin.Context) {
	var input authorization.CreateInput
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid authorization request")
		return
	}
	item, err := handler.service.Create(input, auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "CREATE", "authorization", item.ID, gin.H{"auth_no": item.AuthNo})
	respondData(c, http.StatusCreated, item)
}

func (handler *AuthorizationHandler) list(c *gin.Context) {
	page, pageSize := pageParameters(c)
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	items, total, err := handler.service.List(c.Query("status"), projectID, page, pageSize)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondList(c, items, total, page, pageSize)
}

func (handler *AuthorizationHandler) get(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	item, err := handler.service.Get(id)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, item)
}

func (handler *AuthorizationHandler) approve(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	item, err := handler.service.Approve(id, auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "APPROVE", "authorization", item.ID, nil)
	respondData(c, http.StatusOK, item)
}

func (handler *AuthorizationHandler) emergencyStop(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	item, err := handler.service.EmergencyStop(id, auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "ESTOP", "authorization", item.ID, nil)
	respondData(c, http.StatusOK, item)
}

func (handler *AuthorizationHandler) check(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	level := scope.ScanLevel(c.DefaultQuery("level", string(scope.Quick)))
	result, err := handler.service.Check(id, c.Query("target"), level, c.Query("intrusive") == "true", time.Now())
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, result)
}
