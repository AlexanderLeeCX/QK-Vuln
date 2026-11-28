package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/store"
	"github.com/qk-vuln/qk-vuln/internal/task"
)

type TaskHandler struct {
	service *task.Service
}

func (handler *TaskHandler) create(c *gin.Context) {
	var input task.CreateInput
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid scan task request")
		return
	}
	item, err := handler.service.Create(input, auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "CREATE", "scan_task", item.ID, gin.H{"task_no": item.TaskNo, "policy_id": item.PolicyID, "total_targets": item.TotalTargets})
	respondData(c, http.StatusCreated, item)
}

func (handler *TaskHandler) list(c *gin.Context) {
	page, pageSize := pageParameters(c)
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	items, total, err := handler.service.List(c.Query("status"), projectID, page, pageSize)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondList(c, items, total, page, pageSize)
}

func (handler *TaskHandler) get(c *gin.Context) {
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

func (handler *TaskHandler) subtasks(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	items, err := handler.service.Subtasks(id)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *TaskHandler) logs(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	items, err := handler.service.Logs(id, limit)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *TaskHandler) approve(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	item, err := handler.service.Approve(id, auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "APPROVE", "scan_task", id, nil)
	respondData(c, http.StatusOK, item)
}

func (handler *TaskHandler) pause(c *gin.Context) {
	handler.control(c, "PAUSE", handler.service.Pause)
}

func (handler *TaskHandler) resume(c *gin.Context) {
	handler.control(c, "RESUME", handler.service.Resume)
}

func (handler *TaskHandler) cancel(c *gin.Context) {
	handler.control(c, "CANCEL", handler.service.Cancel)
}

func (handler *TaskHandler) control(c *gin.Context, action string, operation func(int64, int64) (*store.ScanTask, error)) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	item, err := operation(id, auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, action, "scan_task", id, nil)
	respondData(c, http.StatusOK, item)
}

func (handler *TaskHandler) policies(c *gin.Context) {
	items, err := handler.service.Policies()
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *TaskHandler) engines(c *gin.Context) {
	items, err := handler.service.Engines()
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, items)
}
