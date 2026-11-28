package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/store"
)

type ExposureHandler struct {
	db *gorm.DB
}

func (handler *ExposureHandler) ports(c *gin.Context) {
	page, pageSize := pageParameters(c)
	query := handler.db.Model(&store.Port{})
	if ip := strings.TrimSpace(c.Query("ip")); ip != "" {
		query = query.Where("ip = ?", ip)
	}
	if taskID, _ := strconv.ParseInt(c.Query("task_id"), 10, 64); taskID > 0 {
		query = query.Where("last_task_id = ?", taskID)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query ports")
		return
	}
	var items []store.Port
	if err := query.Order("last_seen_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query ports")
		return
	}
	respondList(c, items, total, page, pageSize)
}

func (handler *ExposureHandler) observations(c *gin.Context) {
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
	var items []store.PortObservation
	if err := handler.db.Where("port_id = ?", id).Order("observed_at DESC").Limit(limit).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query port observations")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *ExposureHandler) webEndpoints(c *gin.Context) {
	page, pageSize := pageParameters(c)
	query := handler.db.Model(&store.WebEndpoint{})
	if host := strings.TrimSpace(c.Query("host")); host != "" {
		query = query.Where("host = ?", host)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query Web endpoints")
		return
	}
	var items []store.WebEndpoint
	if err := query.Order("last_seen_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query Web endpoints")
		return
	}
	respondList(c, items, total, page, pageSize)
}

func (handler *ExposureHandler) dnsRecords(c *gin.Context) {
	var items []store.DNSRecord
	query := handler.db.Model(&store.DNSRecord{})
	if recordType := strings.ToUpper(c.Query("type")); recordType != "" {
		query = query.Where("record_type = ?", recordType)
	}
	if err := query.Order("last_seen_at DESC").Limit(500).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query DNS records")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *ExposureHandler) fingerprints(c *gin.Context) {
	var items []store.Fingerprint
	query := handler.db.Model(&store.Fingerprint{})
	if product := strings.TrimSpace(c.Query("product")); product != "" {
		query = query.Where("lower(product) = lower(?)", product)
	}
	if err := query.Order("last_seen_at DESC").Limit(500).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query fingerprints")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *ExposureHandler) certificates(c *gin.Context) {
	var items []store.Certificate
	query := handler.db.Model(&store.Certificate{})
	if c.Query("expired") == "true" {
		query = query.Where("is_expired = true")
	}
	if err := query.Order("not_after ASC").Limit(500).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query certificates")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *ExposureHandler) workers(c *gin.Context) {
	var items []store.WorkerNode
	if err := handler.db.Order("id").Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query workers")
		return
	}
	respondData(c, http.StatusOK, items)
}
