package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/store"
	"github.com/qk-vuln/qk-vuln/internal/vuln"
)

type FindingHandler struct {
	db *gorm.DB
}

func (handler *FindingHandler) list(c *gin.Context) {
	page, pageSize := pageParameters(c)
	query := handler.db.Model(&store.VulnFinding{})
	if status := strings.ToUpper(c.Query("status")); status != "" {
		query = query.Where("status = ?", status)
	}
	if risk := strings.ToUpper(c.Query("risk_level")); risk != "" {
		query = query.Where("risk_level = ?", risk)
	}
	if assetID, _ := strconv.ParseInt(c.Query("asset_id"), 10, 64); assetID > 0 {
		query = query.Where("asset_id = ?", assetID)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query findings")
		return
	}
	var items []store.VulnFinding
	if err := query.Order("risk_score DESC, last_found_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query findings")
		return
	}
	respondList(c, items, total, page, pageSize)
}

func (handler *FindingHandler) get(c *gin.Context) {
	finding, ok := handler.find(c)
	if !ok {
		return
	}
	respondData(c, http.StatusOK, finding)
}

func (handler *FindingHandler) occurrences(c *gin.Context) {
	finding, ok := handler.find(c)
	if !ok {
		return
	}
	var items []store.VulnOccurrence
	if err := handler.db.Where("finding_id = ?", finding.ID).Order("observed_at DESC").Limit(100).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query occurrences")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *FindingHandler) activities(c *gin.Context) {
	finding, ok := handler.find(c)
	if !ok {
		return
	}
	var items []store.VulnFindingActivity
	if err := handler.db.Where("finding_id = ?", finding.ID).Order("created_at DESC").Limit(100).Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query activities")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *FindingHandler) verify(c *gin.Context) {
	finding, ok := handler.find(c)
	if !ok {
		return
	}
	var input struct {
		Status  string `json:"verification_status" binding:"required"`
		Comment string `json:"comment" binding:"max=2000"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || !validVerification(input.Status) {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid verification status")
		return
	}
	previous := finding.VerificationStatus
	updates := map[string]any{"verification_status": input.Status}
	if input.Status == "FALSE_POSITIVE" || input.Status == "NOT_AFFECTED" {
		updates["status"] = "CLOSED"
		updates["closed_reason"] = input.Comment
		if finding.TemplateID != nil {
			var template store.VulnTemplate
			if err := handler.db.First(&template, *finding.TemplateID).Error; err == nil {
				updates["suppressed_hash"] = template.ContentHash
			}
		}
	} else if finding.Status == "CLOSED" {
		updates["status"] = "OPEN"
		updates["suppressed_hash"] = nil
	}
	operator := auth.CurrentPrincipal(c).User.ID
	if err := handler.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.VulnFinding{}).Where("id = ?", finding.ID).Updates(updates).Error; err != nil {
			return err
		}
		if err := vuln.Recalculate(tx, finding.ID); err != nil {
			return err
		}
		return tx.Create(&store.VulnFindingActivity{FindingID: finding.ID, Action: "VERIFIED", FromValue: previous, ToValue: input.Status, Comment: input.Comment, OperatorID: &operator}).Error
	}); err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to verify finding")
		return
	}
	audit(c, "VERIFY", "finding", finding.ID, gin.H{"verification_status": input.Status})
	handler.get(c)
}

func (handler *FindingHandler) status(c *gin.Context) {
	finding, ok := handler.find(c)
	if !ok {
		return
	}
	var input struct {
		Status  string `json:"status" binding:"required"`
		Comment string `json:"comment" binding:"max=2000"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || !validFindingStatus(input.Status) {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid finding status")
		return
	}
	previous := finding.Status
	updates := map[string]any{"status": input.Status}
	if input.Status == "FIXED" {
		now := time.Now()
		updates["fixed_at"] = now
		updates["fix_source"] = "MANUAL"
	}
	if input.Status == "OPEN" {
		updates["fixed_at"] = nil
		updates["fix_source"] = nil
	}
	if input.Status == "CLOSED" {
		updates["closed_reason"] = input.Comment
	}
	operator := auth.CurrentPrincipal(c).User.ID
	if err := handler.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.VulnFinding{}).Where("id = ?", finding.ID).Updates(updates).Error; err != nil {
			return err
		}
		return tx.Create(&store.VulnFindingActivity{FindingID: finding.ID, Action: "STATUS_CHANGED", FromValue: previous, ToValue: input.Status, Comment: input.Comment, OperatorID: &operator}).Error
	}); err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update finding")
		return
	}
	audit(c, "STATUS_CHANGED", "finding", finding.ID, gin.H{"status": input.Status})
	handler.get(c)
}

func (handler *FindingHandler) templates(c *gin.Context) {
	var items []store.VulnTemplate
	if err := handler.db.Where("is_current = true").Order("id").Find(&items).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query templates")
		return
	}
	respondData(c, http.StatusOK, items)
}

func (handler *FindingHandler) find(c *gin.Context) (*store.VulnFinding, bool) {
	id, ok := idParameter(c)
	if !ok {
		return nil, false
	}
	var finding store.VulnFinding
	if err := handler.db.First(&finding, id).Error; err != nil {
		respondServiceError(c, err)
		return nil, false
	}
	return &finding, true
}

func validVerification(value string) bool {
	switch value {
	case "UNVERIFIED", "LIKELY", "CONFIRMED", "FALSE_POSITIVE", "NOT_AFFECTED":
		return true
	default:
		return false
	}
}

func validFindingStatus(value string) bool {
	switch value {
	case "OPEN", "IN_PROGRESS", "FIXED", "RISK_ACCEPTED", "REOPENED", "CLOSED":
		return true
	default:
		return false
	}
}
