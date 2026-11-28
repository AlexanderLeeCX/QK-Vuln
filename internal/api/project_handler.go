package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

type ProjectHandler struct {
	db *gorm.DB
}

type projectInput struct {
	Code         string `json:"code" binding:"required,max=64"`
	Name         string `json:"name" binding:"required,max=128"`
	Department   string `json:"department" binding:"max=128"`
	OwnerName    string `json:"owner_name" binding:"max=64"`
	OwnerContact string `json:"owner_contact" binding:"max=128"`
	Criticality  string `json:"criticality"`
	Description  string `json:"description" binding:"max=1024"`
}

func (handler *ProjectHandler) create(c *gin.Context) {
	var input projectInput
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid project request")
		return
	}
	if input.Criticality == "" {
		input.Criticality = "NORMAL"
	}
	if input.Criticality != "CORE" && input.Criticality != "IMPORTANT" && input.Criticality != "NORMAL" {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid criticality")
		return
	}
	creator := auth.CurrentPrincipal(c).User.ID
	project := store.Project{Code: strings.TrimSpace(input.Code), Name: strings.TrimSpace(input.Name), Department: input.Department,
		OwnerName: input.OwnerName, OwnerContact: input.OwnerContact, Criticality: input.Criticality, Description: input.Description, Status: "ACTIVE", CreatedBy: &creator}
	if err := handler.db.Create(&project).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to create project")
		return
	}
	audit(c, "CREATE", "project", project.ID, gin.H{"code": project.Code})
	respondData(c, http.StatusCreated, project)
}

func (handler *ProjectHandler) list(c *gin.Context) {
	page, pageSize := pageParameters(c)
	query := handler.db.Model(&store.Project{})
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		query = query.Where("code ILIKE ? OR name ILIKE ?", "%"+keyword+"%", "%"+keyword+"%")
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query projects")
		return
	}
	var projects []store.Project
	if err := query.Order("id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&projects).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query projects")
		return
	}
	respondList(c, projects, total, page, pageSize)
}
