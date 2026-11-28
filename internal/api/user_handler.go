package api

import (
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/auth"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

type UserHandler struct {
	db *gorm.DB
}

func (handler *UserHandler) create(c *gin.Context) {
	var input struct {
		Username    string  `json:"username" binding:"required,min=3,max=64"`
		DisplayName string  `json:"display_name" binding:"required,max=128"`
		Email       string  `json:"email" binding:"max=255"`
		Password    string  `json:"password" binding:"required,max=128"`
		RoleIDs     []int64 `json:"role_ids" binding:"required,min=1"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid user request")
		return
	}
	input.Username = strings.ToLower(strings.TrimSpace(input.Username))
	if !regexp.MustCompile(`^[a-z0-9_.-]{3,64}$`).MatchString(input.Username) {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "username contains invalid characters")
		return
	}
	var email *string
	if input.Email != "" {
		if _, err := mail.ParseAddress(input.Email); err != nil {
			respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid email")
			return
		}
		email = &input.Email
	}
	hash, err := auth.HashPassword(input.Password)
	if err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "password must contain 12 to 128 characters")
		return
	}
	creator := auth.CurrentPrincipal(c).User.ID
	user := store.User{Username: input.Username, DisplayName: input.DisplayName, Email: email, PasswordHash: hash, Status: "ACTIVE", CreatedBy: &creator}
	now := time.Now()
	user.PasswordChangedAt = &now
	err = handler.db.Transaction(func(tx *gorm.DB) error {
		var roles []store.Role
		if err := tx.Where("id IN ?", input.RoleIDs).Find(&roles).Error; err != nil {
			return err
		}
		if len(roles) != len(uniqueIDs(input.RoleIDs)) {
			return gorm.ErrRecordNotFound
		}
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		for _, role := range roles {
			if err := tx.Exec("INSERT INTO qk_user_role (user_id, role_id) VALUES (?, ?)", user.ID, role.ID).Error; err != nil {
				return err
			}
		}
		user.Roles = roles
		return nil
	})
	if err != nil {
		respondServiceError(c, err)
		return
	}
	user.PasswordHash = ""
	audit(c, "CREATE", "user", user.ID, gin.H{"username": user.Username, "role_ids": input.RoleIDs})
	respondData(c, http.StatusCreated, user)
}

func (handler *UserHandler) list(c *gin.Context) {
	page, pageSize := pageParameters(c)
	var total int64
	if err := handler.db.Model(&store.User{}).Count(&total).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query users")
		return
	}
	var users []store.User
	if err := handler.db.Preload("Roles").Order("id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&users).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query users")
		return
	}
	respondList(c, users, total, page, pageSize)
}

func (handler *UserHandler) roles(c *gin.Context) {
	var roles []store.Role
	if err := handler.db.Order("id").Find(&roles).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query roles")
		return
	}
	respondData(c, http.StatusOK, roles)
}

func uniqueIDs(values []int64) []int64 {
	seen := make(map[int64]bool)
	result := make([]int64, 0, len(values))
	for _, value := range values {
		if value > 0 && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}
