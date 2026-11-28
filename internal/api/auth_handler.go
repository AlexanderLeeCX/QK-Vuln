package api

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/qk-vuln/qk-vuln/internal/auth"
)

type AuthHandler struct {
	service *auth.Service
}

func (handler *AuthHandler) login(c *gin.Context) {
	var input struct {
		Username string `json:"username" binding:"required,max=64"`
		Password string `json:"password" binding:"required,max=128"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid login request")
		return
	}
	user, tokens, err := handler.service.Login(input.Username, input.Password, c.ClientIP())
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) || errors.Is(err, auth.ErrAccountLocked) {
			respondError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid credentials or unavailable account")
			return
		}
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "login failed")
		return
	}
	respondData(c, http.StatusOK, gin.H{"tokens": tokens, "user": user, "permissions": auth.Permissions(user)})
}

func (handler *AuthHandler) refresh(c *gin.Context) {
	var input struct {
		RefreshToken string `json:"refresh_token" binding:"required,max=128"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid refresh request")
		return
	}
	user, tokens, err := handler.service.Refresh(input.RefreshToken)
	if err != nil {
		respondError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired refresh token")
		return
	}
	respondData(c, http.StatusOK, gin.H{"tokens": tokens, "user": user, "permissions": auth.Permissions(user)})
}

func (handler *AuthHandler) logout(c *gin.Context) {
	var input struct {
		RefreshToken string `json:"refresh_token" binding:"required,max=128"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid logout request")
		return
	}
	if err := handler.service.Logout(input.RefreshToken); err != nil {
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "logout failed")
		return
	}
	c.Status(http.StatusNoContent)
}

func (handler *AuthHandler) me(c *gin.Context) {
	principal := auth.CurrentPrincipal(c)
	respondData(c, http.StatusOK, gin.H{"user": principal.User, "permissions": principal.Permissions})
}
