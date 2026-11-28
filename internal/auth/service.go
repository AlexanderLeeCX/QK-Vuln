package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/store"
)

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrAccountLocked      = errors.New("account is locked or disabled")
	ErrInvalidRefresh     = errors.New("invalid or expired refresh token")
)

type Service struct {
	db         *gorm.DB
	redis      *redis.Client
	context    context.Context
	jwtSecret  []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

func NewService(db *gorm.DB, redisClient *redis.Client, secret string, accessTTL, refreshTTL time.Duration) *Service {
	return &Service{db: db, redis: redisClient, context: context.Background(), jwtSecret: []byte(secret), accessTTL: accessTTL, refreshTTL: refreshTTL}
}

func (service *Service) Login(username, password, clientIP string) (*store.User, *TokenPair, error) {
	var user store.User
	if err := service.db.Preload("Roles").Where("lower(username) = ?", strings.ToLower(strings.TrimSpace(username))).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrInvalidCredentials
		}
		return nil, nil, err
	}
	now := time.Now()
	if user.LockedUntil != nil && now.After(*user.LockedUntil) && user.Status == "LOCKED" {
		user.Status = "ACTIVE"
		user.LockedUntil = nil
		user.FailedLoginCount = 0
	}
	if user.Status != "ACTIVE" || (user.LockedUntil != nil && now.Before(*user.LockedUntil)) {
		return nil, nil, ErrAccountLocked
	}
	if !VerifyPassword(user.PasswordHash, password) {
		user.FailedLoginCount++
		if user.FailedLoginCount >= 5 {
			lockedUntil := now.Add(15 * time.Minute)
			user.LockedUntil = &lockedUntil
			user.Status = "LOCKED"
		}
		if err := service.db.Model(&store.User{}).Where("id = ?", user.ID).Updates(map[string]any{
			"failed_login_count": user.FailedLoginCount,
			"locked_until":       user.LockedUntil,
			"status":             user.Status,
		}).Error; err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrInvalidCredentials
	}
	ip := clientIP
	if err := service.db.Model(&store.User{}).Where("id = ?", user.ID).Updates(map[string]any{
		"failed_login_count": 0,
		"locked_until":       nil,
		"status":             "ACTIVE",
		"last_login_at":      now,
		"last_login_ip":      ip,
	}).Error; err != nil {
		return nil, nil, err
	}
	tokens, err := service.issueTokens(user.ID, user.Username)
	if err != nil {
		return nil, nil, err
	}
	user.PasswordHash = ""
	return &user, tokens, nil
}

func (service *Service) Refresh(raw string) (*store.User, *TokenPair, error) {
	key := refreshKey(raw)
	userID, err := service.redis.Get(service.context, key).Int64()
	if err != nil {
		return nil, nil, ErrInvalidRefresh
	}
	if err := service.redis.Del(service.context, key).Err(); err != nil {
		return nil, nil, err
	}
	user, err := service.UserByID(userID)
	if err != nil || user.Status != "ACTIVE" {
		return nil, nil, ErrInvalidRefresh
	}
	tokens, err := service.issueTokens(user.ID, user.Username)
	if err != nil {
		return nil, nil, err
	}
	return user, tokens, nil
}

func (service *Service) Logout(raw string) error {
	if raw == "" {
		return nil
	}
	return service.redis.Del(service.context, refreshKey(raw)).Err()
}

func (service *Service) UserByID(id int64) (*store.User, error) {
	var user store.User
	if err := service.db.Preload("Roles").First(&user, id).Error; err != nil {
		return nil, err
	}
	user.PasswordHash = ""
	return &user, nil
}

func (service *Service) BootstrapAdmin(username, password string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	if !regexp.MustCompile(`^[a-z0-9_.-]{3,64}$`).MatchString(username) {
		return fmt.Errorf("invalid bootstrap administrator username")
	}
	var count int64
	if err := service.db.Model(&store.User{}).Where("lower(username) = ?", username).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	if password == "" {
		return fmt.Errorf("QK_BOOTSTRAP_ADMIN_PASSWORD is required when the administrator does not exist")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	return service.db.Transaction(func(tx *gorm.DB) error {
		user := store.User{Username: username, DisplayName: "系统管理员", PasswordHash: hash, Status: "ACTIVE"}
		now := time.Now()
		user.PasswordChangedAt = &now
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		var role store.Role
		if err := tx.Where("code = ?", "SYS_ADMIN").First(&role).Error; err != nil {
			return err
		}
		return tx.Exec("INSERT INTO qk_user_role (user_id, role_id) VALUES (?, ?)", user.ID, role.ID).Error
	})
}

func Permissions(user *store.User) []string {
	set := make(map[string]struct{})
	for _, role := range user.Roles {
		for _, permission := range role.Permissions {
			set[permission] = struct{}{}
		}
	}
	permissions := make([]string, 0, len(set))
	for permission := range set {
		permissions = append(permissions, permission)
	}
	return permissions
}

func HasPermission(user *store.User, required string) bool {
	for _, permission := range Permissions(user) {
		if permission == "*" || permission == required {
			return true
		}
		if strings.HasSuffix(permission, ":*") && strings.HasPrefix(required, strings.TrimSuffix(permission, "*")) {
			return true
		}
		if strings.HasPrefix(permission, "*:") && strings.HasSuffix(required, strings.TrimPrefix(permission, "*")) {
			return true
		}
	}
	return false
}
