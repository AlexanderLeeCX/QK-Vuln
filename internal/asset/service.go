package asset

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/publicsuffix"
	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/scope"
	"github.com/qk-vuln/qk-vuln/internal/store"
)

var (
	ErrNotFound       = errors.New("asset not found")
	ErrAlreadyExists  = errors.New("asset already exists")
	ErrInvalidRequest = errors.New("invalid asset request")
)

type CreateInput struct {
	Value       string  `json:"value" binding:"required,max=2048"`
	Name        string  `json:"name" binding:"max=255"`
	ProjectID   *int64  `json:"project_id"`
	OwnerUserID *int64  `json:"owner_user_id"`
	Criticality *string `json:"criticality"`
	Remark      string  `json:"remark" binding:"max=1024"`
}

type UpdateInput struct {
	Name        *string `json:"name" binding:"omitempty,max=255"`
	ProjectID   *int64  `json:"project_id"`
	OwnerUserID *int64  `json:"owner_user_id"`
	Criticality *string `json:"criticality"`
	IsEnabled   *bool   `json:"is_enabled"`
	Remark      *string `json:"remark" binding:"omitempty,max=1024"`
}

type Service struct {
	db *gorm.DB
}

func NewService(db *gorm.DB) *Service { return &Service{db: db} }

func (service *Service) Create(input CreateInput, source string, creatorID int64) (*store.Asset, error) {
	target, err := scope.ParseTarget(input.Value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if target.Type == scope.TargetHostPort {
		return nil, fmt.Errorf("%w: host:port is not an asset type", ErrInvalidRequest)
	}
	if input.Criticality != nil && !validCriticality(*input.Criticality) {
		return nil, fmt.Errorf("%w: invalid criticality", ErrInvalidRequest)
	}
	var existing int64
	if err := service.db.Model(&store.Asset{}).Where("asset_type = ? AND asset_value = ?", target.Type, target.Value).Count(&existing).Error; err != nil {
		return nil, err
	}
	if existing > 0 {
		return nil, ErrAlreadyExists
	}
	asset := store.Asset{
		AssetType: string(target.Type), AssetValue: target.Value, AssetName: input.Name, ProjectID: input.ProjectID,
		OwnerUserID: input.OwnerUserID, Criticality: input.Criticality, Source: source, ScopeStatus: "PENDING_CONFIRM",
		Exposure: "UNKNOWN", Status: "ACTIVE", IsEnabled: true, Remark: input.Remark, CreatedBy: &creatorID,
	}
	err = service.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&asset).Error; err != nil {
			return err
		}
		switch target.Type {
		case scope.TargetDomain:
			root, err := publicsuffix.EffectiveTLDPlusOne(target.Host)
			if err != nil {
				return fmt.Errorf("%w: cannot determine root domain", ErrInvalidRequest)
			}
			return tx.Create(&store.AssetDomain{AssetID: asset.ID, FQDN: target.Host, RootDomain: root, DomainReversed: reverseDomain(target.Host), Level: int16(strings.Count(target.Host, ".") + 1)}).Error
		case scope.TargetIP:
			return tx.Create(&store.AssetIP{AssetID: asset.ID, IP: target.Addr.String(), IPVersion: ipVersion(target.Addr.BitLen()), IsPrivate: target.Addr.IsPrivate()}).Error
		case scope.TargetCIDR:
			return tx.Create(&store.AssetNetwork{AssetID: asset.ID, Network: target.Prefix.String(), IPVersion: ipVersion(target.Prefix.Addr().BitLen()), PrefixLen: int16(target.Prefix.Bits())}).Error
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &asset, nil
}

func (service *Service) Get(id int64) (*store.Asset, error) {
	var asset store.Asset
	if err := service.db.First(&asset, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &asset, nil
}

func (service *Service) List(assetType, keyword, scopeStatus string, projectID int64, page, pageSize int) ([]store.Asset, int64, error) {
	query := service.db.Model(&store.Asset{})
	if assetType != "" {
		query = query.Where("asset_type = ?", strings.ToUpper(assetType))
	}
	if keyword != "" {
		query = query.Where("asset_value ILIKE ?", "%"+strings.TrimSpace(keyword)+"%")
	}
	if scopeStatus != "" {
		query = query.Where("scope_status = ?", scopeStatus)
	}
	if projectID > 0 {
		query = query.Where("project_id = ?", projectID)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []store.Asset
	err := query.Order("id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error
	return items, total, err
}

func (service *Service) Update(id int64, input UpdateInput) (*store.Asset, error) {
	if _, err := service.Get(id); err != nil {
		return nil, err
	}
	if input.Criticality != nil && !validCriticality(*input.Criticality) {
		return nil, fmt.Errorf("%w: invalid criticality", ErrInvalidRequest)
	}
	updates := make(map[string]any)
	if input.Name != nil {
		updates["asset_name"] = *input.Name
	}
	if input.ProjectID != nil {
		updates["project_id"] = *input.ProjectID
	}
	if input.OwnerUserID != nil {
		updates["owner_user_id"] = *input.OwnerUserID
	}
	if input.Criticality != nil {
		updates["criticality"] = *input.Criticality
	}
	if input.IsEnabled != nil {
		updates["is_enabled"] = *input.IsEnabled
	}
	if input.Remark != nil {
		updates["remark"] = *input.Remark
	}
	if len(updates) > 0 {
		if err := service.db.Model(&store.Asset{}).Where("id = ?", id).Updates(updates).Error; err != nil {
			return nil, err
		}
	}
	return service.Get(id)
}

func (service *Service) Delete(id int64) error {
	if _, err := service.Get(id); err != nil {
		return err
	}
	return service.db.Delete(&store.Asset{}, id).Error
}

func validCriticality(value string) bool {
	return value == "CORE" || value == "IMPORTANT" || value == "NORMAL"
}

func reverseDomain(domain string) string {
	parts := strings.Split(domain, ".")
	for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
		parts[left], parts[right] = parts[right], parts[left]
	}
	return strings.Join(parts, ".")
}

func ipVersion(bits int) int16 {
	if bits == 32 {
		return 4
	}
	return 6
}
