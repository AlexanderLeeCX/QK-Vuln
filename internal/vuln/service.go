package vuln

import (
	"time"

	"gorm.io/gorm"

	"github.com/qk-vuln/qk-vuln/internal/store"
)

func Recalculate(db *gorm.DB, findingID int64) error {
	var finding store.VulnFinding
	if err := db.First(&finding, findingID).Error; err != nil {
		return err
	}
	var asset store.Asset
	if err := db.First(&asset, finding.AssetID).Error; err != nil {
		return err
	}
	criticality := "NORMAL"
	if asset.Criticality != nil {
		criticality = *asset.Criticality
	} else if asset.ProjectID != nil {
		var project store.Project
		if err := db.First(&project, *asset.ProjectID).Error; err == nil {
			criticality = project.Criticality
		}
	}
	score, level := Calculate(RiskInput{Severity: finding.Severity, CVSS: finding.CVSSScore, Criticality: criticality,
		Exposure: asset.Exposure, Verification: finding.VerificationStatus})
	if err := db.Model(&store.VulnFinding{}).Where("id = ?", findingID).Updates(map[string]any{
		"risk_score": score, "risk_level": level, "risk_dirty": false,
	}).Error; err != nil {
		return err
	}
	return db.Create(&store.VulnFindingActivity{FindingID: findingID, Action: "RISK_RECALCULATED", ToValue: level, CreatedAt: time.Now()}).Error
}
