package repositories

import (
	"context"
	"time"

	"github.com/charmmtech/identity/internal/data/models"
	"github.com/charmmtech/identity/internal/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type OnboardingStore struct {
	db *gorm.DB
}

func NewOnboardingStore(db *gorm.DB) *OnboardingStore {
	return &OnboardingStore{db: db}
}

// SaveOnboardings inserts or replaces rows by customer.
func (s *OnboardingStore) SaveOnboardings(ctx context.Context, rows []models.AgentOnboarding) error {
	if len(rows) == 0 {
		return nil
	}
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "user_id"}}, UpdateAll: true}).
		CreateInBatches(rows, 500).Error
}

// DeleteOnboardingsSyncedBefore drops rows a full sync no longer found in Keycloak.
func (s *OnboardingStore) DeleteOnboardingsSyncedBefore(ctx context.Context, before time.Time) error {
	return s.db.WithContext(ctx).Where("synced_at < ?", before).Delete(&models.AgentOnboarding{}).Error
}

// CountOnboardings adds up each agent's onboardings in the period. Every agent is returned: the
// board needs them all for totals and for the previous period's ranks.
func (s *OnboardingStore) CountOnboardings(ctx context.Context, q types.OnboardingCountQuery) ([]types.OnboardingCount, error) {
	tx := s.db.WithContext(ctx).Model(&models.AgentOnboarding{})
	if q.From != nil {
		tx = tx.Where("onboarded_at >= ?", *q.From)
	}
	if q.To != nil {
		if q.From != nil {
			tx = tx.Where("onboarded_at < ?", *q.To)
		} else {
			tx = tx.Where("(onboarded_at IS NULL OR onboarded_at < ?)", *q.To)
		}
	}
	if q.Country != "" {
		tx = tx.Where("(user_country = '' OR user_country = ?)", q.Country)
		if q.AgentId != "" {
			tx = tx.Where("(agent_country = ? OR agent_id = ?)", q.Country, q.AgentId)
		} else {
			tx = tx.Where("agent_country = ?", q.Country)
		}
	}
	var rows []struct {
		AgentId   string
		Onboarded int64
		Verified  int64
		Last      *string // drivers disagree on MAX(timestamp): parsed below
	}
	err := tx.Select("agent_id, COUNT(*) AS onboarded, " +
		"SUM(CASE WHEN enabled THEN 1 ELSE 0 END) AS verified, MAX(onboarded_at) AS last").
		Group("agent_id").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	counts := make([]types.OnboardingCount, 0, len(rows))
	for _, row := range rows {
		counts = append(counts, types.OnboardingCount{AgentId: row.AgentId, Onboarded: row.Onboarded, Verified: row.Verified, Last: parseDBTime(row.Last)})
	}
	return counts, nil
}

func parseDBTime(value *string) *time.Time {
	if value == nil || *value == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, *value); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}
