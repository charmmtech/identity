package models

import "time"

// AgentOnboarding mirrors the onboarded_by_agent_id / onboarded_at attributes Keycloak keeps on a
// customer, so the agent leaderboard can count them with one query instead of reading every account.
// Keycloak stays the source of truth: the identity service writes a row when an agent onboards
// someone and re-syncs the whole table from Keycloak at startup and every few hours.
type AgentOnboarding struct {
	UserId  string `gorm:"primaryKey;size:64"`
	AgentId string `gorm:"size:64;not null;index"`
	// UserCountry is the customer's saved country attribute; "" when they have none.
	UserCountry string `gorm:"size:8;index"`
	// AgentCountry is where the agent's account belongs: its country attribute, else the region of
	// its verified phone number. Managers only count agents in their own country.
	AgentCountry string     `gorm:"size:8;index"`
	OnboardedAt  *time.Time `gorm:"index"`
	Enabled      bool
	// SyncedAt is when the row was last written; a sync deletes rows it didn't see.
	SyncedAt time.Time `gorm:"index"`
}
