package main

import (
	"context"
	"os"
	"time"

	"github.com/charmmtech/identity/internal/data/models"
	"github.com/charmmtech/identity/internal/data/repositories"
	"github.com/charmmtech/identity/internal/types"
	"github.com/charmmtech/nextools"
	"gorm.io/gorm"
)

// withUserReferences connects the identity database (DB.* env vars) and wraps the
// Keycloak repository so users carry sequential reference codes (USR-000123,
// AGT-000007, ...). Without DB.TYPE the service runs as before, without codes.
// It also returns the database, or nil without one.
func withUserReferences(repo types.IdentityRepository) (types.IdentityRepository, *gorm.DB) {
	if os.Getenv("DB.TYPE") == "" {
		logger.Warn("⚠️ DB.TYPE is not set: users will have no reference codes")
		return repo, nil
	}
	db := nextools.NewDatabase(
		cfg.Gorm(),
		nextools.WithLogger(logger),
		nextools.WithModels(&models.UserReference{}, &models.AgentOnboarding{}),
	)
	db.Connect()
	engine := db.GetEngine().(*gorm.DB)
	store := repositories.NewReferenceStore(engine)
	if err := store.EnsureSequences(); err != nil {
		logger.Error("🚨 [DB]: failed to prepare user reference sequences", nextools.Err(err))
		os.Exit(1)
	}

	// Number existing users in sign-up order. Keycloak may still be starting, so retry in the background.
	go func() {
		for attempt := 1; attempt <= 10; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			n, err := repositories.BackfillReferences(ctx, repo, store)
			cancel()
			if err == nil {
				logger.Info("✅ user reference backfill done", nextools.F("assigned", n))
				return
			}
			logger.Warn("user reference backfill failed, retrying", nextools.Err(err), nextools.F("attempt", attempt))
			time.Sleep(time.Duration(attempt) * 30 * time.Second)
		}
	}()

	return repositories.NewReferencedIdentityRepository(repo, store), engine
}
