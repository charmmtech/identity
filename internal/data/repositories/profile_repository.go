package repositories

import (
	"context"
	"strings"

	"github.com/Nerzal/gocloak/v13"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/types"
)

// UpdateOwnProfile changes only the given fields of a user (read, modify, write), so the rest of
// the Keycloak user, including attributes set by the phone sign-in SPI, is kept.
func (repository *keycloakRepository) UpdateOwnProfile(ctx context.Context, userID string, change types.ProfileChange) (*identityv1.User, error) {
	token, err := repository.loginAdmin(ctx)
	if err != nil {
		return nil, repository.internal(err)
	}

	user, err := repository.client.GetUserByID(ctx, token, repository.realm, userID)
	if err != nil {
		return nil, repository.internal(err)
	}

	if change.FirstName != nil {
		user.FirstName = gocloak.StringP(strings.TrimSpace(*change.FirstName))
	}
	if change.LastName != nil {
		user.LastName = gocloak.StringP(strings.TrimSpace(*change.LastName))
	}
	if change.Email != nil {
		email := strings.ToLower(strings.TrimSpace(*change.Email))
		if email != strings.ToLower(gocloak.PString(user.Email)) {
			user.Email = gocloak.StringP(email)
			user.EmailVerified = gocloak.BoolP(false)
		}
	}
	if len(change.Attributes) > 0 {
		attributes := map[string][]string{}
		if user.Attributes != nil {
			for key, values := range *user.Attributes {
				attributes[key] = values
			}
		}
		for key, value := range change.Attributes {
			if value == "" {
				delete(attributes, key)
			} else {
				attributes[key] = []string{value}
			}
		}
		user.Attributes = &attributes
	}

	if err := repository.client.UpdateUser(ctx, token, repository.realm, *user); err != nil {
		return nil, repository.internal(err)
	}

	return repository.GetUser(ctx, userID)
}
