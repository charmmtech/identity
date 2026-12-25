package services

import (
	"context"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/types"
	"github.com/charmmtech/nextools"
)

// onboardingUsers also accepts any customer token and saves updates.
type onboardingUsers struct {
	*fakeUsers
	updates int
}

func (f *onboardingUsers) VerifyUserAccessToken(context.Context, string) (string, error) {
	return "c1", nil
}

func (f *onboardingUsers) UpdateUser(ctx context.Context, req *identityv1.UpdateUserRequest) (*identityv1.User, error) {
	f.updates++
	user, err := f.GetUser(ctx, req.GetId())
	if err == nil {
		user.Attributes = req.GetUser().GetAttributes()
	}
	return user, err
}

type approvesAll struct{}

func (approvesAll) RequireApproved(context.Context, *nextools.Claims, http.Header) error {
	return nil
}

func TestOnboardingSavesTheAgentsCountry(t *testing.T) {
	for _, c := range []struct {
		name, agentCountry, owner, country, want string
		updates                                  int
	}{
		{"new customer", "gh", "", "", "GH", 1},
		{"keeps the customer's own", "GH", "", "NG", "NG", 1},
		{"agent without a country", "", "", "", "", 1},
		{"linked before countries were saved", "GH", "agent-1", "", "GH", 1},
		{"nothing to add", "GH", "agent-1", "GH", "GH", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			customer := &identityv1.User{Id: "c1", Enabled: true, Roles: []string{"User"},
				Attributes: attrs("phoneNumber", "+233241234567", "country", c.country, onboardedByAgentAttribute, c.owner, "onboarded_at", "2026-12-01T00:00:00Z")}
			agent := &identityv1.User{Id: "agent-1", Enabled: true, Roles: []string{"Agent"}}
			repo := &onboardingUsers{fakeUsers: &fakeUsers{users: []*identityv1.User{agent, customer}}}
			var service types.IdentityService = NewIdentityService(repo, approvesAll{})

			claims := &nextools.Claims{Id: "agent-1", Country: c.agentCountry}
			claims.RealmAccess.Roles = []string{"Agent"}
			ctx := context.WithValue(context.Background(), nextools.ContextKeyUser, claims)
			if _, err := service.MarkUserOnboardedByAgent(ctx, connect.NewRequest(&identityv1.MarkUserOnboardedByAgentRequest{UserId: "c1", CustomerAccessToken: "token"})); err != nil {
				t.Fatal(err)
			}

			if got := userAttribute(customer, "country"); got != c.want {
				t.Errorf("country = %q, want %q", got, c.want)
			}
			if userAttribute(customer, onboardedByAgentAttribute) != "agent-1" || userAttribute(customer, "phoneNumber") == "" {
				t.Errorf("attributes = %v", customer.GetAttributes())
			}
			if c.owner != "" && userAttribute(customer, "onboarded_at") != "2026-12-01T00:00:00Z" {
				t.Error("the sign-up date changed")
			}
			if repo.updates != c.updates {
				t.Errorf("updates = %d, want %d", repo.updates, c.updates)
			}
		})
	}
}
