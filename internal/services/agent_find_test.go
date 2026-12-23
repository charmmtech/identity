package services

import (
	"testing"

	partnersv1 "buf.build/gen/go/charmmtech/partners/protocolbuffers/go/charmmtech/partners/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
)

func TestFindUserByPhoneMatchesPhoneSignupAccounts(t *testing.T) {
	approved := &fakePartners{statuses: []partnersv1.PartnerStatus{partnersv1.PartnerStatus_PARTNER_STATUS_APPROVED}}
	// As the Keycloak phone authenticator creates them: username without "+", number in phoneNumber.
	customer := &identityv1.User{Id: "c1", Username: "233241234567", Enabled: true, Roles: []string{"User"}, Attributes: attrs("phoneNumber", "+233241234567", "phoneNumberVerified", "true")}
	legacy := &identityv1.User{Id: "c2", Username: "ama", Enabled: true, Roles: []string{"User"}, Attributes: attrs("phone_number", "+233209998888")}
	supplier := &identityv1.User{Id: "s1", Username: "233501112222", Enabled: true, Roles: []string{"Supplier"}, Attributes: attrs("phoneNumber", "+233501112222")}
	service, ctx, list := newAgentTest(t, approved, customer, legacy, supplier)

	find := func(phone string) *identityv1.AgentUserSummary {
		req := connect.NewRequest(&identityv1.FindUserByPhoneRequest{PhoneE164: phone})
		req.Header().Set("Authorization", list.Header().Get("Authorization"))
		resp, err := service.FindUserByPhone(ctx, req)
		if err != nil {
			t.Fatalf("%s: %v", phone, err)
		}
		return resp.GetUser()
	}

	if got := find("+233241234567"); got.GetId() != "c1" || got.GetPhoneE164() != "+233241234567" {
		t.Errorf("phone sign-up account: %v", got)
	}
	if got := find("+233241234567"); !got.GetVerified() || got.GetOnboardedByMe() || got.GetOnboardedAt() != nil {
		t.Errorf("self-registered customer should be verified and not linked to an agent: %v", got)
	}
	if got := find("+233 20 999 8888"); got.GetId() != "c2" || got.GetVerified() {
		t.Errorf("phone_number attribute: %v", got)
	}
	if got := find("+233501112222"); got != nil {
		t.Errorf("non-customer should not be found: %v", got)
	}
	if got := find("+233000000000"); got != nil {
		t.Errorf("unknown number: %v", got)
	}
}

func TestUserPhone(t *testing.T) {
	for _, tc := range []struct {
		user *identityv1.User
		want string
	}{
		{&identityv1.User{Username: "233241234567"}, "+233241234567"},
		{&identityv1.User{Username: "233241234567", Attributes: attrs("phoneNumber", "+233241234567")}, "+233241234567"},
		{&identityv1.User{Username: "kwame"}, "kwame"},
	} {
		if got := userPhone(tc.user); got != tc.want {
			t.Errorf("userPhone(%s) = %q want %q", tc.user.GetUsername(), got, tc.want)
		}
	}
}
