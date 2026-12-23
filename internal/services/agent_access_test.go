package services

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"buf.build/gen/go/charmmtech/partners/connectrpc/go/charmmtech/partners/v1/partnersv1connect"
	partnersv1 "buf.build/gen/go/charmmtech/partners/protocolbuffers/go/charmmtech/partners/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/types"
	"github.com/charmmtech/nextools"
)

// fakePartners answers ListMyPartnerProfiles like the partners service does for the caller.
type fakePartners struct {
	partnersv1connect.UnimplementedPartnerServiceHandler
	statuses []partnersv1.PartnerStatus
	err      error
	got      http.Header
	gotType  partnersv1.PartnerType
}

func (f *fakePartners) ListMyPartnerProfiles(_ context.Context, in *connect.Request[partnersv1.ListMyPartnerProfilesRequest]) (*connect.Response[partnersv1.ListMyPartnerProfilesResponse], error) {
	f.got, f.gotType = in.Header().Clone(), in.Msg.GetType()
	if f.err != nil {
		return nil, f.err
	}
	resp := &partnersv1.ListMyPartnerProfilesResponse{}
	for _, status := range f.statuses {
		resp.Profiles = append(resp.Profiles, &partnersv1.PartnerProfile{Status: status, Type: in.Msg.GetType()})
	}
	return connect.NewResponse(resp), nil
}

// fakeUsers pages through its users like Keycloak: at most 100 without a page size.
type fakeUsers struct {
	types.IdentityRepository
	users []*identityv1.User
}

func (f *fakeUsers) GetUser(_ context.Context, id string) (*identityv1.User, error) {
	for _, user := range f.users {
		if user.GetId() == id {
			return user, nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, errors.New("user not found"))
}

func (f *fakeUsers) ListUsers(_ context.Context, req *identityv1.ListUsersRequest) ([]*identityv1.User, error) {
	first, limit := 0, 100
	if req.GetPage().GetLimit() > 0 {
		limit = int(req.GetPage().GetLimit())
		first = int(req.GetPage().GetPage()) * limit
	}
	first = min(first, len(f.users))
	return f.users[first:min(first+limit, len(f.users))], nil
}

func newAgentTest(t *testing.T, partners *fakePartners, users ...*identityv1.User) (types.IdentityService, context.Context, *connect.Request[identityv1.ListMyOnboardedUsersRequest]) {
	t.Helper()
	_, handler := partnersv1connect.NewPartnerServiceHandler(partners)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	// The Keycloak copy of the status is stale, as it was when an approved agent was refused.
	agent := &identityv1.User{Id: "agent-1", Enabled: true, Roles: []string{"Agent"}, Attributes: attrs("account_status", "pending")}
	repo := &fakeUsers{users: append([]*identityv1.User{agent}, users...)}
	service := NewIdentityService(repo, NewPartnersAgentApprover(partnersv1connect.NewPartnerServiceClient(server.Client(), server.URL)))

	claims := &nextools.Claims{Id: "agent-1", Country: "GH"}
	claims.RealmAccess.Roles = []string{"Agent"}
	req := connect.NewRequest(&identityv1.ListMyOnboardedUsersRequest{})
	req.Header().Set("Authorization", "Bearer agent-token")
	return service, context.WithValue(context.Background(), nextools.ContextKeyUser, claims), req
}

func TestApprovedAgentListsUsersDespiteStaleKeycloakStatus(t *testing.T) {
	partners := &fakePartners{statuses: []partnersv1.PartnerStatus{partnersv1.PartnerStatus_PARTNER_STATUS_APPROVED}}
	customer := &identityv1.User{Id: "c1", Enabled: true, Roles: []string{"User"}, Attributes: attrs(onboardedByAgentAttribute, "agent-1")}
	other := &identityv1.User{Id: "c2", Enabled: true, Roles: []string{"User"}, Attributes: attrs(onboardedByAgentAttribute, "agent-2")}
	service, ctx, req := newAgentTest(t, partners, customer, other)

	resp, err := service.ListMyOnboardedUsers(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetUsers()) != 1 || resp.GetUsers()[0].GetId() != "c1" {
		t.Errorf("users = %v", resp.GetUsers())
	}
	if partners.got.Get("Authorization") != "Bearer agent-token" || partners.got.Get("x-country-iso2") != "GH" {
		t.Errorf("headers sent to partners = %v", partners.got)
	}
	if partners.gotType != partnersv1.PartnerType_PARTNER_TYPE_AGENT {
		t.Errorf("type sent to partners = %v", partners.gotType)
	}
}

func TestUnapprovedAgentIsRefused(t *testing.T) {
	for want, statuses := range map[string][]partnersv1.PartnerStatus{
		"no agent profile": nil,
		"is pending":       {partnersv1.PartnerStatus_PARTNER_STATUS_PENDING},
		"is rejected":      {partnersv1.PartnerStatus_PARTNER_STATUS_REJECTED},
		"is suspended":     {partnersv1.PartnerStatus_PARTNER_STATUS_SUSPENDED},
		"is deactivated":   {partnersv1.PartnerStatus_PARTNER_STATUS_DEACTIVATED},
	} {
		service, ctx, req := newAgentTest(t, &fakePartners{statuses: statuses})
		_, err := service.ListMyOnboardedUsers(ctx, req)
		if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestPartnersFailureIsNotReportedAsMissingApproval(t *testing.T) {
	for from, want := range map[connect.Code]connect.Code{
		connect.CodeInternal:         connect.CodeUnavailable,
		connect.CodePermissionDenied: connect.CodeUnavailable,
		connect.CodeUnauthenticated:  connect.CodeUnauthenticated,
	} {
		service, ctx, req := newAgentTest(t, &fakePartners{err: connect.NewError(from, errors.New("boom"))})
		_, err := service.ListMyOnboardedUsers(ctx, req)
		if connect.CodeOf(err) != want || strings.Contains(err.Error(), "approved agent access is required") {
			t.Errorf("%v: err = %v, want code %v", from, err, want)
		}
	}
}

func TestOnboardedUsersBeyondKeycloaksDefaultPage(t *testing.T) {
	var users []*identityv1.User
	for i := range 250 {
		user := &identityv1.User{Id: fmt.Sprintf("c%d", i), Enabled: true, Roles: []string{"User"}}
		if i%50 == 49 {
			user.Attributes = attrs(onboardedByAgentAttribute, "agent-1")
		}
		users = append(users, user)
	}
	partners := &fakePartners{statuses: []partnersv1.PartnerStatus{partnersv1.PartnerStatus_PARTNER_STATUS_APPROVED}}
	service, ctx, req := newAgentTest(t, partners, users...)
	resp, err := service.ListMyOnboardedUsers(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetUsers()) != 5 || resp.GetPagination().GetTotalItems() != 5 {
		t.Errorf("got %d users, total %d, want 5", len(resp.GetUsers()), resp.GetPagination().GetTotalItems())
	}
}
