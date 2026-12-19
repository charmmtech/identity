package repositories

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"github.com/Nerzal/gocloak/v13"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
)

func TestListUsersFilters(t *testing.T) {
	tests := []struct {
		name       string
		req        *identityv1.ListUsersRequest
		wantRoles  []string
		wantGroups []string
	}{
		{"empty", &identityv1.ListUsersRequest{}, []string{}, []string{}},
		{"legacy single values", &identityv1.ListUsersRequest{Role: "Root", GroupId: "g1"}, []string{"Root"}, []string{"g1"}},
		{"slices", &identityv1.ListUsersRequest{Roles: []string{"Root", "Country Manager"}, GroupIds: []string{"g1", "g2"}}, []string{"Root", "Country Manager"}, []string{"g1", "g2"}},
		{"merged and deduped", &identityv1.ListUsersRequest{Role: "Root", Roles: []string{"Supplier", "Root", ""}, GroupId: "g2", GroupIds: []string{"g1", "g2"}}, []string{"Supplier", "Root"}, []string{"g1", "g2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roles, groups := listUsersFilters(tt.req)
			if !reflect.DeepEqual(roles, tt.wantRoles) || !reflect.DeepEqual(groups, tt.wantGroups) {
				t.Fatalf("got roles=%v groups=%v, want roles=%v groups=%v", roles, groups, tt.wantRoles, tt.wantGroups)
			}
		})
	}
}

func TestPaginate(t *testing.T) {
	items := []int{0, 1, 2, 3, 4}
	tests := []struct {
		name string
		page *commonv1.PageRequest
		want []int
	}{
		{"nil page", nil, items},
		{"zero limit", &commonv1.PageRequest{Page: 1}, items},
		{"first page", &commonv1.PageRequest{Page: 0, Limit: 2}, []int{0, 1}},
		{"last partial page", &commonv1.PageRequest{Page: 2, Limit: 2}, []int{4}},
		{"past the end", &commonv1.PageRequest{Page: 3, Limit: 2}, []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := paginate(items, tt.page); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// fakeKeycloakServer serves the admin endpoints usersMatching calls.
func fakeKeycloakServer(t *testing.T) *httptest.Server {
	t.Helper()
	user := func(id string, full bool) map[string]any {
		u := map[string]any{"id": id, "username": id}
		if full {
			u["attributes"] = map[string][]string{"country": {"NG"}}
		}
		return u
	}
	routes := map[string]any{
		// Direct holders come back brief (no attributes) and must be loaded in full.
		"/admin/realms/test/roles/Root/users":                []any{user("root-direct", false)},
		"/admin/realms/test/roles/Root/groups":               []any{map[string]any{"id": "roots"}},
		"/admin/realms/test/roles/Country Manager/users":     []any{},
		"/admin/realms/test/roles/Country Manager/groups":    []any{map[string]any{"id": "country-managers"}},
		"/admin/realms/test/groups/roots/members":            []any{user("root-direct", true), user("root-member", true)},
		"/admin/realms/test/groups/country-managers/members": []any{user("cm-1", true), user("shared", true)},
		"/admin/realms/test/groups/suppliers/members":        []any{user("shared", true), user("supplier-1", true)},
		"/admin/realms/test/users/root-direct":               user("root-direct", true),
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/users") || strings.HasSuffix(r.URL.Path, "/members") {
			if first := r.URL.Query().Get("first"); first != "" && first != "0" {
				body = []any{}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
}

func TestUsersMatching(t *testing.T) {
	server := fakeKeycloakServer(t)
	defer server.Close()
	repository := &keycloakRepository{client: gocloak.NewClient(server.URL), realm: "test"}

	users, err := repository.usersMatching(context.Background(), "token",
		[]string{"Root", "Country Manager"}, []string{"suppliers"})
	if err != nil {
		t.Fatal(err)
	}

	var ids []string
	for _, user := range users {
		ids = append(ids, gocloak.PString(user.ID))
		if user.Attributes == nil {
			t.Errorf("user %s was returned without attributes", gocloak.PString(user.ID))
		}
	}
	want := []string{"root-direct", "root-member", "cm-1", "shared", "supplier-1"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("got %v, want %v", ids, want)
	}
}

func TestUsersMatchingGroupsOnly(t *testing.T) {
	server := fakeKeycloakServer(t)
	defer server.Close()
	repository := &keycloakRepository{client: gocloak.NewClient(server.URL), realm: "test"}

	users, err := repository.usersMatching(context.Background(), "token", nil, []string{"suppliers", "roots"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, user := range users {
		ids = append(ids, gocloak.PString(user.ID))
	}
	want := []string{"shared", "supplier-1", "root-direct", "root-member"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("got %v, want %v", ids, want)
	}
}
