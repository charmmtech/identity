package repositories

import (
	"context"
	"testing"
	"time"

	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/data/models"
	"github.com/charmmtech/identity/internal/types"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// fakeKeycloak serves a fixed set of users; ListUsers leaves roles out like the real one.
type fakeKeycloak struct {
	types.IdentityRepository
	users []*identityv1.User
}

func (f *fakeKeycloak) find(id string) *identityv1.User {
	for _, u := range f.users {
		if u.Id == id {
			return proto.Clone(u).(*identityv1.User)
		}
	}
	return nil
}

func (f *fakeKeycloak) GetUser(_ context.Context, id string) (*identityv1.User, error) {
	return f.find(id), nil
}

func (f *fakeKeycloak) ListUsers(_ context.Context, req *identityv1.ListUsersRequest) ([]*identityv1.User, error) {
	first := int(req.GetPage().GetPage() * req.GetPage().GetLimit())
	var out []*identityv1.User
	for i := first; i < len(f.users) && (req.GetPage().GetLimit() == 0 || i < first+int(req.GetPage().GetLimit())); i++ {
		u := proto.Clone(f.users[i]).(*identityv1.User)
		u.Roles = nil
		out = append(out, u)
	}
	return out, nil
}

func user(id string, minutes int, roles ...string) *identityv1.User {
	return &identityv1.User{Id: id, Roles: roles, CreatedAt: timestamppb.New(time.Date(2026, 1, 1, 0, minutes, 0, 0, time.UTC))}
}

func TestUserReferences(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.UserReference{}); err != nil {
		t.Fatal(err)
	}
	store := NewReferenceStore(db)
	kc := &fakeKeycloak{users: []*identityv1.User{
		user("c2", 5, "User"),
		user("a1", 3, "Agent", "User"),
		user("c1", 1, "User", "default-roles-charmm"),
		user("s1", 2, "Supplier"),
		user("m1", 4, "Country Manager"),
		user("new", 6), // no roles yet
	}}
	ctx := context.Background()
	n, err := BackfillReferences(ctx, kc, store)
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Fatalf("assigned %d, want 5", n)
	}
	refs, _ := store.Lookup(ctx, []string{"c1", "c2", "a1", "s1", "m1", "new"})
	want := map[string]string{"c1": "USR-000001", "c2": "USR-000002", "a1": "AGT-000001", "s1": "PTN-000001", "m1": "STF-000001"}
	for id, ref := range want {
		if refs[id] != ref {
			t.Errorf("%s: got %q want %q", id, refs[id], ref)
		}
	}
	if _, ok := refs["new"]; ok {
		t.Error("user without roles should not get a code yet")
	}

	// Reads fill the code in; a user who now has a role gets one on first read.
	repo := NewReferencedIdentityRepository(kc, store)
	kc.users[5].Roles = []string{"User"}
	users, err := repo.ListUsers(ctx, &identityv1.ListUsersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range users {
		got[u.Id] = u.Reference
	}
	if got["new"] != "USR-000003" || got["a1"] != "AGT-000001" {
		t.Fatalf("list refs = %v", got)
	}
	u, _ := repo.GetUser(ctx, "new")
	if u.Reference != "USR-000003" {
		t.Fatalf("stable reference, got %q", u.Reference)
	}
	// A second backfill changes nothing.
	if n, err := BackfillReferences(ctx, kc, store); err != nil || n != 0 {
		t.Fatalf("second backfill: %d %v", n, err)
	}
}

type fakeVerifyingKeycloak struct{ fakeKeycloak }

func (f *fakeVerifyingKeycloak) VerifyUserAccessToken(_ context.Context, token string) (string, error) {
	return "sub-of-" + token, nil
}

func TestReferencedRepositoryPassesTokenVerificationThrough(t *testing.T) {
	repo := NewReferencedIdentityRepository(&fakeVerifyingKeycloak{}, nil)
	verifier, ok := repo.(interface {
		VerifyUserAccessToken(context.Context, string) (string, error)
	})
	if !ok {
		t.Fatal("wrapped repository does not offer VerifyUserAccessToken")
	}
	if sub, err := verifier.VerifyUserAccessToken(context.Background(), "abc"); err != nil || sub != "sub-of-abc" {
		t.Fatalf("got %q, %v", sub, err)
	}
}
