package repositories

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/data/models"
	"github.com/charmmtech/identity/internal/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ReferenceStore keeps the users' reference codes (models.UserReference).
type ReferenceStore struct {
	db *gorm.DB
}

func NewReferenceStore(db *gorm.DB) *ReferenceStore {
	return &ReferenceStore{db: db}
}

func (s *ReferenceStore) postgres() bool { return s.db.Dialector.Name() == "postgres" }

// EnsureSequences creates the Postgres sequence of every prefix. Safe on every boot.
func (s *ReferenceStore) EnsureSequences() error {
	if !s.postgres() {
		return nil
	}
	for _, prefix := range models.AllReferencePrefixes {
		if err := s.db.Exec(fmt.Sprintf(`CREATE SEQUENCE IF NOT EXISTS "%s"`, models.ReferenceSequence(prefix))).Error; err != nil {
			return fmt.Errorf("create %s sequence: %w", prefix, err)
		}
	}
	return nil
}

// Lookup returns the codes of the given users that have one.
func (s *ReferenceStore) Lookup(ctx context.Context, userIDs []string) (map[string]string, error) {
	out := make(map[string]string, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}
	var rows []models.UserReference
	if err := s.db.WithContext(ctx).Where("user_id IN ?", userIDs).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.UserId] = r.Reference
	}
	return out, nil
}

// Assign gives a user a code with the prefix, unless they already have one, and
// returns the user's code. Concurrent calls for the same user return the same code.
func (s *ReferenceStore) Assign(ctx context.Context, userID, prefix string) (string, error) {
	db := s.db.WithContext(ctx)
	var n int64
	if s.postgres() {
		if err := db.Raw("SELECT nextval(?::regclass)", models.ReferenceSequence(prefix)).Scan(&n).Error; err != nil {
			return "", fmt.Errorf("next %s reference: %w", prefix, err)
		}
	} else {
		var refs []string
		if err := db.Model(&models.UserReference{}).Where("prefix = ?", prefix).Pluck("reference", &refs).Error; err != nil {
			return "", err
		}
		for _, r := range refs {
			if v, ok := models.ParseReferenceNumber(prefix, r); ok && v > n {
				n = v
			}
		}
		n++
	}
	row := models.UserReference{UserId: userID, Reference: models.FormatReference(prefix, n), Prefix: prefix}
	if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "user_id"}}, DoNothing: true}).Create(&row).Error; err != nil {
		return "", fmt.Errorf("save %s reference: %w", prefix, err)
	}
	var saved models.UserReference
	if err := db.Where("user_id = ?", userID).First(&saved).Error; err != nil {
		return "", err
	}
	return saved.Reference, nil
}

// referencedRepository decorates the Keycloak repository: every user it returns
// carries its reference code, and users seen for the first time get one.
type referencedRepository struct {
	types.IdentityRepository
	store  *ReferenceStore
	logger *slog.Logger
}

// NewReferencedIdentityRepository wraps inner so returned users carry reference codes.
func NewReferencedIdentityRepository(inner types.IdentityRepository, store *ReferenceStore) types.IdentityRepository {
	return &referencedRepository{IdentityRepository: inner, store: store, logger: slog.Default()}
}

// withReferences fills user.Reference for every user, assigning codes to users
// that have none yet. A failure here never fails the call: the user is returned
// without a code and gets one on a later read.
func (r *referencedRepository) withReferences(ctx context.Context, users ...*identityv1.User) {
	ids := make([]string, 0, len(users))
	for _, u := range users {
		if u != nil && u.GetId() != "" {
			ids = append(ids, u.GetId())
		}
	}
	known, err := r.store.Lookup(ctx, ids)
	if err != nil {
		r.logger.Warn("reference lookup failed", "error", err)
		return
	}
	for _, u := range users {
		if u == nil || u.GetId() == "" {
			continue
		}
		if ref, ok := known[u.GetId()]; ok {
			u.Reference = ref
			continue
		}
		roles := u.GetRoles()
		if len(roles) == 0 {
			// List calls don't always load roles; fetch them once to classify the user.
			full, err := r.IdentityRepository.GetUser(ctx, u.GetId())
			if err != nil {
				r.logger.Warn("reference: load user roles failed", "user", u.GetId(), "error", err)
				continue
			}
			roles = full.GetRoles()
		}
		prefix := models.ReferencePrefixForRoles(roles)
		if prefix == "" {
			continue
		}
		ref, err := r.store.Assign(ctx, u.GetId(), prefix)
		if err != nil {
			r.logger.Warn("reference assign failed", "user", u.GetId(), "error", err)
			continue
		}
		u.Reference = ref
	}
}

func (r *referencedRepository) GetUser(ctx context.Context, id string) (*identityv1.User, error) {
	u, err := r.IdentityRepository.GetUser(ctx, id)
	if err == nil {
		r.withReferences(ctx, u)
	}
	return u, err
}

// VerifyUserAccessToken passes through to Keycloak. The agent onboarding checks for it with a
// type assertion, which an embedded interface does not satisfy, so it has to be spelled out.
func (r *referencedRepository) VerifyUserAccessToken(ctx context.Context, accessToken string) (string, error) {
	verifier, ok := r.IdentityRepository.(interface {
		VerifyUserAccessToken(context.Context, string) (string, error)
	})
	if !ok {
		return "", fmt.Errorf("customer token verification is not configured")
	}
	return verifier.VerifyUserAccessToken(ctx, accessToken)
}

func (r *referencedRepository) ListUsers(ctx context.Context, req *identityv1.ListUsersRequest) ([]*identityv1.User, error) {
	users, err := r.IdentityRepository.ListUsers(ctx, req)
	if err == nil {
		r.withReferences(ctx, users...)
	}
	return users, err
}

func (r *referencedRepository) CreateUser(ctx context.Context, req *identityv1.CreateUserRequest) (*identityv1.User, error) {
	u, err := r.IdentityRepository.CreateUser(ctx, req)
	if err == nil {
		r.withReferences(ctx, u)
	}
	return u, err
}

func (r *referencedRepository) UpdateUser(ctx context.Context, req *identityv1.UpdateUserRequest) (*identityv1.User, error) {
	u, err := r.IdentityRepository.UpdateUser(ctx, req)
	if err == nil {
		r.withReferences(ctx, u)
	}
	return u, err
}

func (r *referencedRepository) SetUserEnabled(ctx context.Context, id string, enabled bool) (*identityv1.User, error) {
	u, err := r.IdentityRepository.SetUserEnabled(ctx, id, enabled)
	if err == nil {
		r.withReferences(ctx, u)
	}
	return u, err
}

func (r *referencedRepository) UpdateOwnProfile(ctx context.Context, userID string, change types.ProfileChange) (*identityv1.User, error) {
	u, err := r.IdentityRepository.UpdateOwnProfile(ctx, userID, change)
	if err == nil {
		r.withReferences(ctx, u)
	}
	return u, err
}

// BackfillReferences gives every existing Keycloak user without a code one,
// oldest account first, so existing users are numbered in sign-up order.
// On Postgres an advisory lock keeps replicas from running it twice at once. The lock belongs to
// the transaction that saves the codes, because behind PgBouncer a session is shared: a session
// lock could be taken on one connection and never released on it.
func BackfillReferences(ctx context.Context, inner types.IdentityRepository, store *ReferenceStore) (int, error) {
	const pageSize = 100
	var all []*identityv1.User
	for page := int32(0); ; page++ {
		users, err := inner.ListUsers(ctx, &identityv1.ListUsersRequest{Page: &commonv1.PageRequest{Page: page, Limit: pageSize}})
		if err != nil {
			return 0, err
		}
		all = append(all, users...)
		if len(users) < pageSize {
			break
		}
		if page > 10000 {
			return 0, errors.New("too many user pages")
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		ti, tj := createdAt(all[i]), createdAt(all[j])
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return all[i].GetId() < all[j].GetId()
	})

	ids := make([]string, len(all))
	for i, u := range all {
		ids[i] = u.GetId()
	}
	known, err := store.Lookup(ctx, ids)
	if err != nil {
		return 0, err
	}
	// Ask Keycloak for the roles first, so the transaction below stays short.
	type missingUser struct{ id, prefix string }
	var missing []missingUser
	for _, u := range all {
		if _, ok := known[u.GetId()]; ok || u.GetId() == "" {
			continue
		}
		full, err := inner.GetUser(ctx, u.GetId())
		if err != nil {
			return 0, err
		}
		if prefix := models.ReferencePrefixForRoles(full.GetRoles()); prefix != "" {
			missing = append(missing, missingUser{id: u.GetId(), prefix: prefix})
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}

	assigned := 0
	err = store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		locked := NewReferenceStore(tx)
		if locked.postgres() {
			var got bool
			if err := tx.Raw("SELECT pg_try_advisory_xact_lock(hashtext('identity:user-reference-backfill'))").Scan(&got).Error; err != nil {
				return err
			}
			if !got {
				return nil // another replica is on it
			}
		}
		// Some may have got a code while Keycloak was answering.
		ids := make([]string, len(missing))
		for i, m := range missing {
			ids[i] = m.id
		}
		known, err := locked.Lookup(ctx, ids)
		if err != nil {
			return err
		}
		for _, m := range missing {
			if _, ok := known[m.id]; ok {
				continue
			}
			if _, err := locked.Assign(ctx, m.id, m.prefix); err != nil {
				return err
			}
			assigned++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return assigned, nil
}

func createdAt(u *identityv1.User) time.Time {
	if u.GetCreatedAt() == nil {
		return time.Time{}
	}
	return u.GetCreatedAt().AsTime()
}

// GetUsersByID adds reference codes to the batch read, when the wrapped repository has one.
func (r *referencedRepository) GetUsersByID(ctx context.Context, ids []string) ([]*identityv1.User, error) {
	batch, ok := r.IdentityRepository.(types.UsersByIDReader)
	if !ok {
		return nil, fmt.Errorf("batch user reads are not supported")
	}
	users, err := batch.GetUsersByID(ctx, ids)
	if err == nil {
		r.withReferences(ctx, users...)
	}
	return users, err
}
