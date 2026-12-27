package services

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/types"
)

const maxUsersByIds = 200

// GetUsersByIds lets staff screens name many accounts in one call. Without roles and groups each
// account costs one Keycloak read instead of three, and they share one admin token.
func (service *identityService) GetUsersByIds(ctx context.Context, in *connect.Request[identityv1.GetUsersByIdsRequest]) (*identityv1.GetUsersByIdsResponse, error) {
	claims, err := limitedManager(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(in.Msg.GetIds()))
	seen := map[string]bool{}
	for _, id := range in.Msg.GetIds() {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) > maxUsersByIds {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("ask for at most 200 accounts at a time"))
	}

	var users []*identityv1.User
	if batch, ok := service.repository.(types.UsersByIDReader); ok {
		if users, err = batch.GetUsersByID(ctx, ids); err != nil {
			return nil, err
		}
	} else {
		for _, id := range ids {
			user, err := service.repository.GetUser(ctx, id)
			if connect.CodeOf(err) == connect.CodeNotFound {
				continue
			}
			if err != nil {
				return nil, err
			}
			users = append(users, user)
		}
	}

	visible := make([]*identityv1.User, 0, len(users))
	for _, user := range users {
		if canSee(claims, user) {
			visible = append(visible, user)
		}
	}
	return &identityv1.GetUsersByIdsResponse{Users: visible}, nil
}
