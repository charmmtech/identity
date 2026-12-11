package servers

import (
	"context"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
)

func (server *identityServer) GetMyProfile(ctx context.Context, req *connect.Request[identityv1.GetMyProfileRequest]) (*connect.Response[identityv1.GetMyProfileResponse], error) {
	resp, err := server.service.GetMyProfile(ctx, req)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (server *identityServer) UpdateMyProfile(ctx context.Context, req *connect.Request[identityv1.UpdateMyProfileRequest]) (*connect.Response[identityv1.UpdateMyProfileResponse], error) {
	resp, err := server.service.UpdateMyProfile(ctx, req)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (server *identityServer) GetMyProfileCompletion(ctx context.Context, req *connect.Request[identityv1.GetMyProfileCompletionRequest]) (*connect.Response[identityv1.GetMyProfileCompletionResponse], error) {
	resp, err := server.service.GetMyProfileCompletion(ctx, req)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}
