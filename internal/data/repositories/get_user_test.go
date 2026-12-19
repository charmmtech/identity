package repositories

import (
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/Nerzal/gocloak/v13"
)

func TestUserLookupErrorMapsKeycloakNotFound(t *testing.T) {
	repository := &keycloakRepository{}
	err := repository.userLookupError(&gocloak.APIError{
		Code:    http.StatusNotFound,
		Message: "synthetic missing user",
	})
	if got := connect.CodeOf(err); got != connect.CodeNotFound {
		t.Fatalf("user lookup error code = %s, want %s (error: %v)", got, connect.CodeNotFound, err)
	}
}
