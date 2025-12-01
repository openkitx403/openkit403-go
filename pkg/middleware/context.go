package middleware

import (
	"context"

	"github.com/openkitx403/openkit403-go/pkg/core"
)

type contextKey string

const userContextKey contextKey = "openkitx403_user"

// User represents an authenticated OpenKitx403 user
type User struct {
	Address   string
	Challenge *core.Challenge
}

// SetUser sets the user in the context
func SetUser(ctx context.Context, user *User) context.Context {
	return context.WithValue(ctx, userContextKey, user)
}

// GetUser retrieves the user from the context
func GetUser(ctx context.Context) (*User, bool) {
	user, ok := ctx.Value(userContextKey).(*User)
	return user, ok
}