package middleware

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/openkitx403/openkit403-go/pkg/core"
)

// OpenKit403Middleware creates a standard net/http middleware
func OpenKit403Middleware(config *core.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")

			if authHeader == "" {
				// No auth header - send challenge
				headerValue, _, err := core.CreateChallenge(r.Method, r.URL.Path, config, nil)
				if err != nil {
					http.Error(w, "Internal server error", http.StatusInternalServerError)
					return
				}

				w.Header().Set("WWW-Authenticate", headerValue)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(map[string]string{
					"error":  "wallet_auth_required",
					"detail": "Sign the challenge using your Solana wallet and resend the request.",
				})
				return
			}

			// Convert headers to map
			headers := make(map[string]string)
			for k, v := range r.Header {
				if len(v) > 0 {
					headers[k] = v[0]
				}
			}

			// Verify authorization
			result, err := core.VerifyAuthorization(authHeader, r.Method, r.URL.Path, config, headers)
			if err != nil {
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}

			if !result.OK {
				// Invalid auth - send new challenge
				headerValue, _, err := core.CreateChallenge(r.Method, r.URL.Path, config, nil)
				if err != nil {
					http.Error(w, "Internal server error", http.StatusInternalServerError)
					return
				}

				w.Header().Set("WWW-Authenticate", headerValue)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(map[string]string{
					"error":  result.Error,
					"detail": "Authentication failed. Please sign the new challenge.",
				})
				return
			}

			// Success - attach user to context
			ctx := SetUser(r.Context(), &User{
				Address:   result.Address,
				Challenge: result.Challenge,
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GinMiddleware creates a Gin middleware for OpenKit403
func GinMiddleware(config *core.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")

		if authHeader == "" {
			// No auth header - send challenge
			headerValue, _, err := core.CreateChallenge(c.Request.Method, c.Request.URL.Path, config, nil)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
				c.Abort()
				return
			}

			c.Header("WWW-Authenticate", headerValue)
			c.JSON(http.StatusForbidden, gin.H{
				"error":  "wallet_auth_required",
				"detail": "Sign the challenge using your Solana wallet and resend the request.",
			})
			c.Abort()
			return
		}

		// Convert headers to map
		headers := make(map[string]string)
		for k, v := range c.Request.Header {
			if len(v) > 0 {
				headers[k] = v[0]
			}
		}

		// Verify authorization
		result, err := core.VerifyAuthorization(authHeader, c.Request.Method, c.Request.URL.Path, config, headers)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			c.Abort()
			return
		}

		if !result.OK {
			// Invalid auth - send new challenge
			headerValue, _, err := core.CreateChallenge(c.Request.Method, c.Request.URL.Path, config, nil)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
				c.Abort()
				return
			}

			c.Header("WWW-Authenticate", headerValue)
			c.JSON(http.StatusForbidden, gin.H{
				"error":  result.Error,
				"detail": "Authentication failed. Please sign the new challenge.",
			})
			c.Abort()
			return
		}

		// Success - attach user to context
		c.Set("openkitx403_user", &User{
			Address:   result.Address,
			Challenge: result.Challenge,
		})

		c.Next()
	}
}

// GetGinUser retrieves the authenticated user from Gin context
func GetGinUser(c *gin.Context) (*User, bool) {
	user, exists := c.Get("openkitx403_user")
	if !exists {
		return nil, false
	}
	
	u, ok := user.(*User)
	return u, ok
}