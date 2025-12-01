package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/openkitx403/openkit403-go/pkg/core"
	"github.com/openkitx403/openkit403-go/pkg/middleware"
)

func main() {
	// Configure OpenKit403
	config := &core.Config{
		Audience:         "https://api.example.com",
		Issuer:           "example-server",
		TTLSeconds:       60,
		ClockSkewSeconds: 120,
		ReplayStore:      core.NewInMemoryReplayStore(),
	}

	// Create router
	mux := http.NewServeMux()

	// Public endpoint
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "This is a public endpoint",
		})
	})

	// Protected endpoint
	protectedMux := http.NewServeMux()
	protectedMux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		user, ok := middleware.GetUser(r.Context())
		if !ok {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"message": "This is a protected endpoint",
			"wallet":  user.Address,
		})
	})

	// Apply middleware to protected routes
	mux.Handle("/protected", middleware.OpenKit403Middleware(config)(protectedMux))

	// Start server
	log.Println("Server starting on :8080")
	log.Println("Public endpoint: http://localhost:8080/public")
	log.Println("Protected endpoint: http://localhost:8080/protected")
	
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatal(err)
	}
}