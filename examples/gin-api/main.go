package main

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/openkitx403/openkit403-go/pkg/core"
	"github.com/openkitx403/openkit403-go/pkg/middleware"
)

func main() {
	r := gin.Default()

	// Configure OpenKit403
	config := &core.Config{
		Audience:         "https://api.example.com",
		Issuer:           "example-server",
		TTLSeconds:       60,
		ClockSkewSeconds: 120,
		ReplayStore:      core.NewInMemoryReplayStore(),
	}

	// Public endpoint
	r.GET("/public", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "This is a public endpoint",
		})
	})

	// Protected routes group
	protected := r.Group("/")
	protected.Use(middleware.GinMiddleware(config))
	{
		protected.GET("/protected", func(c *gin.Context) {
			user, ok := middleware.GetGinUser(c)
			if !ok {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"message": "This is a protected endpoint",
				"wallet":  user.Address,
			})
		})

		protected.POST("/create", func(c *gin.Context) {
			user, ok := middleware.GetGinUser(c)
			if !ok {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
				return
			}

			var body map[string]interface{}
			if err := c.BindJSON(&body); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"message": "Resource created",
				"wallet":  user.Address,
				"data":    body,
			})
		})
	}

	log.Println("Server starting on :8080")
	log.Println("Public endpoint: http://localhost:8080/public")
	log.Println("Protected endpoint: http://localhost:8080/protected")
	
	if err := r.Run(":8080"); err != nil {
		log.Fatal(err)
	}
}