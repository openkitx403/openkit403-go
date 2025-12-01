# OpenKitx403 Go Server SDK

HTTP-native wallet authentication for Solana in Go.

## Installation

```bash
go get github.com/openkitx403/openkit403-go@latest
```

## Quick Start

### Standard net/http

```go
package main

import (
    "encoding/json"
    "log"
    "net/http"
    
    "github.com/openkitx403/openkit403-go/pkg/core"
    "github.com/openkitx403/openkit403-go/pkg/middleware"
)

func main() {
    config := &core.Config{
        Audience:         "https://api.example.com",
        Issuer:           "example-server",
        TTLSeconds:       60,
        ClockSkewSeconds: 120,
        ReplayStore:      core.NewInMemoryReplayStore(),
    }

    mux := http.NewServeMux()
    
    mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
        user, ok := middleware.GetUser(r.Context())
        if !ok {
            http.Error(w, "Unauthorized", http.StatusUnauthorized)
            return
        }
        
        json.NewEncoder(w).Encode(map[string]string{
            "wallet": user.Address,
        })
    })

    handler := middleware.OpenKit403Middleware(config)(mux)
    log.Fatal(http.ListenAndServe(":8080", handler))
}
```

### Gin Framework

```go
package main

import (
    "github.com/gin-gonic/gin"
    "github.com/openkitx403/openkit403-go/pkg/core"
    "github.com/openkitx403/openkit403-go/pkg/middleware"
)

func main() {
    r := gin.Default()
    
    config := &core.Config{
        Audience:    "https://api.example.com",
        Issuer:      "example-server",
        ReplayStore: core.NewInMemoryReplayStore(),
    }
    
    protected := r.Group("/")
    protected.Use(middleware.GinMiddleware(config))
    {
        protected.GET("/protected", func(c *gin.Context) {
            user, _ := middleware.GetGinUser(c)
            c.JSON(200, gin.H{"wallet": user.Address})
        })
    }
    
    r.Run(":8080")
}
```

## Configuration

```go
config := &core.Config{
    Audience:         "https://api.example.com",  // Your API base URL
    Issuer:           "my-server",                // Server identifier
    TTLSeconds:       60,                         // Challenge TTL
    ClockSkewSeconds: 120,                        // Allowed time drift
    BindMethodPath:   false,                      // Bind to HTTP method/path
    OriginBinding:    false,                      // Require origin match
    UABinding:        false,                      // Require User-Agent match
    ReplayStore:      core.NewInMemoryReplayStore(), // Replay protection
    TokenGate:        nil,                        // Optional access control
}
```

## Token Gating

```go
config.TokenGate = func(address string) (bool, error) {
    // Check if wallet holds required token
    balance := checkTokenBalance(address)
    return balance > 0, nil
}
```

## Manual Verification

```go
result, err := core.VerifyAuthorization(
    authHeader,
    "GET",
    "/api/resource",
    config,
    headers,
)

if result.OK {
    fmt.Printf("Authenticated: %s\n", result.Address)
}
```

## Publishing to Go Modules

### 1. Initialize Module

```bash
cd openkit403-go
go mod init github.com/openkitx403/openkit403-go
go mod tidy
```

### 2. Commit and Tag

```bash
git add .
git commit -m "Initial release v1.0.0"
git tag v1.0.0
git push origin main
git push origin v1.0.0
```

### 3. Users Install

```bash
go get github.com/openkitx403/openkit403-go@v1.0.0
```

The Go module proxy will automatically fetch your module when users request it.

## Testing

```bash
go test ./pkg/core/...
go test ./pkg/middleware/...
```

## License

MIT