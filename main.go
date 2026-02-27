package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"auth-service/handlers"
	"auth-service/middleware"
	"auth-service/store"
)

func main() {
	// Built-in health check for Docker HEALTHCHECK (scratch has no curl/wget)
	if len(os.Args) > 1 && os.Args[1] == "-health" {
		port := os.Getenv("PORT")
		if port == "" {
			port = "9090"
		}
		resp, err := http.Get("http://localhost:" + port + "/health")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		fmt.Println("ok")
		os.Exit(0)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "9090"
	}

	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		jwtSecret = "super-secret-key-change-in-production"
	}

	db := store.NewMemoryStore()
	h := handlers.NewAuthHandler(db, jwtSecret)
	mw := middleware.NewAuthMiddleware(jwtSecret)

	mux := http.NewServeMux()

	// Home — API documentation
	mux.HandleFunc("GET /", handlers.DocsHandler)

	// === Cookie-based auth (for web apps) ===
	mux.HandleFunc("POST /api/auth/register", h.Register)
	mux.HandleFunc("POST /api/auth/login", h.Login)
	mux.HandleFunc("POST /api/auth/refresh", h.RefreshToken)
	mux.Handle("POST /api/auth/logout", mw.Authenticate(http.HandlerFunc(h.Logout)))
	mux.Handle("GET /api/auth/me", mw.Authenticate(http.HandlerFunc(h.Me)))
	mux.Handle("PUT /api/auth/password", mw.Authenticate(http.HandlerFunc(h.ChangePassword)))

	// === Token-based auth (for APIs & mobile) ===
	mux.HandleFunc("POST /api/token/signup", h.TokenRegister)
	mux.HandleFunc("POST /api/token/login", h.TokenLogin)
	mux.HandleFunc("POST /api/token/refresh", h.TokenRefresh)
	mux.Handle("POST /api/token/logout", mw.Authenticate(http.HandlerFunc(h.TokenLogout)))
	mux.Handle("GET /api/token/me", mw.Authenticate(http.HandlerFunc(h.Me)))
	mux.Handle("PUT /api/token/password", mw.Authenticate(http.HandlerFunc(h.ChangePassword)))

	// Health check
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	log.Printf("Auth service starting on port %s", port)
	if err := http.ListenAndServe(":"+port, mux); err != nil {
		log.Fatalf("Server failed to start: %v", err)
	}
}
