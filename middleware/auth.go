package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"auth-service/models"
)

type AuthMiddleware struct {
	jwtSecret []byte
}

func NewAuthMiddleware(secret string) *AuthMiddleware {
	return &AuthMiddleware{
		jwtSecret: []byte(secret),
	}
}

// Authenticate checks for a valid access token in:
//  1. Cookie "access_token" (cookie-based flow)
//  2. Authorization: Bearer <token> header (token-based flow)
func (m *AuthMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tokenStr string

		// 1. Try cookie first
		if cookie, err := r.Cookie("access_token"); err == nil && cookie.Value != "" {
			tokenStr = cookie.Value
		}

		// 2. Fall back to Authorization header
		if tokenStr == "" {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeMiddlewareError(w, http.StatusUnauthorized, "auth_error", "Missing authentication (cookie or Authorization header)")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
				writeMiddlewareError(w, http.StatusUnauthorized, "auth_error", "Invalid authorization header format. Use: Bearer <token>")
				return
			}
			tokenStr = parts[1]
		}

		token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, jwt.ErrSignatureInvalid
			}
			return m.jwtSecret, nil
		})

		if err != nil || !token.Valid {
			writeMiddlewareError(w, http.StatusUnauthorized, "auth_error", "Invalid or expired token")
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			writeMiddlewareError(w, http.StatusUnauthorized, "auth_error", "Invalid token claims")
			return
		}

		typ, _ := claims["typ"].(string)
		if typ != "access" {
			writeMiddlewareError(w, http.StatusUnauthorized, "auth_error", "Invalid token type")
			return
		}

		userID, _ := claims["sub"].(string)
		if userID == "" {
			writeMiddlewareError(w, http.StatusUnauthorized, "auth_error", "Invalid token subject")
			return
		}

		ctx := context.WithValue(r.Context(), "userID", userID)
		ctx = context.WithValue(ctx, "token", tokenStr)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeMiddlewareError(w http.ResponseWriter, status int, errType, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(models.ErrorResponse{
		Error:   errType,
		Message: message,
	})
}
