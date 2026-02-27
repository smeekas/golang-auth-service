package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"auth-service/models"
	"auth-service/store"
)

const (
	accessTokenDuration  = 15 * time.Minute
	refreshTokenDuration = 7 * 24 * time.Hour
	accessCookieName     = "access_token"
	refreshCookieName    = "refresh_token"
)

type AuthHandler struct {
	store     *store.MemoryStore
	jwtSecret []byte
}

func NewAuthHandler(s *store.MemoryStore, secret string) *AuthHandler {
	return &AuthHandler{
		store:     s,
		jwtSecret: []byte(secret),
	}
}

// ===========================
// Cookie-based auth handlers
// ===========================

// Register handles user registration (cookie-based)
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	user, err := h.registerUser(r)
	if err != nil {
		err.WriteTo(w)
		return
	}

	if err := h.setAuthCookies(w, user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
		return
	}

	writeJSON(w, http.StatusCreated, models.UserResponse{
		ID: user.ID, Email: user.Email, Username: user.Username,
		CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt,
	})
}

// Login handles user authentication (cookie-based)
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	user, err := h.authenticateUser(r)
	if err != nil {
		err.WriteTo(w)
		return
	}

	if err := h.setAuthCookies(w, user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
		return
	}

	writeJSON(w, http.StatusOK, models.UserResponse{
		ID: user.ID, Email: user.Email, Username: user.Username,
		CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt,
	})
}

// Logout clears cookies and blacklists the token (cookie-based)
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	tokenStr := r.Context().Value("token").(string)
	userID := r.Context().Value("userID").(string)

	h.blacklistAccessToken(tokenStr)
	h.store.RevokeAllRefreshTokensForUser(userID)

	// Clear cookies
	http.SetCookie(w, &http.Cookie{
		Name: accessCookieName, Value: "", Path: "/",
		MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name: refreshCookieName, Value: "", Path: "/api/auth/refresh",
		MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})

	writeJSON(w, http.StatusOK, map[string]string{"message": "Successfully logged out"})
}

// RefreshToken refreshes using cookie (cookie-based)
func (h *AuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	// Try cookie first
	cookie, cookieErr := r.Cookie(refreshCookieName)
	var refreshToken string

	if cookieErr == nil && cookie.Value != "" {
		refreshToken = cookie.Value
	} else {
		// Fall back to JSON body
		var req models.RefreshRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RefreshToken == "" {
			writeError(w, http.StatusBadRequest, "validation_error", "Refresh token is required (cookie or body)")
			return
		}
		refreshToken = req.RefreshToken
	}

	userID, err := h.store.GetRefreshTokenUserID(refreshToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "auth_error", "Invalid or expired refresh token")
		return
	}

	h.store.RevokeRefreshToken(refreshToken)

	if err := h.setAuthCookies(w, userID); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "Tokens refreshed"})
}

// ===========================
// Header-based auth handlers
// ===========================

// TokenRegister handles registration (header/token-based)
func (h *AuthHandler) TokenRegister(w http.ResponseWriter, r *http.Request) {
	user, err := h.registerUser(r)
	if err != nil {
		err.WriteTo(w)
		return
	}

	authResp, genErr := h.generateTokenPair(user.ID)
	if genErr != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
		return
	}

	writeJSON(w, http.StatusCreated, authResp)
}

// TokenLogin handles login (header/token-based)
func (h *AuthHandler) TokenLogin(w http.ResponseWriter, r *http.Request) {
	user, err := h.authenticateUser(r)
	if err != nil {
		err.WriteTo(w)
		return
	}

	authResp, genErr := h.generateTokenPair(user.ID)
	if genErr != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
		return
	}

	writeJSON(w, http.StatusOK, authResp)
}

// TokenRefresh refreshes using JSON body (header/token-based)
func (h *AuthHandler) TokenRefresh(w http.ResponseWriter, r *http.Request) {
	var req models.RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	if req.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "Refresh token is required")
		return
	}

	userID, err := h.store.GetRefreshTokenUserID(req.RefreshToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "auth_error", "Invalid or expired refresh token")
		return
	}

	h.store.RevokeRefreshToken(req.RefreshToken)

	authResp, genErr := h.generateTokenPair(userID)
	if genErr != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
		return
	}

	writeJSON(w, http.StatusOK, authResp)
}

// TokenLogout blacklists token (header/token-based)
func (h *AuthHandler) TokenLogout(w http.ResponseWriter, r *http.Request) {
	tokenStr := r.Context().Value("token").(string)
	userID := r.Context().Value("userID").(string)

	h.blacklistAccessToken(tokenStr)
	h.store.RevokeAllRefreshTokensForUser(userID)

	writeJSON(w, http.StatusOK, map[string]string{"message": "Successfully logged out"})
}

// ===========================
// Shared protected handlers
// ===========================

// Me returns the current authenticated user's profile
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value("userID").(string)

	user, err := h.store.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}

	writeJSON(w, http.StatusOK, models.UserResponse{
		ID: user.ID, Email: user.Email, Username: user.Username,
		CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt,
	})
}

// ChangePassword updates the user's password
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value("userID").(string)

	var req models.ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	if req.OldPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "Old and new passwords are required")
		return
	}

	if len(req.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "validation_error", "New password must be at least 8 characters")
		return
	}

	user, err := h.store.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(req.OldPassword)); err != nil {
		writeError(w, http.StatusUnauthorized, "auth_error", "Old password is incorrect")
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to process password")
		return
	}

	user.Password = string(hashedPassword)
	if err := h.store.UpdateUser(user); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to update password")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "Password changed successfully"})
}

// ===========================
// Internal shared logic
// ===========================

type handlerError struct {
	Status  int
	ErrType string
	Message string
}

func (e *handlerError) WriteTo(w http.ResponseWriter) {
	writeError(w, e.Status, e.ErrType, e.Message)
}

func (h *AuthHandler) registerUser(r *http.Request) (*models.User, *handlerError) {
	var req models.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, &handlerError{http.StatusBadRequest, "invalid_request", "Invalid JSON body"}
	}

	if req.Email == "" || req.Username == "" || req.Password == "" {
		return nil, &handlerError{http.StatusBadRequest, "validation_error", "Email, username, and password are required"}
	}

	if _, err := mail.ParseAddress(req.Email); err != nil {
		return nil, &handlerError{http.StatusBadRequest, "validation_error", "Invalid email format"}
	}

	if len(req.Username) < 3 || len(req.Username) > 30 {
		return nil, &handlerError{http.StatusBadRequest, "validation_error", "Username must be between 3 and 30 characters"}
	}

	if len(req.Password) < 8 {
		return nil, &handlerError{http.StatusBadRequest, "validation_error", "Password must be at least 8 characters"}
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, &handlerError{http.StatusInternalServerError, "server_error", "Failed to process password"}
	}

	now := time.Now()
	user := &models.User{
		ID:        generateID(),
		Email:     strings.ToLower(strings.TrimSpace(req.Email)),
		Username:  strings.TrimSpace(req.Username),
		Password:  string(hashedPassword),
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err := h.store.CreateUser(user); err != nil {
		switch err {
		case store.ErrEmailExists:
			return nil, &handlerError{http.StatusConflict, "conflict", "Email already registered"}
		case store.ErrUsernameExists:
			return nil, &handlerError{http.StatusConflict, "conflict", "Username already taken"}
		default:
			return nil, &handlerError{http.StatusInternalServerError, "server_error", "Failed to create user"}
		}
	}

	return user, nil
}

func (h *AuthHandler) authenticateUser(r *http.Request) (*models.User, *handlerError) {
	var req models.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, &handlerError{http.StatusBadRequest, "invalid_request", "Invalid JSON body"}
	}

	if req.Email == "" || req.Password == "" {
		return nil, &handlerError{http.StatusBadRequest, "validation_error", "Email and password are required"}
	}

	user, err := h.store.GetUserByEmail(strings.ToLower(strings.TrimSpace(req.Email)))
	if err != nil {
		return nil, &handlerError{http.StatusUnauthorized, "auth_error", "Invalid email or password"}
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(req.Password)); err != nil {
		return nil, &handlerError{http.StatusUnauthorized, "auth_error", "Invalid email or password"}
	}

	return user, nil
}

func (h *AuthHandler) setAuthCookies(w http.ResponseWriter, userID string) error {
	accessTokenStr, err := h.generateAccessToken(userID)
	if err != nil {
		return err
	}

	refreshTokenStr := generateRefreshToken()
	h.store.StoreRefreshToken(refreshTokenStr, userID)

	http.SetCookie(w, &http.Cookie{
		Name:     accessCookieName,
		Value:    accessTokenStr,
		Path:     "/",
		MaxAge:   int(accessTokenDuration.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    refreshTokenStr,
		Path:     "/api/auth/refresh",
		MaxAge:   int(refreshTokenDuration.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	return nil
}

func (h *AuthHandler) blacklistAccessToken(tokenStr string) {
	token, _ := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		return h.jwtSecret, nil
	})
	if claims, ok := token.Claims.(jwt.MapClaims); ok {
		if exp, err := claims.GetExpirationTime(); err == nil {
			h.store.BlacklistToken(tokenStr, exp.Time)
		}
	}
}

func (h *AuthHandler) generateAccessToken(userID string) (string, error) {
	claims := jwt.MapClaims{
		"sub": userID,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(accessTokenDuration).Unix(),
		"typ": "access",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(h.jwtSecret)
}

func (h *AuthHandler) generateTokenPair(userID string) (*models.AuthResponse, error) {
	accessTokenStr, err := h.generateAccessToken(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to sign access token: %w", err)
	}

	refreshTokenStr := generateRefreshToken()
	h.store.StoreRefreshToken(refreshTokenStr, userID)

	return &models.AuthResponse{
		AccessToken:  accessTokenStr,
		RefreshToken: refreshTokenStr,
		TokenType:    "Bearer",
		ExpiresIn:    int(accessTokenDuration.Seconds()),
	}, nil
}

func generateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func generateRefreshToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, errType, message string) {
	writeJSON(w, status, models.ErrorResponse{
		Error:   errType,
		Message: message,
	})
}
