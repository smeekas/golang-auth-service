package store

import (
	"errors"
	"sync"
	"time"

	"auth-service/models"
)

var (
	ErrUserNotFound     = errors.New("user not found")
	ErrEmailExists      = errors.New("email already exists")
	ErrUsernameExists   = errors.New("username already exists")
	ErrTokenBlacklisted = errors.New("token has been blacklisted")
	ErrRefreshNotFound  = errors.New("refresh token not found or expired")
)

type MemoryStore struct {
	mu            sync.RWMutex
	users         map[string]*models.User // id -> user
	emailIndex    map[string]string       // email -> id
	usernameIndex map[string]string       // username -> id
	blacklist     map[string]time.Time    // blacklisted JWT tokens (token -> expiry)
	refreshTokens map[string]string       // refresh token -> user id
}

func NewMemoryStore() *MemoryStore {
	s := &MemoryStore{
		users:         make(map[string]*models.User),
		emailIndex:    make(map[string]string),
		usernameIndex: make(map[string]string),
		blacklist:     make(map[string]time.Time),
		refreshTokens: make(map[string]string),
	}

	// Start background cleanup of expired blacklist entries
	go s.cleanupBlacklist()

	return s
}

func (s *MemoryStore) CreateUser(user *models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.emailIndex[user.Email]; exists {
		return ErrEmailExists
	}
	if _, exists := s.usernameIndex[user.Username]; exists {
		return ErrUsernameExists
	}

	s.users[user.ID] = user
	s.emailIndex[user.Email] = user.ID
	s.usernameIndex[user.Username] = user.ID

	return nil
}

func (s *MemoryStore) GetUserByID(id string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, exists := s.users[id]
	if !exists {
		return nil, ErrUserNotFound
	}
	return user, nil
}

func (s *MemoryStore) GetUserByEmail(email string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	id, exists := s.emailIndex[email]
	if !exists {
		return nil, ErrUserNotFound
	}
	return s.users[id], nil
}

func (s *MemoryStore) UpdateUser(user *models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.users[user.ID]; !exists {
		return ErrUserNotFound
	}

	user.UpdatedAt = time.Now()
	s.users[user.ID] = user
	return nil
}

func (s *MemoryStore) BlacklistToken(token string, expiry time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blacklist[token] = expiry
}

func (s *MemoryStore) IsTokenBlacklisted(token string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.blacklist[token]
	return exists
}

func (s *MemoryStore) StoreRefreshToken(token string, userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshTokens[token] = userID
}

func (s *MemoryStore) GetRefreshTokenUserID(token string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	userID, exists := s.refreshTokens[token]
	if !exists {
		return "", ErrRefreshNotFound
	}
	return userID, nil
}

func (s *MemoryStore) RevokeRefreshToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.refreshTokens, token)
}

func (s *MemoryStore) RevokeAllRefreshTokensForUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for token, id := range s.refreshTokens {
		if id == userID {
			delete(s.refreshTokens, token)
		}
	}
}

func (s *MemoryStore) cleanupBlacklist() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		s.mu.Lock()
		now := time.Now()
		for token, expiry := range s.blacklist {
			if now.After(expiry) {
				delete(s.blacklist, token)
			}
		}
		s.mu.Unlock()
	}
}
