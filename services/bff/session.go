package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// Session guarda os tokens no BFF. O navegador só recebe o id num cookie httpOnly.
type Session struct {
	ID        string
	Username  string
	Name      string
	Roles     []string
	IDToken   string
	AuthTime  int64 // auth_time do último login com MFA (step-up renova)
	src       oauth2.TokenSource
	ExpiresAt time.Time // fim da sessão (refresh token)
	mu        sync.Mutex
}

// AccessToken devolve um access token válido, renovando pelo refresh token se preciso.
func (s *Session) AccessToken() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.src.Token()
	if err != nil {
		return "", err
	}
	return t.AccessToken, nil
}

// Replace troca os tokens da sessão depois de um step-up de MFA.
func (s *Session) Replace(src oauth2.TokenSource, idToken string, roles []string, authTime int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.src, s.IDToken, s.Roles, s.AuthTime = src, idToken, roles, authTime
}

// Snapshot lê os papéis e o auth_time com a trava da sessão.
func (s *Session) Snapshot() ([]string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Roles, s.AuthTime
}

// Sessions é o armazenamento em memória (reiniciar o BFF pede login de novo).
type Sessions struct {
	mu  sync.Mutex
	m   map[string]*Session
	ttl time.Duration
}

func NewSessions(ttl time.Duration) *Sessions { return &Sessions{m: map[string]*Session{}, ttl: ttl} }

func randomID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Sessions) New(sess *Session) {
	sess.ID = randomID(32)
	sess.ExpiresAt = time.Now().Add(s.ttl)
	s.mu.Lock()
	s.m[sess.ID] = sess
	s.mu.Unlock()
}

func (s *Sessions) Get(id string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.m[id]
	if sess != nil && time.Now().After(sess.ExpiresAt) {
		delete(s.m, id)
		return nil
	}
	return sess
}

func (s *Sessions) Delete(id string) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

// Sweep apaga as sessões vencidas.
func (s *Sessions) Sweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			for id, sess := range s.m {
				if time.Now().After(sess.ExpiresAt) {
					delete(s.m, id)
				}
			}
			s.mu.Unlock()
		}
	}
}
