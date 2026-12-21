package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Tipos de dado pessoal que viram token. O prefixo deixa o token legível para o LLM
// ("CHV_..." é uma chave PIX) sem revelar o valor.
var prefixes = map[string]string{
	"cliente":       "CLI",
	"conta":         "CTA",
	"chave_pix":     "CHV",
	"aparelho":      "APA",
	"transferencia": "TRF",
	"nome":          "NOM",
	"cpf":           "CPF",
}

var errKind = errors.New("tipo desconhecido")

// Mapa guarda o caminho de volta (token -> valor). No laboratório é o KV do Vault.
type Mapa interface {
	Put(ctx context.Context, token, kind, value string) error
	Get(ctx context.Context, token string) (kind, value string, err error)
}

// Tokenizer gera tokens determinísticos: HMAC-SHA256(chave, tipo:valor). O mesmo valor
// sempre vira o mesmo token, então o agente percebe que a chave de destino de dois casos é
// a mesma sem nunca ver a chave. Sem a chave (só no Vault) não dá para refazer o token a
// partir de um palpite.
type Tokenizer struct {
	key  []byte
	mapa Mapa

	mu    sync.RWMutex
	cache map[string][2]string // token -> {tipo, valor}
	max   int
}

func NewTokenizer(key []byte, m Mapa, cacheMax int) *Tokenizer {
	if cacheMax <= 0 {
		cacheMax = 50_000
	}
	return &Tokenizer{key: key, mapa: m, cache: map[string][2]string{}, max: cacheMax}
}

// Token calcula o token sem gravar nada.
func (t *Tokenizer) Token(kind, value string) (string, error) {
	p, ok := prefixes[kind]
	if !ok {
		return "", fmt.Errorf("%w: %s", errKind, kind)
	}
	m := hmac.New(sha256.New, t.key)
	m.Write([]byte(kind + ":" + value))
	sum := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m.Sum(nil))
	return p + "_" + strings.ToLower(sum[:10]), nil
}

// Pseudonymize devolve o token e grava o caminho de volta na primeira vez.
func (t *Tokenizer) Pseudonymize(ctx context.Context, kind, value string) (string, error) {
	tok, err := t.Token(kind, value)
	if err != nil {
		return "", err
	}
	t.mu.RLock()
	_, seen := t.cache[tok]
	t.mu.RUnlock()
	if seen {
		return tok, nil
	}
	if err := t.mapa.Put(ctx, tok, kind, value); err != nil {
		return "", err
	}
	t.remember(tok, kind, value)
	return tok, nil
}

// Reidentify devolve o valor de um token (cache, depois o mapa).
func (t *Tokenizer) Reidentify(ctx context.Context, tok string) (string, string, error) {
	t.mu.RLock()
	v, ok := t.cache[tok]
	t.mu.RUnlock()
	if ok {
		return v[0], v[1], nil
	}
	kind, value, err := t.mapa.Get(ctx, tok)
	if err != nil {
		return "", "", err
	}
	// Confere que o mapa não foi adulterado: o token tem que bater com o HMAC do valor.
	if want, err := t.Token(kind, value); err != nil || want != tok {
		return "", "", errors.New("mapa inconsistente para o token")
	}
	t.remember(tok, kind, value)
	return kind, value, nil
}

func (t *Tokenizer) remember(tok, kind, value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.cache) >= t.max {
		t.cache = map[string][2]string{}
	}
	t.cache[tok] = [2]string{kind, value}
}

// memMapa é o mapa em memória dos testes.
type memMapa struct {
	mu sync.Mutex
	m  map[string][2]string
}

func (m *memMapa) Put(_ context.Context, tok, kind, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string][2]string{}
	}
	m.m[tok] = [2]string{kind, value}
	return nil
}

func (m *memMapa) Get(_ context.Context, tok string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.m[tok]
	if !ok {
		return "", "", errors.New("token desconhecido")
	}
	return v[0], v[1], nil
}
