package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/redis/go-redis/v9"
)

// Leitura da feature store. As chaves e o formato do estado são do pacote Python
// securebank-ml (store.py e features.py): o gateway só lê o JSON e o repassa à
// inferência, sem interpretar. Assim existe um único código de features.

// State é o estado do cliente e do recebedor (null quando ainda não há histórico).
type State struct {
	Customer json.RawMessage `json:"customer"`
	Payee    json.RawMessage `json:"payee"`
}

// StateReader lê o estado de uma transação.
type StateReader interface {
	Read(ctx context.Context, customerID, pixKey string) (State, error)
}

// KeyHash é o hash da chave PIX usado no Redis (a chave não fica em claro).
func KeyHash(pixKey string) string {
	h := sha256.Sum256([]byte(pixKey))
	return hex.EncodeToString(h[:])[:32]
}

// RedisState lê com um MGET as duas chaves.
type RedisState struct{ R redis.UniversalClient }

func (s RedisState) Read(ctx context.Context, customerID, pixKey string) (State, error) {
	vals, err := s.R.MGet(ctx, "fs:c:"+customerID, "fs:p:"+KeyHash(pixKey)).Result()
	if err != nil {
		return State{}, err
	}
	st := State{Customer: json.RawMessage("null"), Payee: json.RawMessage("null")}
	if v, ok := vals[0].(string); ok && v != "" {
		st.Customer = json.RawMessage(v)
	}
	if v, ok := vals[1].(string); ok && v != "" {
		st.Payee = json.RawMessage(v)
	}
	return st, nil
}
