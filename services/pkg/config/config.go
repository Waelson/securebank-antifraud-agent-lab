// Package config lê configuração de variáveis de ambiente. Segredos nunca vêm daqui:
// eles são lidos do Vault (pacote vaultx).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// String devolve a variável ou o padrão.
func String(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// MustString devolve a variável ou encerra o processo com uma mensagem clara.
func MustString(key string) string {
	v := os.Getenv(key)
	if v == "" {
		fmt.Fprintf(os.Stderr, "variável de ambiente obrigatória ausente: %s\n", key)
		os.Exit(2)
	}
	return v
}

// Duration lê uma duração no formato do Go (ex.: 150ms, 5m).
func Duration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

// Int lê um inteiro.
func Int(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// List lê uma lista separada por vírgulas.
func List(key string, def []string) []string {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
