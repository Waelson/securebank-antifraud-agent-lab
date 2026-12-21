package main

import (
	"context"
	"strings"
	"testing"
)

func TestTokensDeterministicosEReversiveis(t *testing.T) {
	ctx := context.Background()
	m := &memMapa{}
	tk := NewTokenizer([]byte("chave-de-teste-com-32-bytes-ou-mais!!"), m, 0)
	a, err := tk.Pseudonymize(ctx, "chave_pix", "a1b2c3d4-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := tk.Pseudonymize(ctx, "chave_pix", "a1b2c3d4-0000-4000-8000-000000000001")
	if a != b || !strings.HasPrefix(a, "CHV_") || !tokenRe.MatchString(a) {
		t.Fatalf("token inesperado: %s %s", a, b)
	}
	c, _ := tk.Pseudonymize(ctx, "cliente", "a1b2c3d4-0000-4000-8000-000000000001")
	if c == a || !strings.HasPrefix(c, "CLI_") {
		t.Fatalf("tipo diferente precisa dar token diferente: %s", c)
	}
	// Sem cache: volta pelo mapa e confere o HMAC.
	tk2 := NewTokenizer([]byte("chave-de-teste-com-32-bytes-ou-mais!!"), m, 0)
	kind, v, err := tk2.Reidentify(ctx, a)
	if err != nil || kind != "chave_pix" || v != "a1b2c3d4-0000-4000-8000-000000000001" {
		t.Fatalf("reidentify: %v %s %s", err, kind, v)
	}
	// Mapa adulterado é recusado.
	_ = m.Put(ctx, a, "chave_pix", "outro-valor")
	if _, _, err := tk2.Reidentify(ctx, a); err != nil {
		t.Fatalf("o cache devia responder: %v", err)
	}
	tk3 := NewTokenizer([]byte("chave-de-teste-com-32-bytes-ou-mais!!"), m, 0)
	if _, _, err := tk3.Reidentify(ctx, a); err == nil {
		t.Fatal("mapa adulterado deveria falhar")
	}
	if _, err := tk.Token("email", "x"); err == nil {
		t.Fatal("tipo desconhecido deveria falhar")
	}
	// Outra chave, outro token: sem a chave do Vault não dá para adivinhar.
	other := NewTokenizer([]byte("outra-chave-com-32-bytes-ou-mais-!!!!"), &memMapa{}, 0)
	if x, _ := other.Token("chave_pix", "a1b2c3d4-0000-4000-8000-000000000001"); x == a {
		t.Fatal("chaves diferentes deveriam gerar tokens diferentes")
	}
}
