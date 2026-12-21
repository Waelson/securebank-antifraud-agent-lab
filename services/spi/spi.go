package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"
)

// Settlement é uma liquidação simulada.
type Settlement struct {
	E2EID         string    `json:"e2e_id"`
	TransferID    string    `json:"transfer_id"`
	Status        string    `json:"status"`
	AmountCents   int64     `json:"amount_cents"`
	ReturnedCents int64     `json:"returned_cents"`
	Reason        *string   `json:"reason"`
	SettledAt     time.Time `json:"settled_at"`
	payeeISPB     string
}

// Ledger guarda as liquidações em memória. É um simulador: reiniciar o container apaga
// o histórico, e o core continua sendo a fonte da verdade do lado do SecureBank.
type Ledger struct {
	mu         sync.Mutex
	byTransfer map[string]*Settlement
	byE2E      map[string]*Settlement
	returnRate float64
	rnd        *rand.Rand
	max        int
	order      []string
	meds       map[string]*MED // por e2e_id: um MED por liquidação
	medSeq     int
}

// MED é a notificação de infração (Mecanismo Especial de Devolução) simulada: o SPI
// devolve o valor ainda disponível na conta do recebedor e responde com um protocolo.
type MED struct {
	Protocol      string    `json:"protocol"`
	E2EID         string    `json:"e2e_id"`
	CaseID        string    `json:"case_id"`
	Status        string    `json:"status"` // ACCEPTED
	ReturnedCents int64     `json:"returned_cents"`
	RequestedAt   time.Time `json:"requested_at"`
}

func NewLedger(returnRate float64, seed uint64, max int) *Ledger {
	return &Ledger{byTransfer: map[string]*Settlement{}, byE2E: map[string]*Settlement{}, returnRate: returnRate,
		rnd: rand.New(rand.NewPCG(seed, seed^0x5b1)), max: max, meds: map[string]*MED{}}
}

// e2eID imita o formato do PIX: E + ISPB + data/hora + sufixo.
func e2eID(transferID string, at time.Time) string {
	h := sha256.Sum256([]byte(transferID))
	return "E99999999" + at.UTC().Format("200601021504") + hex.EncodeToString(h[:])[:11]
}

// Settle é idempotente por transfer_id. Uma fração (returnRate) volta devolvida, como
// uma conta de destino encerrada.
func (l *Ledger) Settle(transferID string, amount int64, payeeISPB string) *Settlement {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, ok := l.byTransfer[transferID]; ok {
		return s
	}
	now := time.Now().UTC()
	s := &Settlement{E2EID: e2eID(transferID, now), TransferID: transferID, Status: "SETTLED", AmountCents: amount,
		SettledAt: now, payeeISPB: payeeISPB}
	if l.rnd.Float64() < l.returnRate {
		reason := "conta_destino_encerrada"
		s.Status, s.ReturnedCents, s.Reason = "RETURNED", amount, &reason
	}
	l.byTransfer[transferID], l.byE2E[s.E2EID] = s, s
	l.order = append(l.order, transferID)
	if len(l.order) > l.max { // memória limitada: esquece as mais antigas
		old := l.byTransfer[l.order[0]]
		delete(l.byTransfer, l.order[0])
		delete(l.byE2E, old.E2EID)
		l.order = l.order[1:]
	}
	return s
}

func (l *Ledger) Get(e2e string) (*Settlement, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.byE2E[e2e]
	return s, ok
}

var (
	ErrNotFound   = errors.New("liquidação não encontrada")
	ErrOverReturn = errors.New("devolução acima do valor liquidado")
	ErrBadReason  = errors.New("motivo inválido")
)

// Return registra uma devolução (operacional ou pedida pelo MED, a partir da fase 3).
func (l *Ledger) Return(e2e string, amount int64, reason string) (*Settlement, error) {
	if reason != "med_fraude" && reason != "operacional" {
		return nil, ErrBadReason
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.byE2E[e2e]
	if !ok {
		return nil, ErrNotFound
	}
	if amount < 1 || s.ReturnedCents+amount > s.AmountCents {
		return nil, fmt.Errorf("%w: liquidado %d, já devolvido %d", ErrOverReturn, s.AmountCents, s.ReturnedCents)
	}
	s.ReturnedCents += amount
	s.Reason = &reason
	if s.ReturnedCents == s.AmountCents {
		s.Status = "RETURNED"
	}
	return s, nil
}

// ErrNothingToReturn: a liquidação já foi toda devolvida.
var ErrNothingToReturn = errors.New("nada a devolver: liquidação já devolvida")

// RequestMED registra o MED e devolve o que ainda não foi devolvido. Idempotente por
// e2e_id: um segundo pedido recebe o mesmo protocolo.
func (l *Ledger) RequestMED(e2e, caseID string, now time.Time) (*MED, error) {
	l.mu.Lock()
	if m, ok := l.meds[e2e]; ok {
		l.mu.Unlock()
		return m, nil
	}
	s, ok := l.byE2E[e2e]
	if !ok {
		l.mu.Unlock()
		return nil, ErrNotFound
	}
	remaining := s.AmountCents - s.ReturnedCents
	l.mu.Unlock()
	if remaining <= 0 {
		return nil, ErrNothingToReturn
	}
	if _, err := l.Return(e2e, remaining, "med_fraude"); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.medSeq++
	m := &MED{Protocol: fmt.Sprintf("MED-%s-%06d", now.UTC().Format("20060102"), l.medSeq), E2EID: e2e, CaseID: caseID,
		Status: "ACCEPTED", ReturnedCents: remaining, RequestedAt: now.UTC()}
	l.meds[e2e] = m
	return m, nil
}
