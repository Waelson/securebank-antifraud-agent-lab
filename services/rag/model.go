package main

import (
	"slices"
	"strings"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
)

// Collection é uma coleção de conhecimento. As críticas exigem dois curadores (quatro olhos).
type Collection struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Critical    bool   `json:"critical"`
}

var collections = []Collection{
	{ID: "politicas", Name: "Políticas internas", Critical: true,
		Description: "Políticas e playbooks do banco: o que fazer em cada tipologia, limites e alçadas."},
	{ID: "tipologias", Name: "Tipologias de fraude",
		Description: "Como cada golpe funciona, sinais típicos e perguntas de investigação."},
	{ID: "normas-bacen", Name: "Normas do Bacen", Critical: true,
		Description: "Resumos do Regulamento do Pix, do MED e de normas relacionadas."},
	{ID: "resumos-tipologia", Name: "Resumos de tipologia (casos resolvidos)",
		Description: "Resumos curados de casos já resolvidos, sem PII. Peso de precedente: nunca justificam MED sozinhos."},
}

func collectionByID(id string) (Collection, bool) {
	for _, c := range collections {
		if c.ID == id {
			return c, true
		}
	}
	return Collection{}, false
}

// Classificações em ordem crescente de sensibilidade.
var classifications = []string{"publico", "interno", "confidencial", "restrito"}

func classRank(c string) int { return slices.Index(classifications, c) }

// Papéis do realm usados aqui.
const (
	roleContributor = "contribuidor"
	roleCurator     = "curador"
	roleAdmin       = "admin_plataforma"
)

var searchRoles = []string{roleCurator, roleContributor, "analista_n1", "analista_n2", "supervisor", "gestor_risco"}

// maxClassification é a classificação mais alta que quem chama pode ler na busca. O agente
// (tokens de serviço com actor_type=agent) lê até confidencial: restrito fica só com humanos
// curadores. Tokens sem nenhum papel conhecido não leem nada.
func maxClassification(c *auth.Claims) string {
	switch {
	case c.HasRole(roleCurator):
		return "restrito"
	case c.ActorType == "agent", c.ActorType == "service" && slices.Contains(searchClients, c.AuthorizedParty):
		return "confidencial"
	case slices.ContainsFunc([]string{"analista_n1", "analista_n2", "supervisor", "gestor_risco"}, c.HasRole):
		return "confidencial"
	case c.HasRole(roleContributor):
		return "interno"
	}
	return ""
}

// Clients de serviço que podem buscar (o agente, fase 5). O tenant vem de um mapper fixo
// do client no Keycloak. Na fase 5 o agente busca pelo servidor mcp-conhecimento, que
// chama a rag-api com a própria identidade (não repassa o token do agente).
var searchClients = []string{"agente-investigador", "agente-assistente", "mcp-conhecimento"}

func canSearch(c *auth.Claims) bool {
	if c.ActorType == "agent" || c.ActorType == "service" {
		return slices.Contains(searchClients, c.AuthorizedParty)
	}
	return slices.ContainsFunc(searchRoles, c.HasRole)
}

// Estados de uma versão.
const (
	stReceived       = "received"
	stProcessing     = "processing"
	stRejectedAuto   = "rejected_auto"
	stPendingReview  = "pending_review"
	stAwaitingSecond = "awaiting_second_approval"
	stApproved       = "approved"
	stPublished      = "published"
	stPublishFailed  = "publish_failed"
	stRejected       = "rejected"
	stSuperseded     = "superseded"
	stArchived       = "archived"
	stRetired        = "retired"
)

// Version é uma versão de documento como a API devolve.
type Version struct {
	VersionID      string     `json:"version_id"`
	DocumentID     string     `json:"document_id"`
	Tenant         string     `json:"tenant"`
	Title          string     `json:"title"`
	Collection     string     `json:"collection"`
	Owner          string     `json:"owner"`
	Tags           []string   `json:"tags"`
	VersionNo      int        `json:"version_no"`
	Status         string     `json:"status"`
	Filename       string     `json:"filename"`
	FileType       string     `json:"file_type"`
	SizeBytes      int        `json:"size_bytes"`
	SHA256         string     `json:"sha256"`
	Classification string     `json:"classification"`
	ValidFrom      time.Time  `json:"valid_from"`
	ValidUntil     *time.Time `json:"valid_until"`
	InForce        bool       `json:"in_force"` // publicada e dentro da vigência agora
	UploadedBy     string     `json:"uploaded_by"`
	UploadedAt     time.Time  `json:"uploaded_at"`
	Pages          *int       `json:"pages"`
	PIIFound       int        `json:"pii_found"`
	RequiresTwo    bool       `json:"requires_two_approvals"`
	OpenAlerts     int        `json:"open_alerts"`
	Approvals      []string   `json:"approved_by"`
	RejectedBy     *string    `json:"rejected_by"`
	RejectedReason *string    `json:"rejected_reason"`
	PublishedAt    *time.Time `json:"published_at"`
	EmbeddingModel *string    `json:"embedding_model"`
	ChunksDigest   *string    `json:"chunks_digest"`
	LastError      *string    `json:"last_error"`
}

// Alert é um achado da varredura (PII, prompt injection, texto oculto).
type Alert struct {
	AlertID        int64      `json:"alert_id"`
	Kind           string     `json:"kind"`
	Severity       string     `json:"severity"`
	Rule           string     `json:"rule"`
	Detail         string     `json:"detail"`
	Excerpt        *string    `json:"excerpt"`
	Status         string     `json:"status"`
	ResolvedBy     *string    `json:"resolved_by"`
	ResolutionNote *string    `json:"resolution_note"`
	ResolvedAt     *time.Time `json:"resolved_at"`
}

type Approval struct {
	Approver   string    `json:"approver"`
	Note       string    `json:"note"`
	Digest     string    `json:"digest"`
	ApprovedAt time.Time `json:"approved_at"`
}

type Event struct {
	Step   string         `json:"step"`
	Actor  string         `json:"actor"`
	Detail map[string]any `json:"detail"`
	At     time.Time      `json:"at"`
}

type Chunk struct {
	ChunkID string `json:"chunk_id"`
	Ord     int    `json:"ord"`
	Text    string `json:"text"`
	SHA256  string `json:"sha256"`
}

func tagsOf(s string) []string {
	out := []string{}
	for _, t := range strings.Split(s, ",") {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !slices.Contains(out, t) && len(out) < 20 {
			out = append(out, t)
		}
	}
	return out
}
