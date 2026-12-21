package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type toolSpec struct {
	def      *mcp.Tool
	entities func(args map[string]any) []string
	run      func(ctx context.Context, s *Server, sess *session, cc *CaseContext, v *View, args map[string]any) (map[string]any, error)
}

func noEntities(map[string]any) []string { return []string{} }

const uuidPattern = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`

func ptr[T any](v T) *T { return &v }

// object monta um schema de objeto sem campos extras.
func object(props map[string]*jsonschema.Schema, required ...string) *jsonschema.Schema {
	if props == nil {
		props = map[string]*jsonschema.Schema{}
	}
	if required == nil {
		required = []string{}
	}
	return &jsonschema.Schema{Type: "object", Properties: props, Required: required,
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}}}
}

var readOnly = &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(false)}

func reais(cents int64) float64 { return math.Round(float64(cents)) / 100 }

func days(from *time.Time, ref time.Time) *float64 {
	if from == nil {
		return nil
	}
	d := math.Round(ref.Sub(*from).Hours()/24*10) / 10
	return &d
}

func refTime(cc *CaseContext) time.Time {
	if cc.Transfer != nil && cc.Transfer.RequestedAt != nil {
		return *cc.Transfer.RequestedAt
	}
	return cc.Case.OpenedAt
}

// toolsFor devolve as ferramentas de cada servidor. A definição (nome, descrição e schema)
// é o que o agente confere pelo hash (agent/tools/allowlist.yaml).
func toolsFor(server string) []toolSpec {
	switch server {
	case "mcp-casos":
		return casosTools
	case "mcp-clientes":
		return clientesTools
	case "mcp-conhecimento":
		return conhecimentoTools
	case "mcp-med":
		return medTools
	}
	return nil
}

// Ferramentas que só o código do agente chama, depois das validações: nunca entram na lista
// entregue ao LLM (o agente filtra pelo nome; a política mcp.ferramentas filtra por client).
var CodeOnlyTools = []string{"attach_agent_output", "claim_investigation", "propose_med"}

// ---------------------------------------------------------------- mcp-casos

var casosTools = []toolSpec{
	{
		def: &mcp.Tool{Name: "get_case_summary", Annotations: readOnly, InputSchema: object(nil),
			Description: "Resumo do caso investigado: decisão do motor antifraude, score, versões do modelo e das faixas, " +
				"motivos (SHAP) e regras disparadas, valor e transferência do caso. Sem argumentos: a sessão já está presa ao caso."},
		entities: noEntities,
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, v *View, _ map[string]any) (map[string]any, error) {
			c := cc.Case
			var reasons []map[string]any
			var raw []struct {
				Feature      string  `json:"feature"`
				Value        any     `json:"value"`
				Contribution float64 `json:"contribution"`
			}
			if cc.Transfer != nil {
				_ = json.Unmarshal(cc.Transfer.Reasons, &raw)
			}
			for _, r := range raw {
				reasons = append(reasons, map[string]any{"ref": "shap:" + r.Feature, "feature": r.Feature, "valor": r.Value,
					"contribuicao": math.Round(r.Contribution*1000) / 1000})
			}
			var rules []string
			if cc.Transfer != nil {
				_ = json.Unmarshal(cc.Transfer.RulesHit, &rules)
			}
			ruleRefs := []map[string]any{}
			for _, r := range rules {
				ruleRefs = append(ruleRefs, map[string]any{"ref": "regra:" + r, "regra": r})
			}
			if reasons == nil {
				reasons = []map[string]any{}
			}
			tx := map[string]any{"ref": "tx:" + v.Tok("transferencia", c.TransferID), "id": v.Tok("transferencia", c.TransferID),
				"cliente": v.Tok("cliente", c.CustomerID)}
			if cc.Transfer != nil {
				tx["solicitada_em"] = cc.Transfer.RequestedAt
				tx["step_up"] = cc.Transfer.StepUpResult
				if cc.Transfer.DeviceID != nil {
					tx["aparelho"] = v.Tok("aparelho", *cc.Transfer.DeviceID)
				}
			}
			if cc.DestPixKey != nil {
				tx["chave_destino"] = v.Tok("chave_pix", *cc.DestPixKey)
			}
			return map[string]any{
				"caso": map[string]any{"ref": "caso:" + c.CaseNumber, "numero": c.CaseNumber, "segmento": c.Segment,
					"valor_reais": reais(c.AmountCents), "decisao_motor": c.Decision, "status_final": c.FinalStatus, "score": c.Score,
					"versao_modelo": c.ModelVersion, "versao_faixas": c.FraudPolicyVersion, "prioridade": math.Round(c.Priority*100) / 100,
					"status": c.Status, "desfecho": c.Outcome, "aberto_em": c.OpenedAt, "sla": c.SLADueAt,
					"trace_id": derefStr(c.TraceID)},
				"transferencia": tx,
				"motivos":       reasons,
				"regras":        ruleRefs,
			}, nil
		},
	},
	{
		def: &mcp.Tool{Name: "get_transaction_history", Annotations: readOnly,
			Description: "Últimas transferências PIX do cliente do caso até a transferência investigada (mais recentes primeiro), " +
				"com valor, decisão do motor e chave de destino pseudonimizada.",
			InputSchema: object(map[string]*jsonschema.Schema{
				"limite": {Type: "integer", Minimum: ptr(1.0), Maximum: ptr(30.0), Description: "quantas transferências (1 a 30, padrão 15)"},
			})},
		entities: noEntities,
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, v *View, args map[string]any) (map[string]any, error) {
			limit := 15
			if f, ok := args["limite"].(float64); ok {
				limit = int(f)
			}
			items := []map[string]any{}
			for _, t := range cc.Timeline {
				if len(items) >= limit {
					break
				}
				items = append(items, map[string]any{"ref": "tx:" + v.Tok("transferencia", t.TransferID),
					"quando": t.RequestedAt, "valor_reais": reais(t.AmountCents), "decisao": t.Decision,
					"destino": v.Tok("chave_pix", t.DestPixKey), "e_a_do_caso": t.IsCase})
			}
			return map[string]any{"cliente": v.Tok("cliente", cc.Case.CustomerID), "transferencias": items}, nil
		},
	},
	{
		def: &mcp.Tool{Name: "get_related_cases", Annotations: readOnly, InputSchema: object(nil),
			Description: "Outros casos ligados ao investigado pela mesma chave de destino, pelo mesmo aparelho ou pelo mesmo cliente, " +
				"com status, desfecho e tipologia. Casos resolvidos são precedentes, não prova."},
		entities: noEntities,
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, _ *View, _ map[string]any) (map[string]any, error) {
			items := []map[string]any{}
			for _, s := range cc.Similar {
				items = append(items, map[string]any{"ref": "caso:" + s.CaseNumber, "numero": s.CaseNumber, "vinculo": s.Link,
					"status": s.Status, "desfecho": s.Outcome, "tipologia": s.Typology, "score": s.Score, "valor_reais": reais(s.Amount)})
			}
			return map[string]any{"casos": items}, nil
		},
	},
	{
		def: &mcp.Tool{Name: "attach_agent_output", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, OpenWorldHint: ptr(false)},
			Description: "Anexa ao caso o dossiê ou a resposta do chat já validados. Chamado pelo código do agente, nunca pelo LLM " +
				"(fica fora das ferramentas entregues ao modelo).",
			InputSchema: object(map[string]*jsonschema.Schema{
				"kind":              {Type: "string", Enum: []any{"dossier", "chat"}},
				"status":            {Type: "string", Enum: []any{"complete", "incomplete"}},
				"question":          {Types: []string{"string", "null"}, MaxLength: ptr(4000)},
				"content":           {Type: "object"},
				"tool_calls":        {Type: "array", MaxItems: ptr(100)},
				"citations_total":   {Type: "integer", Minimum: ptr(0.0)},
				"citations_invalid": {Type: "integer", Minimum: ptr(0.0)},
				"recommendation":    {Types: []string{"string", "null"}, Enum: []any{"provavel_fraude", "provavel_legitimo", "inconclusivo", nil}},
				"confidence":        {Types: []string{"number", "null"}, Minimum: ptr(0.0), Maximum: ptr(1.0)},
				"model":             {Types: []string{"string", "null"}, MaxLength: ptr(100)},
			}, "kind", "status", "content", "tool_calls", "citations_total", "citations_invalid")},
		entities: noEntities,
		run: func(ctx context.Context, s *Server, sess *session, _ *CaseContext, _ *View, args map[string]any) (map[string]any, error) {
			body := map[string]any{}
			for k, v := range args {
				body[k] = v
			}
			body["agent_version"] = sess.agentVersion
			body["prompt_version"] = sess.promptVersion
			body["actor_client"] = sess.claims.AuthorizedParty
			body["on_behalf_of"] = onBehalfOf(sess.claims)
			raw, _ := json.Marshal(body)
			res, err := s.Cases.AttachOutput(ctx, sess.caseID, raw)
			if err != nil {
				return nil, fmt.Errorf("API de casos recusou a saída: %w", err)
			}
			var out map[string]any
			_ = json.Unmarshal(res, &out)
			return out, nil
		},
	},
}

var claimTool = toolSpec{
	def: &mcp.Tool{Name: "claim_investigation", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, IdempotentHint: true, OpenWorldHint: ptr(false)},
		Description: "Reserva a investigação autônoma do caso para esta versão do agente (idempotência do worker por evento). " +
			"Devolve claimed=false se o caso já foi investigado ou está em investigação. Chamada pelo código do worker, nunca pelo LLM.",
		InputSchema: object(nil)},
	entities: noEntities,
	run: func(ctx context.Context, s *Server, sess *session, _ *CaseContext, _ *View, _ map[string]any) (map[string]any, error) {
		raw, _ := json.Marshal(map[string]any{"agent_version": sess.agentVersion, "actor_client": sess.claims.AuthorizedParty})
		res, err := s.Cases.Claim(ctx, sess.caseID, raw)
		if err != nil {
			return nil, fmt.Errorf("API de casos recusou a reserva: %w", err)
		}
		var out map[string]any
		_ = json.Unmarshal(res, &out)
		return out, nil
	},
}

func init() { casosTools = append(casosTools, claimTool) }

// ---------------------------------------------------------------- mcp-med

var medTools = []toolSpec{
	{
		def: &mcp.Tool{Name: "propose_med", Title: "Propor MED (classe: proposta)",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: ptr(true), IdempotentHint: true, OpenWorldHint: ptr(false)},
			Description: "Classe proposta: propõe o MED do caso investigado com base no dossiê já anexado (output_id). " +
				"Quem decide é o serviço de execução do MED, pela política med.autonomia, com os fatos das fontes oficiais; " +
				"a resposta diz se o MED foi executado ou negado, e por quê. Chamada pelo código do worker, nunca pelo LLM.",
			InputSchema: object(map[string]*jsonschema.Schema{
				"output_id":     {Type: "string", Pattern: uuidPattern, Description: "dossiê anexado ao caso nesta investigação"},
				"justificativa": {Type: "string", MinLength: ptr(10), MaxLength: ptr(1000), Description: "resumo do dossiê, sem dados pessoais"},
			}, "output_id", "justificativa")},
		entities: noEntities,
		run: func(ctx context.Context, s *Server, sess *session, _ *CaseContext, _ *View, args map[string]any) (map[string]any, error) {
			if s.MED == nil {
				return nil, errors.New("serviço de execução do MED não configurado")
			}
			raw, _ := json.Marshal(map[string]any{"case_id": sess.caseID, "output_id": args["output_id"],
				"justification": args["justificativa"], "actor": map[string]any{"client": sess.claims.AuthorizedParty,
					"actor_type": sess.claims.ActorType, "agent_version": sess.agentVersion, "prompt_version": sess.promptVersion}})
			res, err := s.MED.Propose(ctx, raw)
			if err != nil {
				return nil, fmt.Errorf("serviço do MED: %w", err)
			}
			var r struct {
				Status   string         `json:"status"`
				Protocol *string        `json:"protocol"`
				Deny     []string       `json:"deny"`
				Revision string         `json:"policy_revision"`
				Error    *string        `json:"error"`
				Replayed bool           `json:"replayed"`
				Autonomy map[string]any `json:"autonomy"`
			}
			if err := json.Unmarshal(res, &r); err != nil {
				return nil, err
			}
			if r.Deny == nil {
				r.Deny = []string{}
			}
			return map[string]any{"status": r.Status, "protocolo": r.Protocol, "motivos": r.Deny, "erro": r.Error,
				"revisao_politica": r.Revision, "repetido": r.Replayed, "autonomia": r.Autonomy}, nil
		},
	},
}

// ---------------------------------------------------------------- mcp-clientes

const chaveTokenPattern = `^CHV_[a-z2-7]{10}$`

var clientesTools = []toolSpec{
	{
		def: &mcp.Tool{Name: "get_customer_profile", Annotations: readOnly, InputSchema: object(nil),
			Description: "Perfil do cliente pagador do caso, olhando só o passado da transferência: segmento, idade da conta, " +
				"transferências em 30 dias, valor médio, recebedores distintos, aparelho e recebedor já vistos, casos anteriores."},
		entities: noEntities,
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, v *View, _ map[string]any) (map[string]any, error) {
			cu := cc.Customer
			ref := refTime(cc)
			var avg *float64
			if cu.AvgAmountCents != nil {
				a := math.Round(*cu.AvgAmountCents) / 100
				avg = &a
			}
			tok := v.Tok("cliente", cc.Case.CustomerID)
			return map[string]any{"ref": "cliente:" + tok, "cliente": tok, "segmento": cu.Segment,
				"idade_conta_dias": days(cu.AccountCreatedAt, ref), "transferencias_30d": cu.Transfers30d,
				"valor_medio_reais": avg, "recebedores_distintos": cu.DistinctPayees, "primeiro_registro": cu.FirstSeen,
				"aparelho_ja_visto": cu.DeviceSeenBefore, "recebedor_ja_pago": cu.PayeeSeenBefore,
				"outros_casos_abertos": cu.OtherOpenCases, "casos_fraude_confirmada": cu.ConfirmedFraudOld}, nil
		},
	},
	{
		def: &mcp.Tool{Name: "get_recipient_profile", Annotations: readOnly, InputSchema: object(nil),
			Description: "Recebedor do PIX do caso (chave de destino pseudonimizada): tipo da chave, instituição, idade da chave, " +
				"marcação no DICT, recebimentos nas 24 h anteriores, remetentes distintos, casos abertos e de fraude, outros pagadores."},
		entities: noEntities,
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, v *View, _ map[string]any) (map[string]any, error) {
			if cc.DestPixKey == nil {
				return map[string]any{"recebedor": nil, "aviso": "transferência sem chave de destino registrada"}, nil
			}
			re := cc.Recipient
			tok := v.Tok("chave_pix", *cc.DestPixKey)
			payers := []map[string]any{}
			for _, p := range cc.RecipientPayers {
				payers = append(payers, map[string]any{"cliente": v.Tok("cliente", p.CustomerID), "transferencias": p.Transfers, "fraude_confirmada": p.Fraud})
			}
			var age *float64
			if re.KeyAgeDays != nil {
				a := math.Round(*re.KeyAgeDays*10) / 10
				age = &a
			}
			return map[string]any{"ref": "recebedor:" + tok, "chave": tok, "tipo_chave": re.KeyType, "ispb": re.ISPB,
				"tipo_titular": re.HolderType, "idade_chave_dias": age, "marcada_dict": re.Flagged,
				"recebidas_24h": re.Received24h, "valor_recebido_24h_reais": reais(re.Received24hSum),
				"remetentes_distintos": re.DistinctSenders, "casos_abertos": re.CasesOpen, "casos_fraude": re.CasesFraud,
				"outros_pagadores": payers}, nil
		},
	},
	{
		def: &mcp.Tool{Name: "get_device_links", Annotations: readOnly, InputSchema: object(nil),
			Description: "Aparelho usado na transferência do caso (pseudonimizado) e outros clientes que usaram o mesmo aparelho."},
		entities: noEntities,
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, v *View, _ map[string]any) (map[string]any, error) {
			if cc.Transfer == nil || cc.Transfer.DeviceID == nil || *cc.Transfer.DeviceID == "" {
				return map[string]any{"aparelho": nil, "aviso": "transferência sem aparelho registrado"}, nil
			}
			tok := v.Tok("aparelho", *cc.Transfer.DeviceID)
			peers := []map[string]any{}
			for _, p := range cc.DevicePeers {
				peers = append(peers, map[string]any{"cliente": v.Tok("cliente", p.CustomerID), "transferencias": p.Transfers})
			}
			return map[string]any{"ref": "aparelho:" + tok, "aparelho": tok, "outros_clientes": peers}, nil
		},
	},
	{
		def: &mcp.Tool{Name: "get_transfers_to_recipient", Annotations: readOnly,
			Description: "Transferências do cliente do caso para uma chave de destino (token CHV_ que apareceu no histórico). " +
				"Só aceita chaves que pertencem ao caso investigado.",
			InputSchema: object(map[string]*jsonschema.Schema{
				"recebedor": {Type: "string", Pattern: chaveTokenPattern, Description: "token da chave de destino (CHV_...)"},
			}, "recebedor")},
		entities: func(args map[string]any) []string {
			if s, ok := args["recebedor"].(string); ok {
				return []string{s}
			}
			return []string{}
		},
		run: func(_ context.Context, _ *Server, _ *session, cc *CaseContext, v *View, args map[string]any) (map[string]any, error) {
			want, _ := args["recebedor"].(string)
			items := []map[string]any{}
			var total int64
			for _, t := range cc.Timeline {
				if v.Tok("chave_pix", t.DestPixKey) != want {
					continue
				}
				total += t.AmountCents
				items = append(items, map[string]any{"ref": "tx:" + v.Tok("transferencia", t.TransferID), "quando": t.RequestedAt,
					"valor_reais": reais(t.AmountCents), "decisao": t.Decision, "e_a_do_caso": t.IsCase})
			}
			return map[string]any{"recebedor": want, "transferencias": items, "total_reais": reais(total)}, nil
		},
	},
}

// ---------------------------------------------------------------- mcp-conhecimento

var colecoes = []any{"politicas", "tipologias", "normas-bacen", "resumos-tipologia"}

var conhecimentoTools = []toolSpec{
	{
		def: &mcp.Tool{Name: "search_policies", Annotations: readOnly,
			Description: "Busca nas políticas, tipologias, normas do Bacen e resumos de tipologia aprovados pelo curador. " +
				"Devolve trechos com ref (documento@versão#trecho) para citar. Resumos de tipologia são precedentes e nunca " +
				"justificam um MED sozinhos. Sem resultado acima da relevância mínima, diz que não há política aplicável.",
			InputSchema: object(map[string]*jsonschema.Schema{
				"pergunta": {Type: "string", MinLength: ptr(3), MaxLength: ptr(500), Description: "o que procurar, sem dados pessoais"},
				"colecoes": {Type: "array", MaxItems: ptr(4), Items: &jsonschema.Schema{Type: "string", Enum: colecoes}},
			}, "pergunta")},
		entities: noEntities,
		run: func(ctx context.Context, s *Server, sess *session, _ *CaseContext, _ *View, args map[string]any) (map[string]any, error) {
			if s.Search == nil {
				return nil, errors.New("busca indisponível")
			}
			body := map[string]any{"query": args["pergunta"], "k": 4, "case_id": sess.caseID}
			if c, ok := args["colecoes"]; ok {
				body["collections"] = c
			}
			raw, _ := json.Marshal(body)
			res, err := s.Search.Search(ctx, raw)
			if err != nil {
				return nil, fmt.Errorf("plataforma de conhecimento: %w", err)
			}
			var r struct {
				Found   bool    `json:"found"`
				Message string  `json:"message"`
				Notice  string  `json:"notice"`
				TopRaw  float64 `json:"top_score"`
				Results []struct {
					Citation   string  `json:"citation"`
					Title      string  `json:"title"`
					Collection string  `json:"collection"`
					VersionNo  int     `json:"version_no"`
					Score      float64 `json:"score"`
					Precedent  bool    `json:"precedent"`
					Text       string  `json:"text"`
				} `json:"results"`
			}
			if err := json.Unmarshal(res, &r); err != nil {
				return nil, err
			}
			items := []map[string]any{}
			for _, it := range r.Results {
				text := it.Text
				if len([]rune(text)) > 900 {
					text = string([]rune(text)[:900]) + "…"
				}
				items = append(items, map[string]any{"ref": "doc:" + it.Citation, "titulo": it.Title, "colecao": it.Collection,
					"versao": it.VersionNo, "relevancia": math.Round(it.Score*1000) / 1000, "precedente": it.Precedent, "trecho": text})
			}
			out := map[string]any{"encontrou": r.Found, "trechos": items, "aviso_documentos": r.Notice}
			if !r.Found {
				out["mensagem"] = r.Message
			}
			return out, nil
		},
	},
}
