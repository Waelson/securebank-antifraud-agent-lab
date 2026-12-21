import { useState } from "react";
import { api, classLabel, type SearchResponse } from "../api/client";
import { go, type Ctx } from "../App";

// Playground: a mesma busca que o agente faz (POST /search), com o tenant e a classificação
// máxima vindos do token. Mostra score, relevância mínima e o modelo de embedding.
export function BuscaView({ ctx }: { ctx: Ctx }) {
  const [q, setQ] = useState("");
  const [cols, setCols] = useState<string[]>([]);
  const [k, setK] = useState(5);
  const [res, setRes] = useState<SearchResponse | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      setRes(await api.search(q, cols, k));
    } catch (err) {
      ctx.onError(err);
    } finally {
      setBusy(false);
    }
  };
  const toggle = (id: string) => setCols(cols.includes(id) ? cols.filter((c) => c !== id) : [...cols, id]);

  return (
    <div className="grid two">
      <section className="card">
        <h2>Playground de busca</h2>
        <p className="muted small">
          Tenant <b>{ctx.who.tenant}</b> · você lê até <b>{classLabel[ctx.who.max_classification] ?? "nada"}</b>. Só aparecem
          versões publicadas e dentro da vigência, acima da relevância mínima do modelo (
          {Object.entries(ctx.cols.min_relevance)
            .map(([m, v]) => `${m}: ${v}`)
            .join("; ")}
          ).
        </p>
        <form onSubmit={run}>
          <label>
            Pergunta
            <textarea rows={3} required minLength={3} maxLength={1000} value={q} onChange={(e) => setQ(e.target.value)}
              placeholder="ex.: cliente recebeu ligação da falsa central e fez PIX; o N2 pode pedir MED?" />
          </label>
          <fieldset>
            <legend>Coleções (nenhuma = todas)</legend>
            {ctx.cols.collections.map((c) => (
              <label key={c.id} className="check">
                <input type="checkbox" checked={cols.includes(c.id)} onChange={() => toggle(c.id)} /> {c.name}
              </label>
            ))}
          </fieldset>
          <div className="toolbar">
            <label className="picker">
              Máx. de chunks
              <select value={k} onChange={(e) => setK(Number(e.target.value))}>
                {[1, 3, 5, 8].map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </label>
            <button className="button primary" disabled={busy || q.trim().length < 3}>
              {busy ? "Buscando…" : "Buscar"}
            </button>
          </div>
        </form>
      </section>
      <section className="card">
        <h2>Resultado</h2>
        {!res && <p className="muted">Faça uma pergunta.</p>}
        {res && (
          <>
            <p className="muted small">
              {res.notice} Modelos: {res.models.join(", ") || "nenhum documento em vigor"} · maior score{" "}
              {res.top_score?.toFixed(3) ?? "–"} · busca {res.search_id.slice(0, 8)} registrada na auditoria.
            </p>
            {!res.found && <div className="notfound">{res.message}</div>}
            {res.results.map((r) => (
              <div key={r.chunk_id} className="result-item">
                <div className="toolbar" style={{ marginBottom: 0 }}>
                  <span className="score">{r.score.toFixed(3)}</span>
                  <span className="muted small">mín. {r.min_relevance}</span>
                  <b>{r.title}</b>
                  <span className="muted small">
                    v{r.version_no} · {r.collection} · {classLabel[r.classification]}
                  </span>
                  {r.precedent && <span className="tag noise">precedente</span>}
                  <button className="link" onClick={() => go("/catalogo/" + r.document_id)}>
                    catálogo
                  </button>
                </div>
                <div className="barline">
                  <div className="bar" style={{ width: `${Math.max(2, Math.min(100, r.score * 100))}%` }} />
                </div>
                <p>{r.text}</p>
                <div className="muted small">
                  citação <code>{r.citation}</code> · {r.embedding_model}
                </div>
              </div>
            ))}
          </>
        )}
      </section>
    </div>
  );
}
