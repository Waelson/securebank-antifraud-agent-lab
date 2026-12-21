import { useCallback, useEffect, useState } from "react";
import { api, classLabel, dt, StatusPill, transient, type Version } from "../api/client";
import { go, type Ctx } from "../App";

// Envio: documento novo ou nova versão (#/envio/<document_id>) + status da pipeline dos meus envios.
export function EnvioView({ ctx, doc }: { ctx: Ctx; doc?: string }) {
  const [mine, setMine] = useState<Version[]>([]);
  const [base, setBase] = useState<{ title: string; collection: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [form, setForm] = useState({
    collection: ctx.cols.collections[0]?.id ?? "",
    title: "",
    classification: "interno",
    valid_from: "",
    valid_until: "",
    owner: "",
    tags: "",
  });
  const [file, setFile] = useState<File | null>(null);

  const load = useCallback(() => api.versions([], true).then((r) => setMine(r.versions)).catch(ctx.onError), [ctx.onError]);
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    if (doc) api.document(doc).then((d) => setBase({ title: d.title, collection: d.collection })).catch(ctx.onError);
    else setBase(null);
  }, [doc, ctx.onError]);
  // Enquanto houver versão em andamento, atualiza a cada 2 s.
  useEffect(() => {
    if (!mine.some((v) => transient.includes(v.status))) return;
    const t = setTimeout(load, 2000);
    return () => clearTimeout(t);
  }, [mine, load]);

  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const col = ctx.cols.collections.find((c) => c.id === (base?.collection ?? form.collection));

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    const fd = new FormData();
    fd.set("file", file);
    if (doc) fd.set("document_id", doc);
    for (const [k, v] of Object.entries(form)) if (v && !(doc && (k === "title" || k === "collection"))) fd.set(k, v);
    setBusy(true);
    setMsg(null);
    try {
      const v = await api.upload(fd);
      setMsg(`Recebido: ${v.filename} (versão ${v.version_no}). A pipeline roda agora; acompanhe abaixo.`);
      setFile(null);
      (e.target as HTMLFormElement).reset();
      load();
    } catch (err) {
      ctx.onError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid two">
      <section className="card">
        <h2>{doc ? `Nova versão de “${base?.title ?? "…"}”` : "Enviar documento"}</h2>
        <p className="muted small">
          O arquivo vai para a quarentena. A pipeline confere o tipo real (PDF, DOCX, TXT, MD), extrai o texto, mascara dados
          pessoais e procura instruções escondidas. Só depois da aprovação de um curador o conteúdo entra na busca.
        </p>
        <form onSubmit={submit}>
          <div className="form">
            {!doc && (
              <>
                <label className="wide">
                  Título
                  <input required minLength={3} maxLength={200} value={form.title} onChange={set("title")} />
                </label>
                <label>
                  Coleção
                  <select value={form.collection} onChange={set("collection")}>
                    {ctx.cols.collections.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                        {c.critical ? " (2 curadores)" : ""}
                      </option>
                    ))}
                  </select>
                </label>
              </>
            )}
            <label>
              Classificação
              <select value={form.classification} onChange={set("classification")}>
                {ctx.cols.classifications.map((c) => (
                  <option key={c} value={c}>
                    {classLabel[c]}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Vigente a partir de
              <input type="date" value={form.valid_from} onChange={set("valid_from")} />
            </label>
            <label>
              Vigente até (vazio = sem prazo)
              <input type="date" value={form.valid_until} onChange={set("valid_until")} />
            </label>
            {!doc && (
              <>
                <label>
                  Dono do conteúdo
                  <input placeholder="área ou pessoa" value={form.owner} onChange={set("owner")} />
                </label>
                <label>
                  Tags (separadas por vírgula)
                  <input value={form.tags} onChange={set("tags")} />
                </label>
              </>
            )}
            <label className="wide">
              Arquivo (até {Math.round(ctx.cols.max_file_bytes / 1048576)} MB)
              <input type="file" required accept=".pdf,.docx,.txt,.md" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </label>
          </div>
          {col && <p className="muted small">{col.description}</p>}
          {form.classification === "restrito" && (
            <p className="warn small">Restrito: os embeddings usam o modelo local, o texto nunca sai para a OpenAI.</p>
          )}
          <button className="button primary" disabled={busy || !file}>
            {busy ? "Enviando…" : "Enviar para a quarentena"}
          </button>
          {doc && (
            <button type="button" className="link" onClick={() => go("/envio")}>
              enviar documento novo
            </button>
          )}
        </form>
        {msg && <div className="result ok">{msg}</div>}
      </section>
      <section className="card">
        <h2>Meus envios</h2>
        <div className="scroll">
          <table className="dense">
            <thead>
              <tr>
                <th>Documento</th>
                <th>Versão</th>
                <th>Status</th>
                <th>Enviado</th>
              </tr>
            </thead>
            <tbody>
              {mine.map((v) => (
                <tr key={v.version_id} className="clickable" onClick={() => go("/versao/" + v.version_id)}>
                  <td>
                    {v.title}
                    <div className="muted small">
                      {v.filename} · {v.collection}
                    </div>
                    {v.rejected_reason && <div className="small warn">{v.rejected_reason}</div>}
                  </td>
                  <td className="num">v{v.version_no}</td>
                  <td>
                    <StatusPill v={v} />
                    {v.open_alerts > 0 && <span className="count">{v.open_alerts} alerta(s)</span>}
                  </td>
                  <td className="small">{dt(v.uploaded_at)}</td>
                </tr>
              ))}
              {mine.length === 0 && (
                <tr>
                  <td colSpan={4} className="muted">
                    Nenhum envio ainda.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
