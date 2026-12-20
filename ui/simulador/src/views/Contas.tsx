import { useEffect, useState } from "react";
import { api, brl, type PopulationView } from "../api/client";

export function ContasView({ onError }: { onError: (e: string) => void }) {
  const [pop, setPop] = useState<PopulationView | null>(null);
  const [segment, setSegment] = useState("");
  const [role, setRole] = useState("");
  const [customers, setCustomers] = useState(200);
  const [mules, setMules] = useState(20);
  const [victims, setVictims] = useState(20);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const q = new URLSearchParams();
    if (segment) q.set("segment", segment);
    if (role) q.set("role", role);
    api.accounts("?" + q.toString()).then(setPop).catch((e) => onError(String(e)));
  }, [segment, role, onError]);

  const generate = async () => {
    setBusy(true);
    try {
      setPop(await api.generate({ customers, mules, victim_ratio: victims / 100 }));
    } catch (e) {
      onError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const t = pop?.totals ?? {};
  return (
    <div className="grid two">
      <section className="card">
        <h2>População sintética</h2>
        <div className="stats">
          <div><b>{t.accounts ?? 0}</b> contas</div>
          <div><b>{t.varejo ?? 0}</b> varejo</div>
          <div><b>{t.alta_renda ?? 0}</b> alta renda</div>
          <div><b>{t.pj ?? 0}</b> PJ</div>
          <div><b>{t.vitima ?? 0}</b> vítimas</div>
          <div><b>{t.mules ?? 0}</b> laranjas</div>
          <div><b>{t.flagged_keys ?? 0}</b> chaves marcadas</div>
          <div><b>{t.legit_payees ?? 0}</b> recebedores legítimos</div>
        </div>
        <h3>Gerar mais contas</h3>
        <div className="form">
          <label>
            Clientes
            <input type="number" min={1} max={5000} value={customers} onChange={(e) => setCustomers(Number(e.target.value))} />
          </label>
          <label>
            Laranjas
            <input type="number" min={0} max={500} value={mules} onChange={(e) => setMules(Number(e.target.value))} />
          </label>
          <label>
            Vítimas (%)
            <input type="number" min={0} max={100} value={victims} onChange={(e) => setVictims(Number(e.target.value))} />
          </label>
        </div>
        <button className="button" disabled={busy} onClick={generate}>
          {busy ? "Gerando…" : "Gerar no core"}
        </button>
        <p className="muted">As contas são criadas no core pela API de laboratório. Todos os dados são sintéticos.</p>
      </section>
      <section className="card">
        <h2>Contas</h2>
        <div className="form inline">
          <label>
            Segmento
            <select value={segment} onChange={(e) => setSegment(e.target.value)}>
              <option value="">todos</option>
              <option value="varejo">varejo</option>
              <option value="alta_renda">alta renda</option>
              <option value="pj">PJ</option>
            </select>
          </label>
          <label>
            Papel
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">todos</option>
              <option value="cliente">cliente</option>
              <option value="vitima">vítima</option>
            </select>
          </label>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Nome (sintético)</th>
                <th>Segmento</th>
                <th>Papel</th>
                <th className="num">Valor médio</th>
                <th>Conta</th>
              </tr>
            </thead>
            <tbody>
              {pop?.accounts.map((a) => (
                <tr key={a.account_id}>
                  <td>{a.display_name}</td>
                  <td>{a.segment}</td>
                  <td>{a.role}</td>
                  <td className="num">{brl(a.avg_amount_cents)}</td>
                  <td>
                    <code>{a.account_id.slice(0, 8)}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
