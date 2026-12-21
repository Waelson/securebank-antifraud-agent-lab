import { useEffect, useState } from "react";
import { api, dt, type Tenant } from "../api/client";
import type { Ctx } from "../App";

// Tenants (admin da plataforma): cria tenants, mas não lê o conteúdo de nenhum.
export function TenantsView({ ctx }: { ctx: Ctx }) {
  const [items, setItems] = useState<Tenant[]>([]);
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const load = () => api.tenants().then((r) => setItems(r.tenants)).catch(ctx.onError);
  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createTenant(id, name);
      setId("");
      setName("");
      load();
    } catch (err) {
      ctx.onError(err);
    }
  };
  return (
    <div className="grid two">
      <section className="card">
        <h2>Novo tenant</h2>
        <p className="muted small">
          O admin da plataforma cria tenants e não lê conteúdo. Depois de criar, dê o atributo <code>tenant</code> aos usuários no
          Keycloak.
        </p>
        <form onSubmit={create} className="form">
          <label>
            Identificador
            <input required pattern="[a-z][a-z0-9_\-]{1,39}" value={id} onChange={(e) => setId(e.target.value)} />
          </label>
          <label>
            Nome
            <input required value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <button className="button primary">Criar</button>
        </form>
      </section>
      <section className="card">
        <h2>Tenants</h2>
        <table>
          <tbody>
            {items.map((t) => (
              <tr key={t.tenant_id}>
                <td>
                  <code>{t.tenant_id}</code>
                </td>
                <td>{t.name}</td>
                <td className="small muted">
                  {t.created_by} · {dt(t.created_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
