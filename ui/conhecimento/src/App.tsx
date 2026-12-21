import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Collections, type Me, type WhoAmI } from "./api/client";
import { EnvioView } from "./views/Envio";
import { FilaView } from "./views/Fila";
import { RevisaoView } from "./views/Revisao";
import { CatalogoView } from "./views/Catalogo";
import { BuscaView } from "./views/Busca";
import { UsoView } from "./views/Uso";
import { TenantsView } from "./views/Tenants";

// Navegação por hash: #/envio, #/fila, #/versao/<id>, #/catalogo, #/doc/<id>, #/busca, #/uso, #/tenants.
export type Route =
  | { name: "envio"; doc?: string }
  | { name: "fila" }
  | { name: "versao"; id: string }
  | { name: "catalogo"; id?: string }
  | { name: "busca" }
  | { name: "uso" }
  | { name: "tenants" };

function parseHash(): Route {
  const [name, id] = window.location.hash.replace(/^#\/?/, "").split("/");
  switch (name) {
    case "envio":
      return { name, doc: id };
    case "fila":
    case "busca":
    case "uso":
    case "tenants":
      return { name };
    case "versao":
      if (id) return { name, id };
      break;
    case "catalogo":
    case "doc":
      return { name: "catalogo", id };
  }
  return { name: "" as never };
}

export const go = (path: string) => {
  window.location.hash = path;
};

export type Ctx = { who: WhoAmI; cols: Collections; onError: (e: unknown) => void };

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [who, setWho] = useState<WhoAmI | null>(null);
  const [cols, setCols] = useState<Collections | null>(null);
  const [route, setRoute] = useState<Route>(parseHash);
  const [error, setError] = useState<string | null>(null);
  const onError = useCallback((e: unknown) => setError(e instanceof Error ? e.message : String(e)), []);

  useEffect(() => {
    api
      .me()
      .then((m) => {
        setMe(m);
        if (m.allowed) {
          api.whoami().then(setWho).catch(onError);
          api.collections().then(setCols).catch(onError);
        }
      })
      .catch((e) => (e instanceof ApiError && e.status === 401 ? setMe(null) : onError(e)));
    const onHash = () => setRoute(parseHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [onError]);

  if (me === undefined) return <div className="center">Carregando…</div>;
  if (me === null)
    return (
      <div className="center login">
        <h1>SecureBank · Plataforma de conhecimento</h1>
        <p>Políticas, tipologias e normas que o agente consulta. Todo documento passa por um curador antes de valer.</p>
        <a className="button primary" href="/auth/login">
          Entrar com o Keycloak
        </a>
      </div>
    );

  const logout = async () => {
    const r = await api.logout();
    window.location.href = r.logout_url;
  };

  // Tela inicial conforme o papel: curador cai na fila, contribuidor no envio, analista na busca.
  let r = route;
  if (!r.name && who) {
    r = who.is_admin && !who.can_upload ? { name: "tenants" } : who.can_curate ? { name: "fila" } : who.can_upload ? { name: "envio" } : { name: "busca" };
  }
  const tabs: { name: Route["name"]; label: string; show: boolean }[] = who
    ? [
        { name: "envio", label: "Enviar documento", show: who.can_upload },
        { name: "fila", label: "Fila do curador", show: who.can_curate },
        { name: "catalogo", label: "Catálogo", show: who.can_upload },
        { name: "busca", label: "Playground de busca", show: who.can_search },
        { name: "uso", label: "Painel de uso", show: who.can_curate },
        { name: "tenants", label: "Tenants", show: who.is_admin },
      ]
    : [];
  const active = r.name === "versao" ? "fila" : r.name;
  const ctx: Ctx | null = who && cols ? { who, cols, onError } : null;

  return (
    <div className="app">
      <header>
        <div className="brand">
          SecureBank <span>Conhecimento</span>
          <span className="badge lab">laboratório</span>
        </div>
        <nav>
          {tabs
            .filter((t) => t.show)
            .map((t) => (
              <button key={t.name} className={active === t.name ? "tab active" : "tab"} onClick={() => go("/" + t.name)}>
                {t.label}
              </button>
            ))}
        </nav>
        <div className="user">
          <span>
            {me.name || me.username}
            {who && (
              <span className="muted">
                {" "}
                · tenant <b>{who.tenant || "(nenhum)"}</b>
                {who.can_curate ? " · curador" : who.can_upload ? " · contribuidor" : ""}
              </span>
            )}
          </span>
          <button className="link" onClick={logout}>
            Sair
          </button>
        </div>
      </header>
      {error && (
        <div className="alert" role="alert">
          {error}
          <button className="link" onClick={() => setError(null)}>
            fechar
          </button>
        </div>
      )}
      <main>
        {!me.allowed ? (
          <div className="alert">
            Seu usuário não tem nenhum dos papéis <code>{me.required_role}</code>. Entre com <code>hugo.contribuidor</code>{" "}
            ou <code>gabi.curadora</code>.
          </div>
        ) : !ctx ? (
          <div className="center">Carregando…</div>
        ) : !ctx.who.tenant && !ctx.who.is_admin ? (
          <div className="alert">O token não traz o tenant: confira o atributo tenant do usuário no Keycloak.</div>
        ) : (
          <>
            {r.name === "envio" && <EnvioView ctx={ctx} doc={r.doc} />}
            {r.name === "fila" && <FilaView ctx={ctx} />}
            {r.name === "versao" && <RevisaoView key={r.id} ctx={ctx} id={r.id} />}
            {r.name === "catalogo" && <CatalogoView ctx={ctx} id={r.id} />}
            {r.name === "busca" && <BuscaView ctx={ctx} />}
            {r.name === "uso" && <UsoView ctx={ctx} />}
            {r.name === "tenants" && <TenantsView ctx={ctx} />}
          </>
        )}
      </main>
    </div>
  );
}
