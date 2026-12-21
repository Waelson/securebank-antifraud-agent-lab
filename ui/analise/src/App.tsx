import { useCallback, useEffect, useState } from "react";
import { api, ApiError, roleLabel, type Me } from "./api/client";
import { FilaView } from "./views/Fila";
import { CasoView } from "./views/Caso";
import { PoliticaView } from "./views/Politica";
import { AutonomoView } from "./views/Autonomo";

// Navegação por hash (#/fila, #/caso/<id>, #/politica, #/agente): o step-up de MFA volta para a mesma tela.
type Route = { name: "fila" } | { name: "caso"; id: string } | { name: "politica" } | { name: "agente" };

function parseHash(): Route {
  const h = window.location.hash.replace(/^#\/?/, "");
  const [name, id] = h.split("/");
  if (name === "caso" && id) return { name: "caso", id };
  if (name === "politica") return { name: "politica" };
  if (name === "agente") return { name: "agente" };
  return { name: "fila" };
}

export const go = (path: string) => {
  window.location.hash = path;
};

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [route, setRoute] = useState<Route>(parseHash);
  const [error, setError] = useState<string | null>(null);

  const refreshMe = useCallback(() => {
    api
      .me()
      .then(setMe)
      .catch((e) => (e instanceof ApiError && e.status === 401 ? setMe(null) : setError(String(e))));
  }, []);

  useEffect(() => {
    refreshMe();
    const onHash = () => setRoute(parseHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [refreshMe]);

  if (me === undefined) return <div className="center">Carregando…</div>;
  if (me === null)
    return (
      <div className="center login">
        <h1>SecureBank · Análise de fraude</h1>
        <p>Fila de casos, investigação e decisão. Ações sensíveis pedem o segundo fator de novo.</p>
        <a className="button primary" href={"/auth/login"}>
          Entrar com o Keycloak
        </a>
      </div>
    );

  const logout = async () => {
    const r = await api.logout();
    window.location.href = r.logout_url;
  };
  const papeis = me.roles.filter((r) => roleLabel[r]).map((r) => roleLabel[r]);

  return (
    <div className="app">
      <header>
        <div className="brand">
          SecureBank <span>Análise de fraude</span>
          <span className="badge lab">laboratório</span>
        </div>
        <nav>
          <button className={route.name === "fila" || route.name === "caso" ? "tab active" : "tab"} onClick={() => go("/fila")}>
            Fila de casos
          </button>
          <button className={route.name === "agente" ? "tab active" : "tab"} onClick={() => go("/agente")}>
            Agente autônomo
          </button>
          <button className={route.name === "politica" ? "tab active" : "tab"} onClick={() => go("/politica")}>
            Política e limites
          </button>
        </nav>
        <div className="user">
          <span>
            {me.name || me.username}
            {papeis.length > 0 && <span className="muted"> · {papeis.join(", ")}</span>}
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
      {!me.allowed ? (
        <main>
          <div className="alert">
            Seu usuário não tem nenhum dos papéis <code>{me.required_role}</code>. Entre com um analista (ex.:{" "}
            <code>ana.n1</code>, <code>bruno.n2</code>).
          </div>
        </main>
      ) : (
        <main>
          {route.name === "fila" && <FilaView me={me} onError={setError} />}
          {route.name === "caso" && <CasoView key={route.id} id={route.id} me={me} onError={setError} onMe={refreshMe} />}
          {route.name === "politica" && <PoliticaView me={me} onError={setError} />}
          {route.name === "agente" && <AutonomoView onError={setError} />}
        </main>
      )}
    </div>
  );
}
