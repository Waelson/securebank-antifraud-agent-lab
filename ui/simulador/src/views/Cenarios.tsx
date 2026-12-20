import { useState } from "react";
import type { Scenario } from "../api/client";

export function CenariosView({ scenarios }: { scenarios: Scenario[] }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="grid cards">
      {scenarios.map((s) => (
        <section key={s.id} className="card">
          <h3>
            {s.name} <span className={s.label === "fraud" ? "tag fraud" : "tag legit"}>{s.label === "fraud" ? "fraude" : "legítima"}</span>
            {s.noise && <span className="tag noise">ruído</span>}
          </h3>
          <p>{s.description}</p>
          <p className="muted">
            {s.transfers_per_instance} transação(ões) por instância · step-up: {s.step_up_response}
            {s.typology && <> · tipologia {s.typology}</>}
          </p>
          <button className="link" onClick={() => setOpen(open === s.id ? null : s.id)}>
            {open === s.id ? "esconder YAML" : "ver YAML"}
          </button>
          {open === s.id && <pre>{s.source}</pre>}
        </section>
      ))}
    </div>
  );
}
