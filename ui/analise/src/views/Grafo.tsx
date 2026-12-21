import type { Graph } from "../api/client";

type Node = NonNullable<Graph["nodes"]>[number];

// Grafo de relacionamentos do caso: cliente, chave de destino e aparelho no centro; os outros
// pagadores da mesma chave e os outros clientes do mesmo aparelho em volta.
export function Grafo({ graph }: { graph: Graph }) {
  const nodes = graph.nodes ?? [];
  const edges = graph.edges ?? [];
  if (nodes.length === 0) return <p className="muted">Sem relacionamentos.</p>;

  const W = 420;
  const H = 280;
  const pos = new Map<string, { x: number; y: number }>();
  const central = nodes.filter((n) => n.role === "case");
  const related = nodes.filter((n) => n.role !== "case");
  const centerY = H / 2;
  const slots: Record<string, { x: number; y: number }> = {
    customer: { x: W * 0.3, y: centerY },
    recipient: { x: W * 0.62, y: centerY },
    device: { x: W * 0.3, y: centerY + 80 },
  };
  central.forEach((n) => pos.set(n.id, slots[n.kind ?? "customer"] ?? { x: W / 2, y: centerY }));

  // Vizinhos de cada nó relacionado: ficam em leque do lado do nó central a que se ligam.
  const anchorOf = (n: Node) => {
    const e = edges.find((e) => e.from === n.id || e.to === n.id);
    const other = e ? (e.from === n.id ? e.to : e.from) : undefined;
    return (other && pos.get(other)) || { x: W / 2, y: centerY };
  };
  const groups = new Map<string, Node[]>();
  related.forEach((n) => {
    const a = anchorOf(n);
    const k = `${a.x},${a.y}`;
    groups.set(k, [...(groups.get(k) ?? []), n]);
  });
  groups.forEach((list, k) => {
    const [ax, ay] = k.split(",").map(Number);
    const toRight = ax > W / 2;
    const r = 115;
    list.forEach((n, i) => {
      const spread = Math.min(Math.PI * 1.5, 0.5 * list.length);
      const t = list.length === 1 ? 0 : -spread / 2 + (spread * i) / (list.length - 1);
      const ang = (toRight ? 0 : Math.PI) + t - (toRight ? 0 : 0.6);
      pos.set(n.id, { x: Math.max(30, Math.min(W - 30, ax + r * Math.cos(ang))), y: Math.max(20, Math.min(H - 20, ay + r * Math.sin(ang) * 0.9)) });
    });
  });

  const color = (n: Node) => (n.fraud ? "var(--fraud)" : n.role === "case" ? "var(--accent)" : "var(--muted)");
  const icon: Record<string, string> = { customer: "●", recipient: "◆", device: "▲" };

  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} className="grafo" role="img" aria-label="Grafo de relacionamentos">
        {edges.map((e, i) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          return (
            <g key={i}>
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={"edge " + e.kind} />
              {(e.count ?? 0) > 1 && (
                <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 3} className="edge-label">
                  {e.count}×
                </text>
              )}
            </g>
          );
        })}
        {nodes.map((n) => {
          const p = pos.get(n.id)!;
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`}>
              <title>
                {n.kind}: {n.label}
                {n.fraud ? " (fraude confirmada)" : ""}
              </title>
              <circle r={n.role === "case" ? 13 : 9} fill="var(--card)" stroke={color(n)} strokeWidth={n.role === "case" ? 2.5 : 1.5} />
              <text textAnchor="middle" dy="4" fill={color(n)} fontSize={n.role === "case" ? 11 : 9}>
                {icon[n.kind ?? "customer"]}
              </text>
              <text textAnchor="middle" dy={n.role === "case" ? 27 : 21} className="node-label">
                {n.role === "case" ? (n.label ?? "").slice(0, 18) : (n.label ?? "").replace(/^(Cliente|Aparelho) /, "").slice(0, 8)}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="legend muted">
        ● cliente · ◆ chave de destino · ▲ aparelho · <span style={{ color: "var(--fraud)" }}>vermelho</span> = fraude confirmada
      </div>
    </div>
  );
}
