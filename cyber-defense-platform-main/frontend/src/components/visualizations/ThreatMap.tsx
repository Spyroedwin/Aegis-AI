// src/components/visualizations/ThreatMap.tsx
import { useEffect, useRef, useMemo } from "react";
import * as d3 from "d3";
import type { Alert } from "../../types/alert";

interface ThreatMapProps {
  fullHeight?: boolean;
  alerts: Alert[];
}

const TYPE_COLORS: Record<string, string> = {
  dos: "var(--danger)",
  brute_force: "var(--warn)",
  port_scan: "var(--info)",
  c2: "var(--warn)",
  malware: "var(--danger)",
  insider: "var(--accent)",
  honeypot: "var(--accent)",
  anomaly: "var(--accent)",
  hitl_pending: "var(--info)",
};

interface NodeDatum extends d3.SimulationNodeDatum {
  id: string;
  ip: string;
  role: "src" | "dst";
  type: string;
  count: number;
  r: number;
}

// Don't extend SimulationLinkDatum — strict mode rejects string assignment to source/target
interface LinkDatum {
  source: string | NodeDatum;
  target: string | NodeDatum;
  type: string;
  count: number;
}

export function ThreatMap({ alerts, fullHeight = false }: ThreatMapProps) {
  const svgRef = useRef<SVGSVGElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  const { nodes, links } = useMemo(() => {
    const nodeMap = new Map<string, NodeDatum>();
    const linkMap = new Map<string, LinkDatum>();

    alerts.forEach((a) => {
      // src node
      const srcKey = `src-${a.src_ip}`;
      if (!nodeMap.has(srcKey)) {
        nodeMap.set(srcKey, {
          id: srcKey,
          ip: a.src_ip,
          role: "src",
          type: a.type,
          count: 0,
          r: 0,
        });
      }
      nodeMap.get(srcKey)!.count++;

      // dst node
      const dstKey = `dst-${a.dst_ip}`;
      if (!nodeMap.has(dstKey)) {
        nodeMap.set(dstKey, {
          id: dstKey,
          ip: a.dst_ip,
          role: "dst",
          type: a.type,
          count: 0,
          r: 0,
        });
      }
      nodeMap.get(dstKey)!.count++;

      // link
      const linkKey = `${srcKey}→${dstKey}`;
      if (!linkMap.has(linkKey)) {
        linkMap.set(linkKey, {
          source: srcKey,
          target: dstKey,
          type: a.type,
          count: 0,
        });
      }
      linkMap.get(linkKey)!.count++;
    });

    // cap to top 24 nodes by count to keep it readable
    const topNodes = [...nodeMap.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 24);

    const nodeIds = new Set(topNodes.map((n) => n.id));
    const topLinks = [...linkMap.values()].filter(
      (l) => nodeIds.has(l.source as string) && nodeIds.has(l.target as string),
    );

    // radius scaled by count
    const maxCount = Math.max(...topNodes.map((n) => n.count), 1);
    topNodes.forEach((n) => {
      n.r = 5 + (n.count / maxCount) * 14;
    });

    return { nodes: topNodes, links: topLinks };
  }, [alerts]);

  useEffect(() => {
    const svg = svgRef.current;
    const container = containerRef.current;
    if (!svg || !container || !nodes.length) return;

    const W = container.clientWidth || 500;
    const H = fullHeight ? 500 : 260;
    svg.setAttribute("width", String(W));
    svg.setAttribute("height", String(H));

    // clear
    d3.select(svg).selectAll("*").remove();

    const g = d3.select(svg).append("g");

    // zoom
    d3.select(svg).call(
      d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.4, 3])
        .on("zoom", (e) => g.attr("transform", e.transform)),
    );

    // simulation
    const sim = d3
      .forceSimulation(nodes)
      .force(
        "link",
        d3
          .forceLink<NodeDatum, LinkDatum>(links)
          .id((d) => d.id)
          .distance(60)
          .strength(0.4),
      )
      .force("charge", d3.forceManyBody().strength(-120))
      .force("center", d3.forceCenter(W / 2, H / 2))
      .force(
        "collision",
        d3.forceCollide<NodeDatum>((d) => d.r + 4),
      );

    // links
    const link = g
      .append("g")
      .selectAll("line")
      .data(links)
      .join("line")
      .attr("stroke", (d: LinkDatum) => TYPE_COLORS[d.type] ?? "var(--border-subtle)")
      .attr("stroke-opacity", 0.25)
      .attr("stroke-width", (d: LinkDatum) => Math.min(d.count * 0.6 + 0.5, 3));

    // node groups
    const node = g
      .append("g")
      .selectAll("g")
      .data(nodes)
      .join("g")
      .style("cursor", "pointer")
      .call(
        d3
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          .drag<any, any>()
          .on("start", (e, d) => {
            if (!e.active) sim.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
          })
          .on("drag", (e, d) => {
            d.fx = e.x;
            d.fy = e.y;
          })
          .on("end", (e, d) => {
            if (!e.active) sim.alphaTarget(0);
            d.fx = null;
            d.fy = null;
          }),
      );

    // outer glow ring for src nodes (attackers)
    node
      .filter((d: NodeDatum) => d.role === "src")
      .append("circle")
      .attr("r", (d) => d.r + 4)
      .attr("fill", "none")
      .attr("stroke", (d) => TYPE_COLORS[d.type] ?? "var(--danger)")
      .attr("stroke-width", 1)
      .attr("stroke-opacity", 0.3)
      .attr("stroke-dasharray", "3 2");

    // main circle
    node
      .append("circle")
      .attr("r", (d) => d.r)
      .attr("fill", (d) => {
        const c = TYPE_COLORS[d.type] ?? "var(--text-dim)";
        return d.role === "src" ? `${c}30` : "rgba(0,212,232,0.08)";
      })
      .attr("stroke", (d) =>
        d.role === "src"
          ? (TYPE_COLORS[d.type] ?? "var(--danger)")
          : "rgba(0,212,232,0.4)",
      )
      .attr("stroke-width", 1.5);

    // IP label (only for larger nodes)
    node
      .filter((d: NodeDatum) => d.r > 10)
      .append("text")
      .text((d) => d.ip)
      .attr("text-anchor", "middle")
      .attr("dy", "0.35em")
      .attr("font-family", "var(--font-mono)")
      .attr("font-size", 7)
      .attr("fill", (d) =>
        d.role === "src" ? (TYPE_COLORS[d.type] ?? "var(--danger)") : "var(--accent)",
      )
      .attr("fill-opacity", 0.85)
      .style("pointer-events", "none");

    // tooltip
    const tooltip = d3
      .select(container)
      .append("div")
      .style("position", "absolute")
      .style("pointer-events", "none")
      .style("opacity", "0")
      .style("background", "var(--bg-surface)")
      .style("border", "1px solid var(--border-subtle)")
      .style("border-radius", "2px")
      .style("padding", "7px 10px")
      .style("font-family", "var(--font-mono)")
      .style("font-size", "11px")
      .style("color", "var(--text-head)")
      .style("z-index", "10")
      .style("max-width", "160px")
      .style("line-height", "1.6");

    node
      .on("mouseover", (e: MouseEvent, d: NodeDatum) => {
        tooltip
          .html(
            `<div style="color:${TYPE_COLORS[d.type] ?? "var(--accent)"};font-weight:700;letter-spacing:0.08em;text-transform:uppercase;margin-bottom:4px">${d.role === "src" ? "⚠ Attacker" : "◎ Target"}</div>${d.ip}<br/><span style="color:var(--text-muted)">${d.type} · ${d.count} event${d.count !== 1 ? "s" : ""}</span>`,
          )
          .style("opacity", "1")
          .style("left", `${e.offsetX + 12}px`)
          .style("top", `${e.offsetY - 10}px`);
      })
      .on("mousemove", (e: MouseEvent) => {
        tooltip
          .style("left", `${e.offsetX + 12}px`)
          .style("top", `${e.offsetY - 10}px`);
      })
      .on("mouseout", () => tooltip.style("opacity", "0"));

    sim.on("tick", () => {
      link
        .attr("x1", (d) => (d.source as NodeDatum).x ?? 0)
        .attr("y1", (d) => (d.source as NodeDatum).y ?? 0)
        .attr("x2", (d) => (d.target as NodeDatum).x ?? 0)
        .attr("y2", (d) => (d.target as NodeDatum).y ?? 0);
      node.attr("transform", (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    return () => {
      sim.stop();
      tooltip.remove();
    };
  }, [nodes, links, fullHeight]);

  if (!alerts.length) {
    return (
      <div
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          borderRadius: 2,
          padding: "40px 20px",
          textAlign: "center",
          fontFamily: "DM Mono, monospace",
          fontSize: 10,
          color: "var(--text-soft)",
        }}
      >
        No alert data for threat map
      </div>
    );
  }

  return (
    <>
      <style>{CSS}</style>
      <div className="tm-root">
        <div className="tm-header">
          <svg
            width="13"
            height="13"
            viewBox="0 0 24 24"
            fill="none"
            stroke="var(--danger)"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
          <span className="tm-label">Threat Map</span>
          <span className="tm-hint">drag nodes · scroll to zoom</span>
          <div className="tm-legend">
            <span className="tm-leg-item">
              <span className="tm-leg-src" />
              Attacker
            </span>
            <span className="tm-leg-item">
              <span className="tm-leg-dst" />
              Target
            </span>
          </div>
        </div>
        <div className="tm-canvas" ref={containerRef}>
          <svg ref={svgRef} style={{ display: "block", width: "100%" }} />
        </div>
      </div>
    </>
  );
}

const CSS = `
.tm-root {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
}
.tm-header {
  display: flex; align-items: center; gap: 7px;
  padding: 12px 16px 10px; border-bottom: 1px solid var(--border-subtle); flex-wrap: wrap;
}
.tm-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-muted); flex: 1;
}
.tm-hint {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); letter-spacing: 0.06em;
}
.tm-legend { display: flex; gap: 10px; }
.tm-leg-item {
  display: flex; align-items: center; gap: 5px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted);
}
.tm-leg-src {
  width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0;
  border: 1.5px solid var(--danger); background: rgba(224,60,82,0.15);
}
.tm-leg-dst {
  width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0;
  border: 1.5px solid rgba(0,212,232,0.4); background: rgba(0,212,232,0.08);
}
.tm-canvas { position: relative; overflow: hidden; }
`;
