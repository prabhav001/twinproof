import { useMemo, useRef, useState } from "react";

export interface Series {
  name: string;
  values: number[];
  color: string;
  dash?: boolean;
  width?: number;
  area?: boolean;
  step?: boolean;
}

interface Props {
  series: Series[];
  height?: number;
  xLabel?: string;
  yLabel?: string;
  x0?: number;                         // x value of index 0
  band?: { from: number; to: number; color: string; label?: string }[];
  vlines?: { at: number; color: string; label?: string }[];
  yZero?: boolean;                     // include 0 in the y range
  symmetric?: boolean;                 // y range symmetric around 0
  format?: (v: number) => string;
  zoom?: boolean;
  morph?: { from: number[]; to: number[]; t: number; color: string; name: string };
}

const W = 720;
const M = { l: 46, r: 14, t: 12, b: 30 };

function ticks(lo: number, hi: number, n = 5): number[] {
  const span = hi - lo || 1;
  const step0 = span / n;
  const mag = Math.pow(10, Math.floor(Math.log10(step0)));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => span / s <= n + 1) || step0;
  const out: number[] = [];
  for (let v = Math.ceil(lo / step) * step; v <= hi + 1e-9; v += step) out.push(+v.toFixed(10));
  return out;
}

/** Small SVG line chart with hover read-out and drag-to-zoom on x (double-click resets). */
export default function LineChart({ series, height = 240, xLabel, yLabel, x0 = 0, band = [], vlines = [], yZero, symmetric,
  format = (v) => (Math.abs(v) >= 1000 ? v.toFixed(0) : Math.abs(v) >= 10 ? v.toFixed(1) : v.toFixed(3)), zoom = true, morph }: Props) {
  const n = Math.max(1, ...series.map((s) => s.values.length), morph ? morph.from.length : 0);
  const [win, setWin] = useState<[number, number] | null>(null);
  const [hover, setHover] = useState<number | null>(null);
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const ref = useRef<SVGSVGElement>(null);
  const H = height;
  const [a, b] = win ?? [0, n - 1];

  const morphVals = morph ? morph.from.map((v, i) => v + (morph.to[i] - v) * morph.t) : null;

  const [ylo, yhi] = useMemo(() => {
    let lo = Infinity, hi = -Infinity;
    const all = [...series.map((s) => s.values), ...(morph ? [morph.from, morph.to] : [])];
    for (const vals of all) for (let i = Math.max(0, Math.floor(a)); i <= Math.min(vals.length - 1, Math.ceil(b)); i++) {
      if (vals[i] < lo) lo = vals[i];
      if (vals[i] > hi) hi = vals[i];
    }
    if (!isFinite(lo)) { lo = 0; hi = 1; }
    if (yZero) { lo = Math.min(lo, 0); hi = Math.max(hi, 0); }
    if (symmetric) { const m = Math.max(Math.abs(lo), Math.abs(hi)); lo = -m; hi = m; }
    const pad = (hi - lo || 1) * 0.08;
    return [yZero && lo >= 0 ? 0 : lo - pad, hi + pad];
  }, [series, a, b, yZero, symmetric, morph]);

  const sx = (i: number) => M.l + ((i - a) / Math.max(1e-9, b - a)) * (W - M.l - M.r);
  const sy = (v: number) => M.t + (1 - (v - ylo) / (yhi - ylo || 1)) * (H - M.t - M.b);
  const inv = (px: number) => a + ((px - M.l) / (W - M.l - M.r)) * (b - a);

  const path = (vals: number[], step?: boolean) => {
    let d = "";
    const lo = Math.max(0, Math.floor(a) - 1), hi = Math.min(vals.length - 1, Math.ceil(b) + 1);
    for (let i = lo; i <= hi; i++) {
      const x = sx(i), y = sy(vals[i]);
      if (i === lo) d += `M${x.toFixed(2)},${y.toFixed(2)}`;
      else if (step) d += `H${x.toFixed(2)}V${y.toFixed(2)}`;
      else d += `L${x.toFixed(2)},${y.toFixed(2)}`;
    }
    return d;
  };

  const toLocal = (e: React.MouseEvent) => {
    const r = ref.current!.getBoundingClientRect();
    return ((e.clientX - r.left) / r.width) * W;
  };
  const onMove = (e: React.MouseEvent) => {
    const px = toLocal(e);
    const i = Math.round(inv(px));
    setHover(i >= 0 && i < n ? i : null);
    if (drag) setDrag([drag[0], px]);
  };
  const onUp = () => {
    if (drag && zoom) {
      const [p, q] = [Math.min(...drag), Math.max(...drag)];
      if (q - p > 12) {
        const ia = Math.max(0, Math.floor(inv(p))), ib = Math.min(n - 1, Math.ceil(inv(q)));
        if (ib - ia >= 3) setWin([ia, ib]);
      }
    }
    setDrag(null);
  };

  const xt = ticks(a + x0, b + x0, 6).map((v) => v - x0).filter((v) => v >= a - 1e-9 && v <= b + 1e-9);
  const yt = ticks(ylo, yhi, 4);

  return (
    <div className="chart">
      <svg ref={ref} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={yLabel ? `${yLabel} versus ${xLabel}` : "chart"}
        onMouseMove={onMove} onMouseLeave={() => { setHover(null); setDrag(null); }}
        onMouseDown={(e) => zoom && setDrag([toLocal(e), toLocal(e)])} onMouseUp={onUp}
        onDoubleClick={() => setWin(null)} style={{ cursor: zoom ? "crosshair" : "default" }}>
        <defs>
          <clipPath id={`clip-${H}-${series.length}`}><rect x={M.l} y={M.t - 2} width={W - M.l - M.r} height={H - M.t - M.b + 4} /></clipPath>
        </defs>
        {yt.map((v) => (
          <g key={`y${v}`} className="axis">
            <line className="gridline" x1={M.l} x2={W - M.r} y1={sy(v)} y2={sy(v)} />
            <text x={M.l - 8} y={sy(v) + 3} textAnchor="end">{format(v)}</text>
          </g>
        ))}
        {xt.map((v) => (
          <g key={`x${v}`} className="axis">
            <line x1={sx(v)} x2={sx(v)} y1={H - M.b} y2={H - M.b + 4} />
            <text x={sx(v)} y={H - M.b + 16} textAnchor="middle">{+(v + x0).toFixed(2)}</text>
          </g>
        ))}
        <line x1={M.l} x2={W - M.r} y1={H - M.b} y2={H - M.b} stroke="var(--line-2)" />
        {xLabel && <text x={W - M.r} y={H - 2} textAnchor="end" style={{ font: "500 10px var(--mono)", fill: "var(--ink-3)" }}>{xLabel}</text>}
        {yLabel && <text x={M.l} y={M.t - 2} style={{ font: "500 10px var(--mono)", fill: "var(--ink-3)" }} dy={-2}>{yLabel}</text>}
        <g clipPath={`url(#clip-${H}-${series.length})`}>
          {band.map((bd, k) => (
            <g key={`b${k}`}>
              <rect x={sx(bd.from - 0.5)} width={Math.max(0, sx(bd.to + 0.5) - sx(bd.from - 0.5))} y={M.t} height={H - M.t - M.b} fill={bd.color} />
              {bd.label && <text x={sx(bd.from - 0.5) + 6} y={M.t + 12} style={{ font: "500 10px var(--mono)", fill: "var(--ink-3)" }}>{bd.label}</text>}
            </g>
          ))}
          {vlines.map((vl, k) => (
            <g key={`v${k}`}>
              <line x1={sx(vl.at)} x2={sx(vl.at)} y1={M.t} y2={H - M.b} stroke={vl.color} strokeDasharray="3 3" />
              {vl.label && <text x={sx(vl.at) + 5} y={M.t + 12} style={{ font: "500 10px var(--mono)", fill: vl.color }}>{vl.label}</text>}
            </g>
          ))}
          {symmetric && <line x1={M.l} x2={W - M.r} y1={sy(0)} y2={sy(0)} stroke="var(--line-3)" />}
          {series.map((s) => (
            <g key={s.name}>
              {s.area && <path d={`${path(s.values, s.step)}L${sx(Math.min(n - 1, Math.ceil(b) + 1))},${sy(Math.max(ylo, 0))}L${sx(Math.max(0, Math.floor(a) - 1))},${sy(Math.max(ylo, 0))}Z`} fill={s.color} opacity={0.08} />}
              <path d={path(s.values, s.step)} fill="none" stroke={s.color} strokeWidth={s.width ?? 1.6} strokeDasharray={s.dash ? "4 3" : undefined} strokeLinejoin="round" />
            </g>
          ))}
          {morph && morphVals && <path d={path(morphVals)} fill="none" stroke={morph.color} strokeWidth={1.9} strokeLinejoin="round" />}
        </g>
        {hover !== null && hover >= a && hover <= b && (
          <g>
            <line x1={sx(hover)} x2={sx(hover)} y1={M.t} y2={H - M.b} stroke="var(--ink-3)" strokeDasharray="2 3" />
            {series.map((s) => s.values[hover] !== undefined && (
              <circle key={s.name} cx={sx(hover)} cy={sy(s.values[hover])} r={3.2} fill="#fff" stroke={s.color} strokeWidth={1.6} />
            ))}
          </g>
        )}
        {drag && Math.abs(drag[1] - drag[0]) > 2 && (
          <rect x={Math.min(...drag)} width={Math.abs(drag[1] - drag[0])} y={M.t} height={H - M.t - M.b} fill="rgba(10,143,191,0.10)" stroke="rgba(10,143,191,0.5)" />
        )}
      </svg>
      {hover !== null && hover >= a && hover <= b && (
        <div className="tip" style={{ left: `${(sx(hover) / W) * 100}%`, top: `${(M.t / H) * 100}%` }}>
          <div style={{ opacity: 0.7 }}>{xLabel ?? "x"} = {+(hover + x0).toFixed(2)}</div>
          {series.map((s) => s.values[hover] !== undefined && (
            <div key={s.name}><span className="sw" style={{ background: s.color }} />{s.name}: {format(s.values[hover])}</div>
          ))}
        </div>
      )}
      {zoom && win && (
        <button className="btn sm" style={{ position: "absolute", right: 14, top: 6 }} onClick={() => setWin(null)}>Reset zoom</button>
      )}
    </div>
  );
}

export function Legend({ items }: { items: { name: string; color: string; dash?: boolean }[] }) {
  return (
    <div className="legend">
      {items.map((it) => (
        <span key={it.name}><i className={it.dash ? "dash" : ""} style={{ background: it.color, borderColor: it.color }} />{it.name}</span>
      ))}
    </div>
  );
}
