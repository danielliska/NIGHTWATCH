import { useMemo, useState } from "react";
import { Stats } from "../api";
import { fmtNum } from "./ui";

// Severity is an ordered state: fixed colours, always shown with a text label
// (legend + tooltip), never colour alone.
const SEVERITIES = [
  { key: "critical", label: "Critical", color: "var(--sev-critical)" },
  { key: "high", label: "High", color: "var(--sev-high)" },
  { key: "medium", label: "Medium", color: "var(--sev-medium)" },
  { key: "low", label: "Low", color: "var(--sev-low)" },
] as const;

type Bucket = Stats["timeline"][number];

function niceMax(v: number): number {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / p;
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return step * p;
}

function timeLabel(iso: string): string {
  return new Date(iso).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false });
}

interface BarChartProps {
  data: Bucket[];
  height?: number;
  series: { key: keyof Bucket; label: string; color: string }[];
  title: string;
}

/** Vertical (optionally stacked) bar chart over time buckets with hover tooltip. */
export function TimeBars({ data, height = 170, series, title }: BarChartProps) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 720;
  const H = height;
  const pad = { l: 34, r: 8, t: 8, b: 22 };
  const totals = data.map((d) => series.reduce((s, x) => s + (Number(d[x.key]) || 0), 0));
  const max = niceMax(Math.max(1, ...totals));
  const innerW = W - pad.l - pad.r;
  const innerH = H - pad.t - pad.b;
  const slot = innerW / Math.max(1, data.length);
  const barW = Math.max(2, slot - 2); // 2px surface gap between bars
  const y = (v: number) => pad.t + innerH - (v / max) * innerH;
  const ticks = [0, max / 2, max];

  return (
    <div className="chart" onMouseLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={title}>
        {ticks.map((t) => (
          <g key={t}>
            <line className="grid-line" x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} />
            <text x={pad.l - 6} y={y(t) + 3} textAnchor="end">{fmtNum(Math.round(t))}</text>
          </g>
        ))}
        {data.map((d, i) => {
          let acc = 0;
          const x = pad.l + i * slot + 1;
          const segs = series.map((s) => {
            const v = Number(d[s.key]) || 0;
            const y0 = y(acc);
            acc += v;
            const y1 = y(acc);
            return { s, v, y0, y1 };
          }).filter((g) => g.v > 0);
          return (
            <g key={i} onMouseEnter={() => setHover(i)}>
              <rect x={pad.l + i * slot} y={pad.t} width={slot} height={innerH} fill="transparent" />
              {segs.map((g, j) => {
                const h = Math.max(1, g.y0 - g.y1 - (j < segs.length - 1 ? 2 : 0));
                const top = j === segs.length - 1;
                return top ? (
                  <path key={g.s.key as string} fill={g.s.color} opacity={hover === null || hover === i ? 1 : 0.55}
                        d={roundedTop(x, g.y0 - h, barW, h, Math.min(4, barW / 2))} />
                ) : (
                  <rect key={g.s.key as string} x={x} y={g.y0 - h} width={barW} height={h} fill={g.s.color}
                        opacity={hover === null || hover === i ? 1 : 0.55} />
                );
              })}
            </g>
          );
        })}
        <line className="axis-line" x1={pad.l} x2={W - pad.r} y1={y(0)} y2={y(0)} />
        {data.map((d, i) => (i % 6 === 0 ? (
          <text key={i} x={pad.l + i * slot + slot / 2} y={H - 6} textAnchor="middle">{timeLabel(d.t)}</text>
        ) : null))}
      </svg>
      {hover !== null && data[hover] && (
        <div className="tooltip" style={{ left: `${((pad.l + hover * slot + slot / 2) / W) * 100}%`, top: 0 }}>
          <div className="t-title">{timeLabel(data[hover].t)}</div>
          {series.map((s) => (
            <div className="t-row" key={s.key as string}>
              <span className="swatch" style={{ background: s.color }} />{s.label}<b>{fmtNum(Number(data[hover][s.key]) || 0)}</b>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function roundedTop(x: number, y: number, w: number, h: number, r: number): string {
  const rr = Math.min(r, h);
  return `M${x},${y + h} L${x},${y + rr} Q${x},${y} ${x + rr},${y} L${x + w - rr},${y} Q${x + w},${y} ${x + w},${y + rr} L${x + w},${y + h} Z`;
}

export function AlertTimeline({ data }: { data: Bucket[] }) {
  const series = useMemo(() => SEVERITIES.map((s) => ({ key: s.key as keyof Bucket, label: s.label, color: s.color })), []);
  return (
    <>
      <div className="legend" style={{ marginBottom: 8 }}>
        {SEVERITIES.map((s) => <span key={s.key}><i className="swatch" style={{ background: s.color }} />{s.label}</span>)}
      </div>
      <TimeBars data={data} series={series} title="New alerts over time by severity" />
    </>
  );
}

export function EventTimeline({ data }: { data: Bucket[] }) {
  return <TimeBars data={data} height={120} title="Ingested events over time"
                   series={[{ key: "events", label: "Events", color: "var(--accent)" }]} />;
}

/** Horizontal single-series bars with value labels (ranked lists). */
export function HBars({ items, color = "var(--accent)" }: {
  items: { label: string; value: number; title?: string; color?: string; onClick?: () => void }[]; color?: string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div>
      {items.map((i) => (
        <div className="hbar" key={i.label} title={i.title ?? `${i.label}: ${i.value}`}
             style={{ cursor: i.onClick ? "pointer" : undefined }} onClick={i.onClick}>
          <span className="hbar-label">{i.label}</span>
          <span className="hbar-track"><span className="hbar-fill" style={{ width: `${(i.value / max) * 100}%`, background: i.color ?? color, display: "block" }} /></span>
          <span className="hbar-value">{fmtNum(i.value)}</span>
        </div>
      ))}
    </div>
  );
}
