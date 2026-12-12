/**
 * مكوّنات الرسوم البيانية — SVG خالص بلا مكتبة خارجية.
 *
 * مقصودة أن تُقرأ كجزء من نظام التصميم: كل مكوّن يستهلك `data` ويُعرض
 * بألوان من CSS variables — فيتبقّى متوافقاً مع السمة الداكنة/الفاتحة
 * من ملف الأنماط وحده.
 */
import { useId } from 'react'

/** نقاط متسلسلة زمنية — الخط الزمني لحجم الأحداث. */
export interface SeriesPoint {
  timestamp: string
  count: number
}

/** استخراج قائمة خطورة فريدة بترتيب من السياق إلى الخطورة الأعلى. */
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'informational', 'info']

/** لون كل خطورة — متغيّرات CSS (تُستبدل تلقائياً مع السمة). */
export function severityColorKey(sev: string): string {
  const s = sev?.toLowerCase() ?? ''
  if (s === 'critical') return 'var(--critical)'
  if (s === 'high') return 'var(--high)'
  if (s === 'medium' || s === 'warn') return 'var(--medium)'
  if (s === 'low' || s === 'ok') return 'var(--low)'
  if (s === 'info' || s === 'informational') return 'var(--info)'
  return 'var(--text-muted)'
}

/** فئة بادج الخطورة (السماوي بالكامل) — للجداول. */
export function severityClass(sev?: string | null): string {
  const s = sev?.toLowerCase() ?? ''
  if (s === 'critical') return 'sev sev--critical'
  if (s === 'high') return 'sev sev--high'
  if (s === 'medium' || s === 'warn') return 'sev sev--medium'
  if (s === 'low' || s === 'ok') return 'sev sev--low'
  if (s === 'info' || s === 'informational') return 'sev sev--informational'
  return 'sev sev--unknown'
}

/**
 * مساحة زمنية (Area chart) مع تدرّج تحت الخط ونقطة سايانية متوهّجة.
 * `height` بالبكسل؛ `color` لون تعبئة افتراضياً بلون المميز.
 */
export function AreaChart({
  data,
  height = 150,
  color = 'var(--accent)',
  xLabel = (p) => new Date(p.timestamp).toLocaleTimeString('ar', { hour: '2-digit', minute: '2-digit' }),
}: {
  data: SeriesPoint[]
  height?: number
  color?: string
  xLabel?: (p: SeriesPoint) => string
}) {
  const gradId = useId()
  const glowId = useId()
  if (data.length === 0) return <p className="chart__empty">لا بيانات بعد</p>

  const width = 1000 // نطاق SVG يُقاس لاحقاً من CSS (width:100%)
  const padTop = 10
  const padBottom = 24
  const innerH = height - padTop - padBottom
  const max = Math.max(...data.map((d) => d.count), 1)

  const pts = data.map((d, i) => {
    const x = data.length === 1 ? width / 2 : (i / (data.length - 1)) * width
    const y = padTop + innerH - (d.count / max) * innerH
    return { x, y, d }
  })

  const line = pts.map((p) => `${p.x},${p.y}`).join(' ')
  const area = `M0,${height} L${pts[0]?.x ?? 0},${pts[0]?.y ?? height} ${pts
    .map((p) => `L${p.x},${p.y}`)
    .join(' ')} L${width},${height} Z`

  const lastPt = pts[pts.length - 1]

  return (
    <div className="chart">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        preserveAspectRatio="none"
        role="img"
        aria-label="حجم الأحداث عبر الزمن"
      >
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.35" />
            <stop offset="100%" stopColor={color} stopOpacity="0.02" />
          </linearGradient>
          <filter id={glowId} x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        {/* خطوط دليل أفقية */}
        {[0.25, 0.5, 0.75, 1].map((t) => {
          const y = padTop + innerH - t * innerH
          return (
            <line key={t} x1="0" y1={y} x2={width} y2={y} stroke="var(--border)" strokeDasharray="3 4" strokeWidth="1" />
          )
        })}
        <path d={area} fill={`url(#${gradId})`} />
        <polyline className="chart__line" points={line} fill="none" stroke={color} strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
        {lastPt && (
          <g>
            <circle cx={lastPt.x} cy={lastPt.y} r="7" fill={color} opacity="0.2">
              <animate attributeName="r" values="4;9;4" dur="2s" repeatCount="indefinite" />
            </circle>
            <circle cx={lastPt.x} cy={lastPt.y} r="4" fill={color} stroke="var(--surface)" strokeWidth="2" filter={`url(#${glowId})`} />
          </g>
        )}
      </svg>
      <div className="chart__axis">
        <span>{data[0] ? xLabel(data[0]) : ''}</span>
        <span>{lastPt ? xLabel(lastPt.d) : ''}</span>
      </div>
    </div>
  )
}

/** توزيع خطورة — حلقات (Donut) تُظهر العدد الكلي ونسبة كل جزء. */
export function SeverityDonut({
  data,
  size = 190,
}: {
  data: Array<{ severity: string; count: number }>
  size?: number
}) {
  if (!data.length) return <p className="chart__empty">لا بيانات بعد</p>

  const ordered = [...data].sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity)
  )
  const total = ordered.reduce((s, d) => s + d.count, 0) || 1
  const r = size / 2 - 14
  const cx = size / 2
  const cy = size / 2
  const circumference = 2 * Math.PI * r

  // لكل شريحة: طول فعلي من المحيط، والـ offset يبدأ عند 0 ويزداد.
  let offset = 0
  const segments = ordered.map((d) => {
    const dash = (d.count / total) * circumference
    const seg = { ...d, dash, offset, pct: (d.count / total) * 100 }
    offset += dash
    return seg
  })

  return (
    <div className="donut">
      <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size}>
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="var(--surface-3)" strokeWidth="14" />
        {segments.map((s, i) => (
          <circle
            key={i}
            cx={cx}
            cy={cy}
            r={r}
            fill="none"
            stroke={severityColorKey(s.severity)}
            strokeWidth="14"
            strokeDasharray={`${Math.max(s.dash - 2, 0.01)} ${circumference - Math.max(s.dash, 2)}`}
            strokeDashoffset={-s.offset}
            transform={`rotate(-90 ${cx} ${cy})`}
            style={{ transition: 'stroke-dasharray 0.6s ease' }}
          />
        ))}
        <text x={cx} y={cy - 5} textAnchor="middle" className="donut__value">{total}</text>
        <text x={cx} y={cy + 15} textAnchor="middle" className="donut__label">حدثًا</text>
      </svg>
      <div className="donut__legend">
        {ordered.slice(0, 5).map((d) => (
          <span key={d.severity} className="donut__item">
            <span className="donut__item-inner">
              <i style={{ background: severityColorKey(d.severity) }} />
              {d.severity}
            </span>
            <span className="donut__pct">
              {((d.count / total) * 100).toFixed(1)}% · {d.count}
            </span>
          </span>
        ))}
      </div>
    </div>
  )
}

function severityRank(s: string): number {
  const sl = s?.toLowerCase() ?? ''
  const i = SEVERITY_ORDER.indexOf(sl)
  return i === -1 ? 99 : i
}

/** أعمدة أفقية لتوزيع المصادر — كل مصدر ونسبته. */
export function SourceBars({ data }: { data: Array<{ source: string; count: number }> }) {
  if (!data.length) return <p className="chart__empty">لا بيانات بعد</p>
  const total = data.reduce((s, d) => s + d.count, 0) || 1
  const top = data.slice(0, 8)
  return (
    <div className="bars">
      {top.map((d) => (
        <div key={d.source} className="bars__row">
          <span className="bars__label">{d.source}</span>
          <div className="bars__track">
            <div className="bars__fill" style={{ width: `${(d.count / total) * 100}%` }} />
          </div>
          <span className="bars__value">{d.count.toLocaleString('ar-EG')}</span>
        </div>
      ))}
    </div>
  )
}

/** خط رقمي مصغّر (sparkline) لبطاقات KPI — نقطة واحدة متحرّكة بالكثير. */
export function Sparkline({
  data,
  color = 'var(--accent)',
  height = 34,
}: {
  data: number[]
  color?: string
  height?: number
}) {
  const gradId = useId()
  if (!data.length) return <div className="kpi__spark" />

  const width = 120
  const max = Math.max(...data, 1)
  const min = Math.min(...data, 0)
  const range = max - min || 1
  const pts = data.map((v, i) => ({
    x: data.length === 1 ? width / 2 : (i / (data.length - 1)) * width,
    y: height - 3 - ((v - min) / range) * (height - 6),
  }))

  const line = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x},${p.y}`).join(' ')
  const area = `${line} L${width},${height} L0,${height} Z`
  const last = pts[pts.length - 1]

  return (
    <svg className="kpi__spark" width="100%" height={height} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none">
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.3" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gradId})`} />
      <path d={line} fill="none" stroke={color} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      {last && <circle cx={last.x} cy={last.y} r="2.2" fill={color} />}
    </svg>
  )
}
