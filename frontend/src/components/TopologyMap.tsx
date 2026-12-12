import { useMemo } from 'react'

import type { TopologyEdge, TopologyNode, TopologyResponse } from '../lib/dashboardApi'

const NODE_ICON: Record<string, string> = {
  core: '◈',
  device: '▣',
  source: '⌁',
  storage: '⛁',
  index: '⌗',
  project: '⇢',
}

const STATUS_LABEL: Record<string, string> = {
  online: 'متصل',
  active: 'نشط',
  silent: 'صامت',
  failed: 'متوقف',
  unknown: 'غير معروف',
}

function nodeRadius(node: TopologyNode): number {
  if (node.kind === 'core') return 36
  if (node.kind === 'project') return 26
  if (node.kind === 'storage' || node.kind === 'index') return 24
  if (node.kind === 'source') return 20
  return 20
}

function metaString(node: TopologyNode, key: string): string {
  const value = (node.meta ?? {})[key]
  return typeof value === 'string' ? value : ''
}

function metaList(node: TopologyNode, key: string): string[] {
  const value = (node.meta ?? {})[key]
  return Array.isArray(value) ? value.map(String) : []
}

function isUnregistered(node: TopologyNode): boolean {
  return (node.meta ?? {}).unregistered === true
}

function positionsFor(data: TopologyResponse): {
  positions: Record<string, { x: number; y: number }>
  height: number
  coreY: number
} {
  const positions: Record<string, { x: number; y: number }> = {}
  const devices = data.nodes.filter((node) => node.kind === 'device')
  const sources = data.nodes.filter((node) => node.kind === 'source')

  const baseHeight = Math.max(
    440,
    110 + devices.length * 48,
    110 + Math.ceil(sources.length / 3) * 54
  )
  const height = baseHeight + 40
  const coreY = Math.round(height / 2)

  devices.forEach((node, index) => {
    positions[node.id] = { x: 112, y: 76 + index * 48 }
  })
  sources.forEach((node, index) => {
    positions[node.id] = {
      x: 330 + (index % 3) * 108,
      y: 58 + Math.floor(index / 3) * 54,
    }
  })
  positions.core = { x: 500, y: coreY }
  positions.storage = { x: 356, y: coreY + 158 }
  positions.index = { x: 636, y: coreY + 158 }
  positions.project_2 = { x: 870, y: coreY - 78 }
  positions.project_3 = { x: 870, y: coreY + 78 }
  return { positions, height, coreY }
}

function edgePath(
  from: { x: number; y: number },
  to: { x: number; y: number }
): string {
  const dx = Math.abs(to.x - from.x) * 0.45
  const dy = Math.abs(to.y - from.y) * 0.15
  return `M ${from.x} ${from.y} C ${from.x + dx} ${from.y + dy}, ${to.x - dx} ${to.y - dy}, ${to.x} ${to.y}`
}

function Edge({
  edge,
  positions,
  maxEvents,
}: {
  edge: TopologyEdge
  positions: Record<string, { x: number; y: number }>
  maxEvents: number
}) {
  const from = positions[edge.from]
  const to = positions[edge.to]
  if (!from || !to) return null
  const path = edgePath(from, to)
  const live = edge.events > 0
  const intensity = Math.min(1, Math.max(0.18, edge.events / Math.max(maxEvents, 1)))
  const duration = 5 - intensity * 3.2
  const unregistered = edge.kind === 'unregistered'

  return (
    <g
      className={`topology-edge-group ${live ? 'topology-edge-group--live' : ''} ${
        unregistered ? 'topology-edge-group--unregistered' : ''
      }`}
    >
      <path d={path} className={`topology-edge ${unregistered ? 'topology-edge--unregistered' : ''}`} />
      {live && (
        <>
          <path d={path} className="topology-edge topology-edge--glow" />
          <circle r={3 + intensity * 2.2} className="topology-packet">
            <animateMotion dur={`${duration}s`} repeatCount="indefinite" path={path} />
          </circle>
          <circle r={2.2 + intensity * 1.6} className="topology-packet topology-packet--alt">
            <animateMotion
              dur={`${duration + 1.4}s`}
              begin={`${duration / 2}s`}
              repeatCount="indefinite"
              path={path}
            />
          </circle>
        </>
      )}
    </g>
  )
}

function Node({
  node,
  position,
}: {
  node: TopologyNode
  position: { x: number; y: number }
}) {
  const radius = nodeRadius(node)
  const isProject = node.kind === 'project'
  const deliveryConfirmed = isProject && (node.meta ?? {}).delivery_confirmed === true
  const live = isProject
    ? deliveryConfirmed
    : node.events > 0 && node.status !== 'failed'
  const ips = metaList(node, 'ip_addresses')
  const placement = metaString(node, 'placement')
  const role = metaString(node, 'device_role') || metaString(node, 'asset_type')
  const unregistered = isUnregistered(node)
  const title = [
    node.label,
    role,
    metaString(node, 'subtype'),
    placement,
    ips.length ? `IP: ${ips.join(', ')}` : '',
    unregistered ? 'غير مسجّل في مخزون الأصول' : '',
    isProject
      ? deliveryConfirmed
        ? 'تسليم مؤكد'
        : 'لا تسليم مؤكد بعد'
      : `${node.events.toLocaleString('ar')} حدث`,
  ]
    .filter(Boolean)
    .join(' • ')

  return (
    <g
      transform={`translate(${position.x},${position.y})`}
      className={`topology-node topology-node--${node.kind} topology-node--${node.status} ${
        unregistered ? 'topology-node--unregistered' : ''
      }`}
    >
      <title>{title}</title>
      <circle r={radius + 10} className="topology-node__halo" />
      <circle r={radius} className="topology-node__body" />
      <text className="topology-node__icon" textAnchor="middle" y="5">
        {NODE_ICON[node.kind] ?? '•'}
      </text>
      {live && <circle r={radius + 4} className="topology-node__ping" />}
      <text className="topology-node__label" textAnchor="middle" y={radius + 17} direction="rtl">
        {node.label}
      </text>
      <text className="topology-node__sub" textAnchor="middle" y={radius + 31} direction="rtl">
        {unregistered ? 'غير مسجّل' : placement || node.sublabel || STATUS_LABEL[node.status] || node.status}
      </text>
      <text className="topology-node__count" textAnchor="middle" y={radius + 45} direction="rtl">
        {isProject
          ? deliveryConfirmed
            ? 'تسليم مؤكد'
            : 'لا تسليم بعد'
          : `${node.events.toLocaleString('ar')} حدث`}
      </text>
    </g>
  )
}

function DeviceInventory({ nodes }: { nodes: TopologyNode[] }) {
  const devices = nodes.filter((node) => node.kind === 'device')
  const registered = devices.filter((node) => !isUnregistered(node))
  const unregistered = devices.filter(isUnregistered)
  const ordered = [...registered, ...unregistered]

  return (
    <section className="topology-inventory">
      <header className="topology-inventory__head">
        <div>
          <h4>جرد الأجهزة — المكان الدقيق لكل جهاز</h4>
          <p>
            مسجّل: {registered.length.toLocaleString('ar')} • غير مسجّل:{' '}
            {unregistered.length.toLocaleString('ar')} • إجمالي الأحداث:{' '}
            {devices.reduce((sum, node) => sum + node.events, 0).toLocaleString('ar')}
          </p>
        </div>
      </header>
      {unregistered.length > 0 && (
        <div className="notice notice--warning" style={{ marginBottom: '0.75rem' }}>
          توجد أجهزة ترسل أحداثاً لكنها غير موجودة في مخزون الأصول. أضفها أو اربطها
          بمعرّفات صحيحة ليظهر موقعها وتُنسَب تنبيهاتها إليها.
        </div>
      )}
      <div className="table-scroll">
        <table className="table table--compact">
          <thead>
            <tr>
              <th>الجهاز</th>
              <th>الدور / النوع</th>
              <th>عناوين IP</th>
              <th>الموقع الدقيق</th>
              <th>الحالة</th>
              <th>الأحداث</th>
            </tr>
          </thead>
          <tbody>
            {ordered.length === 0 && (
              <tr>
                <td colSpan={6} className="table__empty">
                  لا توجد أجهزة مسجّلة أو مرصودة بعد
                </td>
              </tr>
            )}
            {ordered.map((node) => {
              const ips = metaList(node, 'ip_addresses')
              const placement = metaString(node, 'placement')
              const role = metaString(node, 'device_role') || metaString(node, 'asset_type')
              const subtype = metaString(node, 'subtype')
              const unregistered = isUnregistered(node)
              return (
                <tr key={node.id}>
                  <td>
                    <strong>{node.label}</strong>
                    {unregistered && (
                      <span className="status status--muted" style={{ marginRight: '0.5rem' }}>
                        غير مسجّل
                      </span>
                    )}
                  </td>
                  <td>
                    {role}
                    {subtype ? ` / ${subtype}` : ''}
                  </td>
                  <td className="mono-cell">{ips.length ? ips.join(', ') : '—'}</td>
                  <td>{unregistered ? 'غير معروف — لم يُسجَّل الموقع' : placement || 'غير محدد'}</td>
                  <td>
                    <span className={`status ${node.status === 'active' ? 'status--ok' : 'status--muted'}`}>
                      {STATUS_LABEL[node.status] ?? node.status}
                    </span>
                  </td>
                  <td>{node.events.toLocaleString('ar')}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export function TopologyMap({ data }: { data: TopologyResponse }) {
  const nodes = data.nodes ?? []
  const edges = data.edges ?? []
  const layout = useMemo(() => positionsFor({ ...data, nodes, edges }), [data, nodes, edges])
  const maxEvents = useMemo(
    () => Math.max(1, ...edges.map((edge) => edge.events)),
    [edges]
  )
  const activeNodes = nodes.filter((node) => node.events > 0).length

  return (
    <section className="topology-panel">
      <header className="topology-panel__head">
        <div>
          <span className="topology-panel__kicker">LIVE NETWORK TOPOLOGY</span>
          <h3>طوبولوجيا الأجهزة المتصلة بالمنصة</h3>
          <p>
            كل جهاز أو مصدر يظهر هنا من بياناته الحقيقية؛ النبض والحركة على الوصلات
            يتغيّران مع عدد السجلات الواردة من ذلك المصدر. الأجهزة غير المسجّلة
            تظهر بعلامة صريحة بدل إخفائها.
          </p>
        </div>
        <div className="topology-panel__pulse">
          <span className="topology-panel__dot" />
          <span>{activeNodes} عقدة تتدفق الآن</span>
        </div>
      </header>

      <div className="topology-canvas">
        <svg
          viewBox={`0 0 980 ${layout.height}`}
          role="img"
          aria-label="طوبولوجيا الشبكة والأجهزة"
          style={{ width: '100%', height: 'auto' }}
        >
          <defs>
            <filter id="topologyGlow" x="-40%" y="-40%" width="180%" height="180%">
              <feGaussianBlur stdDeviation="4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <radialGradient id="coreGradient">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.9" />
              <stop offset="70%" stopColor="var(--accent)" stopOpacity="0.18" />
              <stop offset="100%" stopColor="var(--accent-2)" stopOpacity="0.08" />
            </radialGradient>
          </defs>

          <circle cx="500" cy={layout.coreY} r="176" className="topology-orbit" />
          <circle cx="500" cy={layout.coreY} r="118" className="topology-orbit topology-orbit--inner" />

          <g className="topology-edges">
            {edges.map((edge, index) => (
              <Edge
                key={`${edge.from}-${edge.to}-${index}`}
                edge={edge}
                positions={layout.positions}
                maxEvents={maxEvents}
              />
            ))}
          </g>

          <g className="topology-nodes">
            {nodes.map((node) => {
              const position = layout.positions[node.id]
              return position ? <Node key={node.id} node={node} position={position} /> : null
            })}
          </g>
        </svg>
      </div>

      <div className="topology-legend">
        <span><i className="topology-legend__dot topology-legend__dot--device" /> جهاز / أصل</span>
        <span><i className="topology-legend__dot topology-legend__dot--source" /> مصدر سجلات</span>
        <span><i className="topology-legend__dot topology-legend__dot--core" /> SIME Core</span>
        <span><i className="topology-legend__dot topology-legend__dot--store" /> تخزين / فهرسة</span>
        <span><i className="topology-legend__dot topology-legend__dot--project" /> منصات 2 و 3</span>
      </div>

      <DeviceInventory nodes={nodes} />
    </section>
  )
}
