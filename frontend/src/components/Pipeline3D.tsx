import type { CSSProperties } from 'react'

import type { PipelineResponse, PipelineStage } from '../lib/dashboardApi'

const STAGE_POSITIONS = [
  { x: 13, y: 20 },
  { x: 34, y: 11 },
  { x: 58, y: 16 },
  { x: 82, y: 25 },
  { x: 17, y: 76 },
  { x: 40, y: 86 },
  { x: 63, y: 74 },
  { x: 85, y: 80 },
]

const CUBE_FACES = ['front', 'back', 'right', 'left', 'top', 'bottom']

function stageStyle(index: number): CSSProperties {
  const position = STAGE_POSITIONS[index] ?? STAGE_POSITIONS[0]
  return {
    '--x': `${position.x}%`,
    '--y': `${position.y}%`,
    '--depth': `${18 + (index % 4) * 10}px`,
    '--delay': `${index * 0.45}s`,
  } as CSSProperties
}

function StageCard({ stage, index }: { stage: PipelineStage; index: number }) {
  const flowing = stage.count > 0 && stage.status !== 'idle'
  return (
    <div
      className={`pipeline-3d__stage pipeline-3d__stage--${stage.status} ${flowing ? 'pipeline-3d__stage--flowing' : ''}`}
      style={stageStyle(index)}
    >
      <span className="pipeline-3d__icon">{stage.icon}</span>
      <span className="pipeline-3d__label">{stage.label}</span>
      <span className="pipeline-3d__count">{stage.count.toLocaleString('ar')}</span>
      <span className="pipeline-3d__desc">{stage.description}</span>
    </div>
  )
}

export function Pipeline3D({ data }: { data: PipelineResponse }) {
  const stages = data.stages ?? []
  const eps = data.events_per_second ?? 0
  const dlqPending = data.dlq_pending ?? 0
  const handoffActive = data.handoff_active ?? 0
  const handoffConfirmed = data.handoff_confirmed ?? 0
  const esOnline = data.es_online ?? false
  const wires = stages.map((stage, index) => {
    const position = STAGE_POSITIONS[index] ?? STAGE_POSITIONS[0]
    return {
      id: stage.id,
      index,
      x: (position.x / 100) * 1000,
      y: (position.y / 100) * 480,
      live: stage.count > 0 && stage.status !== 'idle',
    }
  })

  return (
    <section className="pipeline-panel">
      <header className="pipeline-panel__head">
        <div>
          <span className="pipeline-panel__kicker">REAL-TIME PIPELINE · 3D</span>
          <h3>ما يحدث في الخلفية — من السجل الخام إلى التسليم</h3>
          <p>
            كل مرحلة تعرض عدّادها الحقيقي من قاعدة البيانات: فك الترميز، التوحيد،
            البصمة، الفهرسة، التخزين، ثم التسليم للمنصتين 2 و 3.
          </p>
        </div>
        <div className="pipeline-panel__eps">
          <strong>{eps.toLocaleString('ar', { maximumFractionDigits: 3 })}</strong>
          <span>حدث / ثانية</span>
        </div>
      </header>

      <div className="pipeline-3d">
        <div className="pipeline-3d__grid" />
        <div className="pipeline-3d__particles" aria-hidden="true">
          {Array.from({ length: 22 }).map((_, index) => (
            <i
              key={index}
              style={
                {
                  '--p-x': `${(index * 37) % 100}%`,
                  '--p-delay': `${(index % 11) * 0.7}s`,
                  '--p-duration': `${5 + (index % 6)}s`,
                  '--p-size': `${2 + (index % 3)}px`,
                } as CSSProperties
              }
            />
          ))}
        </div>

        <svg className="pipeline-3d__wires" viewBox="0 0 1000 480" aria-hidden="true">
          {wires.map((wire) => (
            <g key={wire.id} className={wire.live ? 'pipeline-wire pipeline-wire--live' : 'pipeline-wire'}>
              <path d={`M 500 240 C 420 ${wire.y}, 560 ${wire.y}, ${wire.x} ${wire.y}`} />
              {wire.live && (
                <circle r="4" className="pipeline-wire__packet">
                  <animateMotion
                    dur={`${3.2 + (wire.index % 4) * 0.8}s`}
                    begin={`${wire.index * 0.3}s`}
                    repeatCount="indefinite"
                    path={`M 500 240 C 420 ${wire.y}, 560 ${wire.y}, ${wire.x} ${wire.y}`}
                  />
                </circle>
              )}
            </g>
          ))}
        </svg>

        <div className="pipeline-3d__core">
          <div className="pipeline-cube">
            {CUBE_FACES.map((face) => (
              <div key={face} className={`pipeline-cube__face pipeline-cube__face--${face}`}>
                <span>SIME</span>
              </div>
            ))}
          </div>
          <div className="pipeline-3d__core-ring" />
          <div className="pipeline-3d__core-ring pipeline-3d__core-ring--alt" />
          <strong>CORE</strong>
        </div>

        {stages.map((stage, index) => (
          <StageCard key={stage.id} stage={stage} index={index} />
        ))}
      </div>

      <div className="pipeline-panel__footer">
        <span>طابور العزل DLQ: <strong>{dlqPending}</strong></span>
        <span>اشتراكات مهيأة: <strong>{handoffActive}</strong> • تسليم مؤكد: <strong>{handoffConfirmed}</strong></span>
        <span>فهرس Elasticsearch: <strong>{esOnline ? 'متصل' : 'اختياري / متوقف'}</strong></span>
      </div>
    </section>
  )
}
