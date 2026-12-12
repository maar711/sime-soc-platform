import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'

import { config } from '../lib/config'
import {
  dataProductsApi,
  type GateStatus,
  type HandoffSubscriptionHealth,
  type SloSnapshot,
} from '../lib/dataProductsApi'

const STATUS_LABELS: Record<string, string> = {
  pass: 'سليم',
  warn: 'تحذير',
  fail: 'فشل',
  no_data: 'لا بيانات',
  healthy: 'سليم',
  failing: 'فاشل',
  stale: 'متأخر',
  pending: 'بالانتظار',
  disabled: 'معطّل',
}

const STATUS_CLASS: Record<string, string> = {
  pass: 'status status--ok',
  warn: 'status status--degraded',
  fail: 'status status--down',
  no_data: 'status status--muted',
  healthy: 'status status--ok',
  failing: 'status status--down',
  stale: 'status status--degraded',
  pending: 'status status--muted',
  disabled: 'status status--muted',
}

const WINDOW_OPTIONS = [
  { hours: 24, label: 'آخر 24 ساعة' },
  { hours: 72, label: 'آخر 3 أيام' },
  { hours: 168, label: 'آخر 7 أيام' },
]

function Status({ value }: { value: GateStatus | string }) {
  return <span className={STATUS_CLASS[value] ?? 'status status--muted'}>{STATUS_LABELS[value] ?? value}</span>
}

function formatNumber(value: number): string {
  return new Intl.NumberFormat('ar').format(value)
}

function formatLag(seconds: number | null): string {
  if (seconds === null) return '—'
  if (seconds < 60) return `${seconds} ث`
  if (seconds < 3600) return `${Math.round(seconds / 60)} د`
  if (seconds < 86400) return `${Math.round(seconds / 3600)} س`
  return `${Math.round(seconds / 86400)} ي`
}

function KpiCard({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="summary__item">
      <span className="summary__label">{label}</span>
      <span className="summary__value">{value}</span>
      <span className="muted-cell">{hint}</span>
    </div>
  )
}

function SloOverview({ snapshot }: { snapshot: SloSnapshot }) {
  const rates = snapshot.quality_gate.rates
  return (
    <>
      <section className="summary">
        <KpiCard
          label="حالة منتج البيانات"
          value={STATUS_LABELS[snapshot.status] ?? snapshot.status}
          hint={`عقد التسليم ${snapshot.contract_version}`}
        />
        <KpiCard
          label="السجلات الخام"
          value={formatNumber(snapshot.throughput.raw_events)}
          hint="داخل النافذة الزمنية"
        />
        <KpiCard
          label="الأحداث الموحّدة"
          value={formatNumber(snapshot.throughput.normalized_events)}
          hint={`${snapshot.throughput.normalized_eps} حدث/ثانية`}
        />
        <KpiCard
          label="نجاح التطبيع"
          value={`${rates.normalization_success_percent}%`}
          hint="الهدف ≥ 99%"
        />
        <KpiCard
          label="معدل DLQ"
          value={`${rates.dlq_rate_percent}%`}
          hint="الهدف ≤ 0.5%"
        />
        <KpiCard
          label="اشتراكات بتسليم مؤكد"
          value={`${snapshot.handoff.summary.healthy}/${snapshot.handoff.summary.active}`}
          hint={`${snapshot.handoff.summary.failing} فاشل • ${snapshot.handoff.summary.pending} بلا تسليم مؤكد`}
        />
      </section>

      <section className="card" style={{ marginTop: '18px' }}>
        <div className="card__header">
          <h3 className="card__title">بوابات الجودة (Quality Gates)</h3>
          <Status value={snapshot.quality_gate.status} />
        </div>
        <table className="table table--compact">
          <thead>
            <tr>
              <th>البوابة</th>
              <th>الهدف</th>
              <th>الفعلي</th>
              <th>الحالة</th>
              <th>التفسير</th>
            </tr>
          </thead>
          <tbody>
            {snapshot.quality_gate.gates.map((gate) => (
              <tr key={gate.name}>
                <td className="mono-cell">{gate.name}</td>
                <td className="mono-cell">{gate.target}</td>
                <td className="mono-cell">{gate.actual}</td>
                <td><Status value={gate.status} /></td>
                <td>{gate.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="card" style={{ marginTop: '18px' }}>
        <div className="card__header">
          <h3 className="card__title">جودة التطبيع حسب المصدر</h3>
          <span className="badge badge--info">complete مقابل partial</span>
        </div>
        <table className="table table--compact">
          <thead>
            <tr>
              <th>المصدر</th>
              <th>مكتمل</th>
              <th>جزئي</th>
              <th>غير مُحلَّل</th>
              <th>الإجمالي</th>
              <th>نسبة الاكتمال</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(snapshot.quality_gate.quality_by_source).map(([source, buckets]) => {
              const complete = buckets.complete ?? buckets.valid ?? 0
              const partial = buckets.partial ?? 0
              const unparsed = buckets.unparsed ?? 0
              const total = complete + partial + unparsed
              const percent = total ? Math.round((complete / total) * 1000) / 10 : 0
              return (
                <tr key={source}>
                  <td className="mono-cell">{source}</td>
                  <td className="mono-cell">{formatNumber(complete)}</td>
                  <td className="mono-cell">{formatNumber(partial)}</td>
                  <td className="mono-cell">{formatNumber(unparsed)}</td>
                  <td className="mono-cell">{formatNumber(total)}</td>
                  <td className="mono-cell">{percent}%</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </section>

      <section className="card" style={{ marginTop: '18px' }}>
        <div className="card__header">
          <h3 className="card__title">SLOs — طبقة البيانات</h3>
          <Status value={snapshot.status} />
        </div>
        <table className="table table--compact">
          <thead>
            <tr>
              <th>المؤشر</th>
              <th>الهدف</th>
              <th>الفعلي</th>
              <th>الحالة</th>
            </tr>
          </thead>
          <tbody>
            {snapshot.slos.map((slo) => (
              <tr key={slo.name}>
                <td className="mono-cell">{slo.name}</td>
                <td className="mono-cell">{slo.target}</td>
                <td className="mono-cell">{slo.actual}</td>
                <td><Status value={slo.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  )
}

function HandoffTable({ subscriptions }: { subscriptions: HandoffSubscriptionHealth[] }) {
  return (
    <section className="card" style={{ marginTop: '18px' }}>
      <div className="card__header">
        <h3 className="card__title">صحة التسليم لكل مستهلك</h3>
        <span className="badge badge--info">استقلال كامل بين المستهلكين</span>
      </div>
      <table className="table table--compact">
        <thead>
          <tr>
            <th>الاشتراك</th>
            <th>المستهلك</th>
            <th>المورد</th>
            <th>القناة</th>
            <th>الحالة</th>
            <th>آخر تسليم</th>
            <th>التأخر</th>
            <th>فشل متتالٍ</th>
          </tr>
        </thead>
        <tbody>
          {subscriptions.map((item) => (
            <tr key={item.id}>
              <td>{item.name}</td>
              <td className="mono-cell">{item.consumer}</td>
              <td className="mono-cell">{item.resource}</td>
              <td className="mono-cell">{item.channel}</td>
              <td><Status value={item.state} /></td>
              <td className="mono-cell">
                {item.last_delivery_at ? new Date(item.last_delivery_at).toLocaleString('ar') : '—'}
              </td>
              <td className="mono-cell">{formatLag(item.lag_seconds)}</td>
              <td className="mono-cell">{item.consecutive_failures}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

export function DataProductsPage() {
  const [windowHours, setWindowHours] = useState(24)
  const sloQuery = useQuery({
    queryKey: ['data-products', 'slo', windowHours],
    queryFn: () => dataProductsApi.slo(windowHours),
    refetchInterval: config.pollIntervalMs,
  })
  const contractsQuery = useQuery({
    queryKey: ['data-products', 'contracts'],
    queryFn: dataProductsApi.contracts,
    staleTime: 60 * 1000,
  })

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">منتج بيانات المشروع 1</h2>
          <p className="page__subtitle">
            عقود الإخراج، بوابات الجودة، SLO، وصحة التسليم — كل رقم من جداول المشروع 1 فقط.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          <select
            className="select"
            value={windowHours}
            onChange={(event) => setWindowHours(Number(event.target.value))}
          >
            {WINDOW_OPTIONS.map((option) => (
              <option key={option.hours} value={option.hours}>{option.label}</option>
            ))}
          </select>
          <button
            type="button"
            className="button"
            onClick={() => void sloQuery.refetch()}
            disabled={sloQuery.isFetching}
          >
            {sloQuery.isFetching ? 'جارٍ التحديث…' : 'تحديث'}
          </button>
        </div>
      </header>

      {sloQuery.isPending && <p className="notice">جارٍ حساب SLO وبوابات الجودة…</p>}
      {sloQuery.isError && (
        <div className="notice notice--error">
          تعذّر تحميل مؤشرات منتج البيانات. تحقّق من صلاحية الوصول ومن حالة الـ API.
        </div>
      )}
      {sloQuery.data && <SloOverview snapshot={sloQuery.data} />}

      {sloQuery.data && <HandoffTable subscriptions={sloQuery.data.handoff.subscriptions} />}

      <section className="card" style={{ marginTop: '18px' }}>
        <div className="card__header">
          <h3 className="card__title">عقود الإخراج المُصدَّرة</h3>
          <span className="badge badge--info">
            سجل v{contractsQuery.data?.registry_version ?? '1.0'}
          </span>
        </div>
        {contractsQuery.isPending && <p className="muted-cell">جارٍ قراءة سجل العقود…</p>}
        {contractsQuery.isError && <p className="muted-cell">تعذّر تحميل سجل العقود.</p>}
        {contractsQuery.data && (
          <table className="table table--compact">
            <thead>
              <tr>
                <th>العقد</th>
                <th>الإصدار</th>
                <th>المستهلكون</th>
                <th>التوافق</th>
                <th>البصمة</th>
              </tr>
            </thead>
            <tbody>
              {contractsQuery.data.contracts.map((contract) => (
                <tr key={`${contract.name}-${contract.version}`}>
                  <td>
                    <strong>{contract.name}</strong>
                    <small className="muted-cell">{contract.description}</small>
                  </td>
                  <td className="mono-cell">{contract.version}</td>
                  <td className="mono-cell">{contract.consumers.join(', ') || '—'}</td>
                  <td className="mono-cell">{contract.compatibility}</td>
                  <td className="mono-cell" title={contract.schema_sha256}>
                    {contract.schema_sha256.slice(0, 12)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  )
}
