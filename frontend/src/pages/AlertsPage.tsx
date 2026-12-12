import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { ApiError } from '../lib/api'
import {
  alertsApi,
  type AlertCloseReason,
  type AlertItem,
  type AlertStatus,
} from '../lib/alertsApi'
import { severityClass } from '../components/charts'

const STATUS_OPTIONS: Array<{ value: '' | AlertStatus; label: string }> = [
  { value: '', label: 'المفتوحة' },
  { value: 'new', label: 'جديد' },
  { value: 'acknowledged', label: 'تم الإقرار' },
  { value: 'in_progress', label: 'قيد المعالجة' },
  { value: 'closed', label: 'مغلقة' },
  { value: 'false_positive', label: 'إيجابي كاذب' },
  { value: 'suppressed', label: 'مستبعد' },
]

const CLOSE_REASONS: Array<{ value: AlertCloseReason; label: string }> = [
  { value: 'true_positive_resolved', label: 'تهديد حقيقي وتمت معالجته' },
  { value: 'true_positive_escalated', label: 'تهديد حقيقي وتم تصعيده' },
  { value: 'false_positive', label: 'إيجابي كاذب' },
  { value: 'duplicate', label: 'مكرر' },
  { value: 'accepted_risk', label: 'مخاطر مقبولة' },
  { value: 'benign_activity', label: 'نشاط سليم' },
]

const STATUS_LABELS: Record<AlertStatus, string> = {
  new: 'جديد',
  acknowledged: 'تم الإقرار',
  in_progress: 'قيد المعالجة',
  closed: 'مغلق',
  false_positive: 'إيجابي كاذب',
  suppressed: 'مستبعد',
}

function displayError(error: unknown): string {
  return error instanceof ApiError ? error.userMessage : String(error)
}

function formatTime(value: string | null): string {
  return value ? new Date(value).toLocaleString('ar') : '—'
}

function CloseAlertDialog({
  alert,
  onClose,
  onClosed,
}: {
  alert: AlertItem
  onClose: () => void
  onClosed: (message: string) => void
}) {
  const queryClient = useQueryClient()
  const [reason, setReason] = useState<AlertCloseReason>('true_positive_resolved')
  const [comment, setComment] = useState('')
  const closeMutation = useMutation({
    mutationFn: () => alertsApi.close(alert.alert_id, reason, comment || undefined),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['alerts'] })
      onClosed(
        'تم إغلاق التنبيه. حُدِّث سجل قرار الترحيل وسيُسلَّم تلقائياً للمنصات المشتركة عند توفر الاتصال.'
      )
      onClose()
    },
  })

  return (
    <div className="modal-overlay" onClick={onClose}>
      <section className="modal" role="dialog" aria-modal="true" aria-labelledby="close-alert-title" onClick={(event) => event.stopPropagation()}>
        <header className="modal__header">
          <h3 id="close-alert-title">إغلاق التنبيه</h3>
          <button type="button" className="modal__close" onClick={onClose} aria-label="إغلاق">×</button>
        </header>
        <div className="form__field">
          <label className="form__label" htmlFor="alert-close-reason">سبب الإغلاق</label>
          <select
            id="alert-close-reason"
            className="select"
            value={reason}
            onChange={(event) => setReason(event.target.value as AlertCloseReason)}
          >
            {CLOSE_REASONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="form__field">
          <label className="form__label" htmlFor="alert-close-comment">ملاحظة (اختيارية)</label>
          <textarea
            id="alert-close-comment"
            className="input"
            value={comment}
            onChange={(event) => setComment(event.target.value)}
            rows={3}
          />
        </div>
        {closeMutation.isError && <p className="notice notice--error">{displayError(closeMutation.error)}</p>}
        <div className="page-actions">
          <button type="button" className="button button--primary" disabled={closeMutation.isPending} onClick={() => closeMutation.mutate()}>
            {closeMutation.isPending ? 'جارٍ الحفظ…' : 'تأكيد الإغلاق'}
          </button>
          <button type="button" className="button button--secondary" onClick={onClose}>إلغاء</button>
        </div>
      </section>
    </div>
  )
}

export function AlertsPage() {
  const queryClient = useQueryClient()
  const [status, setStatus] = useState<'' | AlertStatus>('')
  const [severity, setSeverity] = useState('')
  const [page, setPage] = useState(1)
  const [alertToClose, setAlertToClose] = useState<AlertItem | null>(null)
  const [relayedAlertNotice, setRelayedAlertNotice] = useState<string | null>(null)

  const showNotice = (message: string) => {
    setRelayedAlertNotice(message)
    window.setTimeout(() => setRelayedAlertNotice(null), 7000)
  }

  const relayMutation = useMutation({
    mutationFn: (alertId: string) => alertsApi.relay(alertId),
    onSuccess: (result) => showNotice(result.message),
  })

  const query = useQuery({
    queryKey: ['alerts', status, severity, page],
    queryFn: () => alertsApi.list({
      status: status || undefined,
      severity: severity || undefined,
      page,
      page_size: 50,
    }),
    refetchInterval: 5000,
  })

  const acknowledgeMutation = useMutation({
    mutationFn: (alertId: string) => alertsApi.acknowledge(alertId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['alerts'] })
      showNotice(
        'تم إقرار التنبيه. حُدِّث سجل قرار الترحيل وسيُسلَّم تلقائياً للمنصات المشتركة عند توفر الاتصال.'
      )
    },
  })

  const pageCount = query.data ? Math.max(1, Math.ceil(query.data.total / query.data.page_size)) : 1

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">طابور التنبيهات</h2>
          <p className="page__subtitle">مراجعة التنبيهات والإقرار بها أو إغلاقها — تحديث تلقائي كل 5 ثوانٍ</p>
        </div>
        <div className="page-actions">
          <label className="form__label" htmlFor="alert-status-filter">الحالة</label>
          <select
            id="alert-status-filter"
            className="select"
            value={status}
            onChange={(event) => { setStatus(event.target.value as '' | AlertStatus); setPage(1) }}
          >
            {STATUS_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
          <label className="form__label" htmlFor="alert-severity-filter">الخطورة</label>
          <select id="alert-severity-filter" className="select" value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(1) }}>
            <option value="">كل درجات الخطورة</option>
            <option value="critical">حرج</option>
            <option value="high">عالٍ</option>
            <option value="medium">متوسط</option>
            <option value="low">منخفض</option>
          </select>
          <button type="button" className="button button--secondary" onClick={() => void query.refetch()} disabled={query.isFetching}>
            {query.isFetching ? 'جارٍ التحديث…' : 'تحديث'}
          </button>
        </div>
      </header>

      {relayedAlertNotice && (
        <div className="notice notice--ok" style={{ marginBottom: '14px' }}>
          {relayedAlertNotice}
        </div>
      )}

      {query.isPending && <p className="notice">جارٍ تحميل التنبيهات…</p>}
      {query.isError && <div className="notice notice--error">{displayError(query.error)}</div>}
      {acknowledgeMutation.isError && <div className="notice notice--error">{displayError(acknowledgeMutation.error)}</div>}
      {relayMutation.isError && <div className="notice notice--error">{displayError(relayMutation.error)}</div>}

      {query.data && (
        <>
          <p className="page__subtitle">إجمالي النتائج: {query.data.total.toLocaleString('ar')}</p>
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>الخطورة</th><th>المخاطر</th><th>التنبيه</th><th>الحالة</th>
                  <th>التكرار</th><th>أول ظهور</th><th>آخر ظهور</th><th>الإجراءات</th>
                </tr>
              </thead>
              <tbody>
                {query.data.items.length === 0 && <tr><td colSpan={8} className="table__empty">لا توجد تنبيهات مطابقة</td></tr>}
                {query.data.items.map((alert) => (
                  <tr key={alert.alert_id}>
                    <td><span className={severityClass(alert.severity)}>{alert.severity}</span></td>
                    <td>{alert.risk_score}</td>
                    <td>
                      <strong>{alert.title}</strong>
                      <div className="muted-cell">{alert.rule_id}</div>
                    </td>
                    <td><span className="status status--muted">{STATUS_LABELS[alert.status]}</span></td>
                    <td>{alert.occurrence_count}</td>
                    <td>{formatTime(alert.first_seen)}</td>
                    <td>{formatTime(alert.last_seen)}</td>
                    <td>
                      <div className="page-actions">
                        {alert.status === 'new' && (
                          <button
                            type="button"
                            className="button button--secondary button--small"
                            onClick={() => acknowledgeMutation.mutate(alert.alert_id)}
                            disabled={acknowledgeMutation.isPending}
                          >
                            إقرار
                          </button>
                        )}
                        {alert.status !== 'closed' && alert.status !== 'false_positive' && (
                          <button type="button" className="button button--small" onClick={() => setAlertToClose(alert)}>
                            إغلاق
                          </button>
                        )}
                        <button
                          type="button"
                          className="button button--secondary button--small"
                          style={{ color: 'var(--neon)', borderColor: 'var(--neon)' }}
                          onClick={() => relayMutation.mutate(alert.alert_id)}
                          disabled={relayMutation.isPending}
                          title="تجهيز التنبيه وقراره للترحيل إلى المشروع 2 أو 3 — يُسلَّم تلقائياً عند توفر الاتصال"
                        >
                          {relayMutation.isPending ? 'جارٍ التجهيز…' : 'ترحيل للمنصات 2/3'}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="page-actions page-actions--between">
            <span>صفحة {page} من {pageCount}</span>
            <button type="button" className="button" disabled={page >= pageCount} onClick={() => setPage((value) => value + 1)}>التالي</button>
            <button type="button" className="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)}>السابق</button>
          </div>
        </>
      )}

      {alertToClose && (
        <CloseAlertDialog
          alert={alertToClose}
          onClose={() => setAlertToClose(null)}
          onClosed={showNotice}
        />
      )}
    </div>
  )
}
