import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { qualityApi } from '../lib/qualityApi'

export function QualityPage() {
  const [page, setPage] = useState(1)
  const [showResolved, setShowResolved] = useState(false)
  const queryClient = useQueryClient()
  const stats = useQuery({ queryKey: ['quality-stats'], queryFn: qualityApi.stats })
  const dlq = useQuery({
    queryKey: ['quality-dlq', page, showResolved],
    queryFn: () => qualityApi.list({ resolved: showResolved, page, page_size: 50 }),
  })
  const reprocess = useMutation({
    mutationFn: (id: string) => qualityApi.reprocess(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['quality-dlq'] })
      queryClient.invalidateQueries({ queryKey: ['quality-stats'] })
    },
  })
  const remove = useMutation({
    mutationFn: (id: string) => qualityApi.remove(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['quality-dlq'] })
      queryClient.invalidateQueries({ queryKey: ['quality-stats'] })
    },
  })

  function handleDelete(item: { id: string; event_id: string }) {
    const confirmed = window.confirm(
      `حذف السجل المرفوض نهائياً؟\n${item.event_id}\n\nلا يمكن التراجع، ولن يُعاد إلى خط المعالجة.`
    )
    if (confirmed) remove.mutate(item.id)
  }

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">جودة البيانات وDLQ</h2>
          <p className="page__subtitle">قائمة السجلات الفاشلة وإعادة المعالجة</p>
        </div>
      </header>
      {stats.data && (
        <section className="card">
          <strong>إجمالي: {stats.data.total}</strong>{' '}
          <strong>بانتظار المعالجة: {stats.data.pending}</strong>
        </section>
      )}
      <section className="card">
        <label className="form__label" htmlFor="dlq-view">عرض السجلات</label>
        <select id="dlq-view" className="select" value={showResolved ? 'resolved' : 'pending'} onChange={(event) => { setShowResolved(event.target.value === 'resolved'); setPage(1) }}>
          <option value="pending">بانتظار المعالجة</option>
          <option value="resolved">تمت المعالجتها</option>
        </select>
        {dlq.isPending && <p className="notice">جارٍ تحميل DLQ…</p>}
        {dlq.isError && <p className="notice notice--error">{dlq.error.message}</p>}
        {remove.isError && <p className="notice notice--error">{remove.error.message}</p>}
        {dlq.data && (
          <div className="table-scroll">
            <table className="table">
              <thead><tr><th>الحدث</th><th>المصدر</th><th>السبب</th><th>محاولات</th><th>الحالة</th><th>إجراء</th></tr></thead>
              <tbody>
                {dlq.data.items.map((item) => (
                  <tr key={item.id}>
                    <td>{item.event_id}</td>
                    <td>{item.source_type ?? 'غير محدد'}</td>
                    <td>{item.reason}</td>
                    <td>{item.retry_count}</td>
                    <td>{item.resolved ? 'تم الحل' : 'معلّق'}</td>
                    <td style={{ display: 'flex', gap: '6px' }}>
                      {!item.resolved && (
                        <button
                          type="button"
                          className="button"
                          disabled={reprocess.isPending}
                          onClick={() => reprocess.mutate(item.id)}
                        >
                          إعادة المعالجة
                        </button>
                      )}
                      <button
                        type="button"
                        className="button button--danger"
                        disabled={remove.isPending}
                        onClick={() => handleDelete(item)}
                      >
                        حذف
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
