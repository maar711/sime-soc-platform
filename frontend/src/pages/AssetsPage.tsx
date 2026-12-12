import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { assetsApi, type AssetListItem } from '../lib/assetsApi'

export function AssetsPage() {
  const queryClient = useQueryClient()
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: ['assets', search, status, page],
    queryFn: () => assetsApi.list({
      search: search || undefined,
      status: status || undefined,
      page,
      page_size: 50,
    }),
  })

  const pageCount = query.data ? Math.max(1, Math.ceil(query.data.total / 50)) : 1
  const [createOpen, setCreateOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [assetName, setAssetName] = useState('')
  const [assetType, setAssetType] = useState('workstation')
  const [subtype, setSubtype] = useState('')
  const [ipAddresses, setIpAddresses] = useState('')
  const [hostnames, setHostnames] = useState('')
  const [site, setSite] = useState('')
  const [room, setRoom] = useState('')
  const [rack, setRack] = useState('')
  const splitList = (value: string) =>
    value.split(',').map((item) => item.trim()).filter(Boolean)
  const resetForm = () => {
    setEditingId(null)
    setAssetName('')
    setSubtype('')
    setIpAddresses('')
    setHostnames('')
    setSite('')
    setRoom('')
    setRack('')
  }
  const openCreate = () => {
    resetForm()
    setCreateOpen(true)
  }
  const openEdit = (asset: AssetListItem) => {
    setEditingId(asset.id)
    setAssetName(asset.name)
    setAssetType(asset.asset_type)
    setSubtype(asset.subtype ?? '')
    setIpAddresses((asset.ip_addresses ?? []).join(', '))
    setHostnames((asset.hostnames ?? []).join(', '))
    setSite(asset.site ?? '')
    setRoom(asset.room ?? '')
    setRack(asset.rack ?? '')
    setCreateOpen(true)
  }
  const saveMutation = useMutation({
    mutationFn: () => {
      const identity = {
        asset_type: assetType,
        subtype: subtype || null,
        ip_addresses: splitList(ipAddresses),
        hostnames: splitList(hostnames),
        site: site || null,
        room: room || null,
        rack: rack || null,
      }
      if (editingId) {
        return assetsApi.update(editingId, identity)
      }
      return assetsApi.create({
        name: assetName,
        ...identity,
        criticality: 3,
        environment: 'production',
        status: 'active',
      })
    },
    onSuccess: () => {
      setCreateOpen(false)
      resetForm()
      queryClient.invalidateQueries({ queryKey: ['assets'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
  const deleteMutation = useMutation({
    mutationFn: (id: string) => assetsApi.remove(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['assets'] }),
  })

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">مخزون الأصول</h2>
          <p className="page__subtitle">الأجهزة والخوادم المسجلة في المنصة</p>
        </div>
        <div className="page-actions">
          <button type="button" className="button button--primary" onClick={openCreate}>إضافة أصل</button>
          <input
            type="search"
            className="input"
            aria-label="ابحث عن أصل"
            placeholder="ابحث بالاسم…"
            value={search}
            onChange={(event) => { setSearch(event.target.value); setPage(1) }}
          />
          <select className="select" aria-label="فلترة حالة الأصل" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1) }}>
            <option value="">كل الحالات</option>
            <option value="active">نشط</option>
            <option value="inactive">غير نشط</option>
            <option value="unknown">غير معروف</option>
          </select>
        </div>
      </header>
      {createOpen && (
        <section className="card">
          <h3>{editingId ? 'تعديل أصل' : 'إضافة أصل'}</h3>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-name">اسم الأصل</label>
            <input id="asset-name" className="input" value={assetName} onChange={(event) => setAssetName(event.target.value)} />
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-type">النوع</label>
            <select id="asset-type" className="select" value={assetType} onChange={(event) => setAssetType(event.target.value)}>
              <option value="workstation">جهاز مكتبي</option>
              <option value="server">خادم</option>
              <option value="network_device">جهاز شبكة (راوتر / سويتش)</option>
              <option value="firewall">جدار حماية</option>
              <option value="web_server">خادم ويب</option>
              <option value="database">قاعدة بيانات</option>
              <option value="application">تطبيق</option>
            </select>
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-subtype">النوع الفرعي</label>
            <input id="asset-subtype" className="input" placeholder="router / switch / access_point" value={subtype} onChange={(event) => setSubtype(event.target.value)} />
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-ips">عناوين IP (مفصولة بفاصلة)</label>
            <input id="asset-ips" className="input" placeholder="192.168.20.1, 192.168.200.1" value={ipAddresses} onChange={(event) => setIpAddresses(event.target.value)} />
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-hostnames">أسماء المضيف (مفصولة بفاصلة)</label>
            <input id="asset-hostnames" className="input" placeholder="lan-router-201-1" value={hostnames} onChange={(event) => setHostnames(event.target.value)} />
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-site">الموقع</label>
            <input id="asset-site" className="input" placeholder="DC-1" value={site} onChange={(event) => setSite(event.target.value)} />
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-room">الغرفة</label>
            <input id="asset-room" className="input" placeholder="Server Room A" value={room} onChange={(event) => setRoom(event.target.value)} />
          </div>
          <div className="form__field">
            <label className="form__label" htmlFor="asset-rack">الرف</label>
            <input id="asset-rack" className="input" placeholder="R12" value={rack} onChange={(event) => setRack(event.target.value)} />
          </div>
          <div className="page-actions">
            <button type="button" className="button button--primary" disabled={!assetName || saveMutation.isPending} onClick={() => saveMutation.mutate()}>حفظ</button>
            <button type="button" className="button" onClick={() => { setCreateOpen(false); resetForm() }}>إلغاء</button>
          </div>
        </section>
      )}

      {query.isPending && <p className="notice">جارٍ تحميل الأصول…</p>}
      {query.isError && <div className="notice notice--error">{query.error.message}</div>}
      {query.data && (
        <>
          <p className="page__subtitle">عدد الأصول: {query.data.total.toLocaleString('ar')}</p>
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr><th>الاسم</th><th>النوع</th><th>العناوين</th><th>الموقع</th><th>البيئة</th><th>الأهمية</th><th>الحالة</th><th>تاريخ التسجيل</th><th>إجراء</th></tr>
              </thead>
              <tbody>
                {query.data.items.length === 0 && <tr><td colSpan={9} className="table__empty">لا توجد أصول مطابقة</td></tr>}
                {query.data.items.map((asset) => {
                  const placement = [asset.site, asset.room, asset.rack].filter(Boolean).join(' • ')
                  const addresses = (asset.ip_addresses ?? []).join(', ')
                  return (
                    <tr key={asset.id}>
                      <td>{asset.display_name || asset.name}</td>
                      <td>{asset.subtype ? `${asset.asset_type} / ${asset.subtype}` : asset.asset_type}</td>
                      <td>{addresses || '—'}</td>
                      <td>{placement || '—'}</td>
                      <td>{asset.environment || '—'}</td>
                      <td>{asset.criticality}</td>
                      <td><span className="status status--muted">{asset.status}</span></td>
                      <td>{new Date(asset.created_at).toLocaleString('ar')}</td>
                      <td>
                        <div className="page-actions">
                          <button type="button" className="button" onClick={() => openEdit(asset)}>تعديل</button>
                          <button type="button" className="button button--danger" disabled={deleteMutation.isPending} onClick={() => deleteMutation.mutate(asset.id)}>حذف</button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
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
    </div>
  )
}
