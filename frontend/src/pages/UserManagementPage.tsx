import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { useAuth } from '../components/AuthProvider'
import { ApiError } from '../lib/api'
import {
  userAdminApi,
  type ManagedRole,
  type ManagedUser,
  type PermissionItem,
} from '../lib/userAdminApi'

type Tab = 'users' | 'roles'

function messageOf(error: unknown): string {
  return error instanceof ApiError ? error.userMessage : 'تعذّر إكمال العملية.'
}

function PermissionChoices({
  permissions,
  selected,
  onChange,
}: {
  permissions: PermissionItem[]
  selected: string[]
  onChange: (value: string[]) => void
}) {
  const grouped = useMemo(
    () => permissions.reduce<Record<string, PermissionItem[]>>((groups, permission) => {
      const current = groups[permission.resource] ?? []
      current.push(permission)
      groups[permission.resource] = current
      return groups
    }, {}),
    [permissions],
  )

  const toggle = (code: string) => {
    onChange(selected.includes(code)
      ? selected.filter((item) => item !== code)
      : [...selected, code])
  }

  return (
    <div className="permission-groups">
      {Object.entries(grouped).map(([resource, items]) => (
        <fieldset className="permission-group" key={resource}>
          <legend>{resource}</legend>
          {items.map((permission) => (
            <label className="permission-choice" key={permission.code}>
              <input
                type="checkbox"
                checked={selected.includes(permission.code)}
                onChange={() => toggle(permission.code)}
              />
              <span>
                <code>{permission.code}</code>
                {permission.description && <small>{permission.description}</small>}
              </span>
            </label>
          ))}
        </fieldset>
      ))}
    </div>
  )
}

export function UserManagementPage() {
  const { session } = useAuth()
  const queryClient = useQueryClient()
  const canManageUsers = session?.user.permissions.includes('users:admin') ?? false
  const canManageRoles = session?.user.permissions.includes('system:admin') ?? false
  const [tab, setTab] = useState<Tab>(() => canManageUsers ? 'users' : 'roles')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [selectedUser, setSelectedUser] = useState<ManagedUser | null>(null)
  const [selectedUserRoles, setSelectedUserRoles] = useState<string[]>([])
  const [roleToEdit, setRoleToEdit] = useState<ManagedRole | null>(null)
  const [rolePermissions, setRolePermissions] = useState<string[]>([])
  const [createdPassword, setCreatedPassword] = useState<string | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [newUsername, setNewUsername] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [newFullName, setNewFullName] = useState('')
  const [newUserRoles, setNewUserRoles] = useState<string[]>([])
  const [newRoleName, setNewRoleName] = useState('')
  const [newRoleDescription, setNewRoleDescription] = useState('')
  const [newRolePermissions, setNewRolePermissions] = useState<string[]>([])

  const usersQuery = useQuery({
    queryKey: ['admin-users', search, page],
    queryFn: () => userAdminApi.listUsers(search, page),
    enabled: canManageUsers,
  })
  const rolesQuery = useQuery({
    queryKey: ['admin-roles'],
    queryFn: userAdminApi.listRoles,
    enabled: canManageUsers || canManageRoles,
  })
  const permissionsQuery = useQuery({
    queryKey: ['admin-permissions'],
    queryFn: userAdminApi.listPermissions,
    enabled: canManageUsers || canManageRoles,
  })

  const invalidateAdminData = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['admin-users'] }),
      queryClient.invalidateQueries({ queryKey: ['admin-roles'] }),
    ])
  }

  const createUser = useMutation({
    mutationFn: userAdminApi.createUser,
    onSuccess: async (created) => {
      setCreatedPassword(created.initial_password)
      setNewUsername('')
      setNewEmail('')
      setNewFullName('')
      setNewUserRoles([])
      setErrorMessage(null)
      await invalidateAdminData()
    },
    onError: (error) => setErrorMessage(messageOf(error)),
  })
  const setRoles = useMutation({
    mutationFn: ({ userId, roles }: { userId: string; roles: string[] }) =>
      userAdminApi.setUserRoles(userId, roles),
    onSuccess: async () => {
      setSelectedUser(null)
      setErrorMessage(null)
      await invalidateAdminData()
    },
    onError: (error) => setErrorMessage(messageOf(error)),
  })
  const changeUserState = useMutation({
    mutationFn: ({ userId, active }: { userId: string; active: boolean }) =>
      userAdminApi.setUserActive(userId, active),
    onSuccess: invalidateAdminData,
    onError: (error) => setErrorMessage(messageOf(error)),
  })
  const unlockUser = useMutation({
    mutationFn: userAdminApi.unlockUser,
    onSuccess: invalidateAdminData,
    onError: (error) => setErrorMessage(messageOf(error)),
  })
  const createRole = useMutation({
    mutationFn: userAdminApi.createRole,
    onSuccess: async () => {
      setNewRoleName('')
      setNewRoleDescription('')
      setNewRolePermissions([])
      setErrorMessage(null)
      await invalidateAdminData()
    },
    onError: (error) => setErrorMessage(messageOf(error)),
  })
  const updateRolePermissions = useMutation({
    mutationFn: ({ roleId, permissions }: { roleId: string; permissions: string[] }) =>
      userAdminApi.setRolePermissions(roleId, permissions),
    onSuccess: async () => {
      setRoleToEdit(null)
      setErrorMessage(null)
      await invalidateAdminData()
    },
    onError: (error) => setErrorMessage(messageOf(error)),
  })

  if (!canManageUsers && !canManageRoles) {
    return (
      <section className="page">
        <header className="page__header">
          <div>
            <h2 className="page__title">المستخدمون والصلاحيات</h2>
            <p className="page__subtitle">تحتاج إلى صلاحية users:admin لعرض هذه الصفحة.</p>
          </div>
        </header>
      </section>
    )
  }

  const roles = rolesQuery.data?.items ?? []
  const permissions = permissionsQuery.data ?? []

  const openUserRoles = (user: ManagedUser) => {
    setSelectedUser(user)
    setSelectedUserRoles(user.roles)
    setErrorMessage(null)
  }

  const startRoleEdit = (role: ManagedRole) => {
    setRoleToEdit(role)
    setRolePermissions(role.permissions)
    setErrorMessage(null)
  }

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">المستخدمون والصلاحيات</h2>
          <p className="page__subtitle">إدارة الحسابات، إسناد الأدوار، ومراجعة الصلاحيات الفعلية.</p>
        </div>
      </header>

      <div className="admin-tabs" role="tablist" aria-label="أقسام الإدارة">
        {canManageUsers && (
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'users'}
            className={tab === 'users' ? 'admin-tab admin-tab--active' : 'admin-tab'}
            onClick={() => setTab('users')}
          >
            المستخدمون
          </button>
        )}
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'roles'}
          className={tab === 'roles' ? 'admin-tab admin-tab--active' : 'admin-tab'}
          onClick={() => setTab('roles')}
        >
          الأدوار والصلاحيات
        </button>
      </div>

      {errorMessage && (
        <div className="notice notice--error" role="alert">
          {errorMessage}
          <button type="button" className="button button--small button--secondary" onClick={() => setErrorMessage(null)}>
            إخفاء
          </button>
        </div>
      )}

      {tab === 'users' && canManageUsers ? (
        <>
          <section className="card admin-section">
            <div className="card__header">
              <h3 className="card__title">إضافة مستخدم</h3>
              <span className="card__meta">تُولّد كلمة مرور قوية وتُعرض مرة واحدة بعد الإنشاء.</span>
            </div>
            <form
              className="admin-form"
              onSubmit={(event) => {
                event.preventDefault()
                setCreatedPassword(null)
                createUser.mutate({
                  username: newUsername,
                  email: newEmail,
                  full_name: newFullName || undefined,
                  roles: newUserRoles,
                })
              }}
            >
              <label className="form__field">
                <span className="form__label">اسم المستخدم</span>
                <input className="input" required minLength={3} value={newUsername} onChange={(event) => setNewUsername(event.target.value)} />
              </label>
              <label className="form__field">
                <span className="form__label">البريد الإلكتروني</span>
                <input className="input" required type="email" value={newEmail} onChange={(event) => setNewEmail(event.target.value)} />
              </label>
              <label className="form__field">
                <span className="form__label">الاسم الكامل</span>
                <input className="input" value={newFullName} onChange={(event) => setNewFullName(event.target.value)} />
              </label>
              <div className="form__field admin-role-picker">
                <span className="form__label">الأدوار</span>
                {roles.map((role) => (
                  <label className="role-checkbox" key={role.id}>
                    <input
                      type="checkbox"
                      checked={newUserRoles.includes(role.name)}
                      disabled={
                        !newUserRoles.includes(role.name) &&
                        !role.permissions.every((permission) => session?.user.permissions.includes(permission))
                      }
                      onChange={() => setNewUserRoles((current) => current.includes(role.name)
                        ? current.filter((name) => name !== role.name)
                        : [...current, role.name])}
                    />
                    {role.name}
                  </label>
                ))}
              </div>
              <button className="button button--primary" type="submit" disabled={createUser.isPending}>
                إنشاء الحساب
              </button>
            </form>
            {createdPassword && (
              <div className="notice notice--success" role="status">
                كلمة المرور الأولية (احفظها الآن، لن تُعرض مجدداً):
                <code dir="ltr" className="one-time-password">{createdPassword}</code>
              </div>
            )}
          </section>

          <section className="card admin-section">
            <div className="card__header">
              <h3 className="card__title">حسابات النظام</h3>
              <input
                className="input input--search"
                aria-label="البحث عن مستخدم"
                placeholder="بحث بالاسم أو البريد"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value)
                  setPage(1)
                }}
              />
            </div>
            {usersQuery.isLoading ? <p className="muted-cell">جارٍ تحميل المستخدمين…</p> : null}
            {usersQuery.isError && <p className="notice notice--error">{messageOf(usersQuery.error)}</p>}
            {usersQuery.data && (
              <div className="table-scroll">
                <table className="table admin-table">
                  <thead>
                    <tr>
                      <th>المستخدم</th>
                      <th>الحالة</th>
                      <th>الأدوار</th>
                      <th>آخر دخول</th>
                      <th>الإجراءات</th>
                    </tr>
                  </thead>
                  <tbody>
                    {usersQuery.data.items.map((user) => (
                      <tr key={user.id}>
                        <td>
                          <strong>{user.username}</strong>
                          <small className="admin-user-email">{user.email}</small>
                        </td>
                        <td>{user.is_active ? 'مفعّل' : 'معطّل'}{user.is_locked ? ' · مقفل' : ''}</td>
                        <td>{user.roles.join('، ') || 'بلا دور'}</td>
                        <td>{user.last_login_at ? new Date(user.last_login_at).toLocaleString('ar') : 'لم يسجّل الدخول'}</td>
                        <td>
                          <div className="admin-actions">
                            <button type="button" className="button button--small button--secondary" onClick={() => openUserRoles(user)}>
                              الأدوار
                            </button>
                            <button
                              type="button"
                              className="button button--small button--secondary"
                              disabled={changeUserState.isPending}
                              onClick={() => changeUserState.mutate({ userId: user.id, active: !user.is_active })}
                            >
                              {user.is_active ? 'تعطيل' : 'تفعيل'}
                            </button>
                            {user.is_locked && (
                              <button type="button" className="button button--small button--secondary" disabled={unlockUser.isPending} onClick={() => unlockUser.mutate(user.id)}>
                                فتح القفل
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                    {usersQuery.data.items.length === 0 && (
                      <tr><td className="table__empty" colSpan={5}>لا توجد حسابات مطابقة.</td></tr>
                    )}
                  </tbody>
                </table>
                <p className="muted-cell">إجمالي الحسابات: {usersQuery.data.total}</p>
                <div className="admin-pagination">
                  <button
                    type="button"
                    className="button button--small button--secondary"
                    disabled={page === 1}
                    onClick={() => setPage((current) => Math.max(1, current - 1))}
                  >
                    السابق
                  </button>
                  <span className="muted-cell">صفحة {usersQuery.data.page}</span>
                  <button
                    type="button"
                    className="button button--small button--secondary"
                    disabled={!usersQuery.data.has_next}
                    onClick={() => setPage((current) => current + 1)}
                  >
                    التالي
                  </button>
                </div>
              </div>
            )}
          </section>

          {selectedUser && (
            <section className="card admin-section">
              <div className="card__header">
                <h3 className="card__title">أدوار {selectedUser.username}</h3>
                <button type="button" className="button button--small button--secondary" onClick={() => setSelectedUser(null)}>إلغاء</button>
              </div>
              <p className="muted-cell">اختيار الأدوار يستبدل القائمة الحالية بالكامل. لا يمكن منح صلاحية لا تملكها أنت.</p>
              <div className="admin-role-grid">
                {roles.map((role) => (
                  <label className="role-checkbox" key={role.id}>
                    <input
                      type="checkbox"
                      checked={selectedUserRoles.includes(role.name)}
                      disabled={
                        !selectedUserRoles.includes(role.name) &&
                        !role.permissions.every((permission) => session?.user.permissions.includes(permission))
                      }
                      onChange={() => setSelectedUserRoles((current) => current.includes(role.name)
                        ? current.filter((name) => name !== role.name)
                        : [...current, role.name])}
                    />
                    <span>{role.name}<small>{role.permissions.join(', ')}</small></span>
                  </label>
                ))}
              </div>
              <button
                type="button"
                className="button button--primary"
                disabled={setRoles.isPending}
                onClick={() => setRoles.mutate({ userId: selectedUser.id, roles: selectedUserRoles })}
              >
                حفظ الأدوار
              </button>
            </section>
          )}
        </>
      ) : (
        <>
          {rolesQuery.isLoading && <p className="muted-cell">جارٍ تحميل الأدوار…</p>}
          {rolesQuery.isError && <p className="notice notice--error">{messageOf(rolesQuery.error)}</p>}
          {permissionsQuery.isError && <p className="notice notice--error">{messageOf(permissionsQuery.error)}</p>}
          <section className="card admin-section">
            <div className="card__header">
              <h3 className="card__title">كتالوج الصلاحيات</h3>
              <span className="card__meta">{permissions.length} صلاحية معرّفة من النظام</span>
            </div>
            <div className="permission-catalog">
              {permissions.map((permission) => (
                <div className="permission-catalog__item" key={permission.code}>
                  <code>{permission.code}</code>
                  <span>{permission.description || `${permission.resource} / ${permission.action}`}</span>
                </div>
              ))}
            </div>
          </section>

          {canManageRoles ? (
            <section className="card admin-section">
              <div className="card__header"><h3 className="card__title">إنشاء دور مخصّص</h3></div>
              <form
                className="admin-form admin-form--single"
                onSubmit={(event) => {
                  event.preventDefault()
                  createRole.mutate({
                    name: newRoleName,
                    description: newRoleDescription || undefined,
                    permissions: newRolePermissions,
                  })
                }}
              >
                <label className="form__field">
                  <span className="form__label">اسم الدور (أحرف إنجليزية وأرقام وشرطة)</span>
                  <input className="input" required minLength={3} value={newRoleName} onChange={(event) => setNewRoleName(event.target.value)} />
                </label>
                <label className="form__field">
                  <span className="form__label">الوصف</span>
                  <input className="input" value={newRoleDescription} onChange={(event) => setNewRoleDescription(event.target.value)} />
                </label>
                <PermissionChoices permissions={permissions} selected={newRolePermissions} onChange={setNewRolePermissions} />
                <button className="button button--primary" type="submit" disabled={createRole.isPending}>إنشاء الدور</button>
              </form>
            </section>
          ) : (
            <p className="muted-cell">تحرير تعريف الأدوار يتطلب صلاحية system:admin.</p>
          )}

          <section className="card admin-section">
            <div className="card__header"><h3 className="card__title">الأدوار</h3></div>
            <div className="table-scroll">
              <table className="table">
                <thead><tr><th>الدور</th><th>النوع</th><th>الأعضاء</th><th>الصلاحيات</th><th>الإجراء</th></tr></thead>
                <tbody>
                  {roles.map((role) => (
                    <tr key={role.id}>
                      <td><strong>{role.name}</strong>{role.description && <small className="admin-user-email">{role.description}</small>}</td>
                      <td>{role.is_system ? 'نظامي' : 'مخصّص'}</td>
                      <td>{role.member_count}</td>
                      <td className="role-permissions">{role.permissions.join(', ') || 'لا توجد'}</td>
                      <td>
                        {canManageRoles && !role.is_system && (
                          <button type="button" className="button button--small button--secondary" onClick={() => startRoleEdit(role)}>
                            تعديل الصلاحيات
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
          {roleToEdit && (
            <section className="card admin-section">
              <div className="card__header">
                <h3 className="card__title">صلاحيات {roleToEdit.name}</h3>
                <button type="button" className="button button--small button--secondary" onClick={() => setRoleToEdit(null)}>إلغاء</button>
              </div>
              <PermissionChoices permissions={permissions} selected={rolePermissions} onChange={setRolePermissions} />
              <button
                type="button"
                className="button button--primary"
                disabled={updateRolePermissions.isPending}
                onClick={() => updateRolePermissions.mutate({ roleId: roleToEdit.id, permissions: rolePermissions })}
              >
                حفظ الصلاحيات
              </button>
            </section>
          )}
        </>
      )}
    </div>
  )
}
