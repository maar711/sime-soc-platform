import { api } from './api'

export interface ManagedUser {
  id: string
  username: string
  email: string
  full_name: string | null
  is_active: boolean
  is_locked: boolean
  failed_attempts: number
  locked_until: string | null
  last_login_at: string | null
  mfa_enabled: boolean
  roles: string[]
}

export interface UserList {
  items: ManagedUser[]
  total: number
  page: number
  page_size: number
  has_next: boolean
}

export interface ManagedRole {
  id: string
  name: string
  description: string | null
  is_system: boolean
  severity_max: string | null
  permissions: string[]
  member_count: number
}

export interface PermissionItem {
  code: string
  resource: string
  action: string
  description: string | null
}

export interface CreateUserResponse extends ManagedUser {
  initial_password: string | null
}

export const userAdminApi = {
  listUsers(search = '', page = 1): Promise<UserList> {
    const query = new URLSearchParams({ page: String(page), page_size: '50' })
    if (search.trim()) query.set('search', search.trim())
    return api.get<UserList>(`/users?${query}`)
  },
  listRoles(): Promise<{ items: ManagedRole[]; total: number }> {
    return api.get('/roles')
  },
  listPermissions(): Promise<PermissionItem[]> {
    return api.get('/permissions')
  },
  createUser(payload: {
    username: string
    email: string
    full_name?: string
    roles: string[]
  }): Promise<CreateUserResponse> {
    return api.post('/users', payload)
  },
  setUserRoles(userId: string, roles: string[]): Promise<ManagedUser> {
    return api.put(`/users/${encodeURIComponent(userId)}/roles`, { roles })
  },
  setUserActive(userId: string, active: boolean): Promise<ManagedUser> {
    return api.post(`/users/${encodeURIComponent(userId)}/${active ? 'activate' : 'deactivate'}`)
  },
  unlockUser(userId: string): Promise<ManagedUser> {
    return api.post(`/users/${encodeURIComponent(userId)}/unlock`)
  },
  createRole(payload: {
    name: string
    description?: string
    permissions: string[]
  }): Promise<ManagedRole> {
    return api.post('/roles', payload)
  },
  setRolePermissions(roleId: string, permissions: string[]): Promise<ManagedRole> {
    return api.put(`/roles/${encodeURIComponent(roleId)}/permissions`, { permissions })
  },
}
