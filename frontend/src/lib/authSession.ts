export interface AuthUser {
  id: string
  username: string
  email: string | null
  full_name: string | null
  roles: string[]
  permissions: string[]
  severity_max: string | null
  is_unrestricted: boolean
  data_scope_group_ids: string[] | null
}

export interface AuthSession {
  access_token: string
  refresh_token: string
  token_type: 'bearer'
  expires_in: number
  user: AuthUser
}

let currentSession: AuthSession | null = null
const listeners = new Set<(session: AuthSession | null) => void>()

export function getAuthSession(): AuthSession | null {
  return currentSession
}

export function setAuthSession(session: AuthSession | null): void {
  currentSession = session
  listeners.forEach((listener) => listener(session))
}

export function subscribeAuthSession(
  listener: (session: AuthSession | null) => void
): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}
