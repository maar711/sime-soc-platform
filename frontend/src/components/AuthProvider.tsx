import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react'

import { api } from '../lib/api'
import {
  getAuthSession,
  setAuthSession,
  subscribeAuthSession,
  type AuthSession,
} from '../lib/authSession'

interface AuthContextValue {
  session: AuthSession | null
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<AuthSession | null>(getAuthSession)

  useEffect(() => subscribeAuthSession(setSession), [])

  const login = async (username: string, password: string) => {
    const result = await api.post<AuthSession>('/auth/login', {
      username,
      password,
    })
    setAuthSession(result)
  }

  const logout = async () => {
    const currentSession = getAuthSession()
    try {
      if (currentSession) {
        await api.post('/auth/logout', {
          refresh_token: currentSession.refresh_token,
        })
      }
    } finally {
      setAuthSession(null)
    }
  }

  return (
    <AuthContext.Provider value={{ session, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth must be used within AuthProvider')
  return value
}
