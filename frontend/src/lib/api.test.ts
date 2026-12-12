import { afterEach, describe, expect, it, vi } from 'vitest'

import { api } from './api'
import {
  getAuthSession,
  setAuthSession,
  type AuthSession,
} from './authSession'

function makeSession(accessToken: string, refreshToken: string): AuthSession {
  return {
    access_token: accessToken,
    refresh_token: refreshToken,
    token_type: 'bearer',
    expires_in: 900,
    user: {
      id: 'user-id',
      username: 'test-user',
      email: null,
      full_name: null,
      roles: ['ReadOnly'],
      permissions: ['dashboard:read'],
      severity_max: null,
      is_unrestricted: true,
      data_scope_group_ids: null,
    },
  }
}

afterEach(() => {
  setAuthSession(null)
  vi.unstubAllGlobals()
})

describe('authenticated API requests', () => {
  it('sends bearer tokens and shares one refresh across concurrent 401 responses', async () => {
    setAuthSession(makeSession('expired-access', 'refresh-1'))
    let refreshCount = 0
    const fetchMock = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const url = String(input)
        const authorization = new Headers(init?.headers).get('Authorization')

        if (url.endsWith('/auth/refresh')) {
          refreshCount += 1
          return new Response(JSON.stringify(makeSession('fresh-access', 'refresh-2')), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        }

        if (authorization === 'Bearer expired-access') {
          return new Response(JSON.stringify({ detail: 'expired' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          })
        }

        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
    )
    vi.stubGlobal('fetch', fetchMock)

    const results = await Promise.all([
      api.get<{ ok: boolean }>('/events'),
      api.get<{ ok: boolean }>('/dashboard'),
    ])

    expect(results).toEqual([{ ok: true }, { ok: true }])
    expect(refreshCount).toBe(1)
    expect(
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          !String(input).endsWith('/auth/refresh') &&
          new Headers(init?.headers).get('Authorization') === 'Bearer fresh-access'
      )
    ).toHaveLength(2)
    expect(getAuthSession()).toEqual(makeSession('fresh-access', 'refresh-2'))
  })
})
