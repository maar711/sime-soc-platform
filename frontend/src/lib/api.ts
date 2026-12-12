/**
 * عميل الـ API — الطبقة الوحيدة التي تتحدث مع الخادم.
 *
 * لا يستدعي أي مكوّن `fetch` مباشرة. الفائدة: معالجة الأخطاء وإضافة معرّف
 * الطلب تُكتب مرة واحدة، ويستحيل نسيانها في مكان ما.
 */

import { config } from './config'
import type { ProblemDetail } from '../types/system'
import {
  getAuthSession,
  setAuthSession,
  type AuthSession,
} from './authSession'

/** خطأ الـ API — يحمل الشكل الموحّد RFC 9457 قادمًا من الخادم. */
export class ApiError extends Error {
  readonly status: number
  readonly problem: ProblemDetail | null
  readonly traceId: string | null

  constructor(status: number, problem: ProblemDetail | null, fallback: string) {
    super(problem?.detail ?? problem?.title ?? fallback)
    this.name = 'ApiError'
    this.status = status
    this.problem = problem
    this.traceId = problem?.trace_id ?? null
  }

  /** رسالة صالحة للعرض للمستخدم — تُدرج معرّف الطلب لتسهيل الدعم. */
  get userMessage(): string {
    const base = this.problem?.detail ?? this.problem?.title ?? this.message
    return this.traceId ? `${base} (رقم التتبّع: ${this.traceId})` : base
  }
}

async function parseProblem(response: Response): Promise<ProblemDetail | null> {
  const contentType = response.headers.get('content-type') ?? ''
  // الخادم يعيد application/problem+json لكل الأخطاء — نتحقق قبل التحليل
  if (!contentType.includes('json')) return null
  try {
    return (await response.json()) as ProblemDetail
  } catch {
    return null
  }
}

function authExemptPath(path: string): boolean {
  return (
    path.startsWith('/auth/login') ||
    path.startsWith('/auth/refresh') ||
    path.startsWith('/auth/logout') ||
    path.startsWith('/auth/forgot-password') ||
    path.startsWith('/auth/reset-password')
  )
}

function readCookie(name: string): string | null {
  // الاختبارات وSSR يعملان بلا DOM — غياب `document` يعني لا كوكي، لا خطأ.
  if (typeof document === 'undefined') return null
  const prefix = `${name}=`
  const item = document.cookie
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix))
  return item ? decodeURIComponent(item.slice(prefix.length)) : null
}

function csrfHeaders(method: string): Record<string, string> {
  const upper = method.toUpperCase()
  if (upper === 'GET' || upper === 'HEAD' || upper === 'OPTIONS') return {}
  const token = readCookie('soc_csrf')
  return token ? { 'X-CSRF-Token': token } : {}
}

async function fetchResponse(
  url: string,
  init: RequestInit,
  accessToken: string | null
): Promise<Response> {
  const headers = new Headers(init.headers)
  if (!headers.has('Accept')) headers.set('Accept', 'application/json')
  // Content-Type يوصف الجسم فقط؛ إرساله مع GET يجبر CORS preflight بلا داعٍ
  // وقد يمنع تنزيل PDF في بعض المتصفحات/الوسطاء.
  if (!headers.has('Content-Type') && init.body != null) {
    headers.set('Content-Type', 'application/json')
  }
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`)
  else headers.delete('Authorization')
  for (const [key, value] of Object.entries(csrfHeaders(init.method ?? 'GET'))) {
    headers.set(key, value)
  }

  return fetch(url, { ...init, headers, credentials: 'include' })
}

let refreshInFlight: Promise<boolean> | null = null

function refreshAuthSession(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight

  const currentSession = getAuthSession()
  if (!currentSession) return Promise.resolve(false)

  refreshInFlight = (async () => {
    const response = await fetchResponse(
      `${config.apiBaseUrl}/auth/refresh`,
      {
        method: 'POST',
        body: JSON.stringify({ refresh_token: currentSession.refresh_token }),
      },
      null
    )

    if (!response.ok) {
      setAuthSession(null)
      return false
    }

    setAuthSession((await response.json()) as AuthSession)
    return true
  })().finally(() => {
    refreshInFlight = null
  })

  return refreshInFlight
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const url = `${config.apiBaseUrl}${path}`
  const requestSession = authExemptPath(path) ? null : getAuthSession()
  let response = await fetchResponse(url, init, requestSession?.access_token ?? null)

  if (response.status === 401 && requestSession && !authExemptPath(path)) {
    const currentSession = getAuthSession()
    const refreshed =
      currentSession?.access_token !== requestSession.access_token
        ? Boolean(currentSession?.access_token)
        : await refreshAuthSession()

    if (refreshed) {
      response = await fetchResponse(
        url,
        init,
        getAuthSession()?.access_token ?? null
      )
    }
  }

  if (!response.ok) {
    const problem = await parseProblem(response)
    throw new ApiError(response.status, problem, `فشل الطلب: ${response.status}`)
  }

  // 204 لا جسم له
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

export const api = {
  get: <T>(path: string) => request<T>(path, { method: 'GET' }),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) }),
  patch: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'PATCH', body: body === undefined ? undefined : JSON.stringify(body) }),
  put: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'PUT', body: body === undefined ? undefined : JSON.stringify(body) }),
  delete: <T>(path: string) => request<T>(path, { method: 'DELETE' }),

  /** تنزيل ملف ثنائي (PDF / PowerPoint / ZIP) مع نفس مصادقة الـ API. */
  async download(path: string): Promise<Blob> {
    const url = `${config.apiBaseUrl}${path}`
    const requestSession = getAuthSession()
    let response = await fetchResponse(
      url,
      { method: 'GET', headers: { Accept: '*/*' } },
      requestSession?.access_token ?? null
    )

    if (response.status === 401 && requestSession) {
      const currentSession = getAuthSession()
      const refreshed =
        currentSession?.access_token !== requestSession.access_token
          ? Boolean(currentSession?.access_token)
          : await refreshAuthSession()
      if (refreshed) {
        response = await fetchResponse(
          url,
          { method: 'GET', headers: { Accept: '*/*' } },
          getAuthSession()?.access_token ?? null
        )
      }
    }

    if (!response.ok) {
      const problem = await parseProblem(response)
      throw new ApiError(response.status, problem, `فشل تنزيل الملف: ${response.status}`)
    }
    const contentType = response.headers.get('content-type') ?? ''
    if (contentType.includes('json')) {
      const problem = await parseProblem(response)
      throw new ApiError(
        response.status,
        problem,
        'أعاد الخادم استجابة JSON بدل الملف المطلوب — لم يُنزَّل أي ملف.'
      )
    }
    const blob = await response.blob()
    if (blob.size === 0) {
      throw new ApiError(response.status, null, 'الملف الذي أرجعه الخادم فارغ — لم يُنزَّل شيء.')
    }
    return blob
  },

  async stream(path: string, onUpdate: (payload: unknown) => void): Promise<() => void> {
    const session = getAuthSession()
    const headers = new Headers({ Accept: 'text/event-stream' })
    if (session?.access_token) headers.set('Authorization', `Bearer ${session.access_token}`)
    const controller = new AbortController()
    const response = await fetch(`${config.apiBaseUrl}${path}`, {
      method: 'GET',
      headers,
      credentials: 'include',
      signal: controller.signal,
    })
    if (!response.ok || !response.body) {
      throw new ApiError(response.status, null, 'تعذر فتح بث لوحة المراقبة')
    }

    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''
    void (async () => {
      while (true) {
        const { value, done } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        let separator = buffer.indexOf('\n\n')
        while (separator >= 0) {
          const frame = buffer.slice(0, separator)
          buffer = buffer.slice(separator + 2)
          const dataLine = frame
            .split('\n')
            .find((line) => line.startsWith('data: '))
          if (dataLine) {
            try {
              onUpdate(JSON.parse(dataLine.slice(6)))
            } catch {
              // Ignore malformed stream frames; polling remains a separate fallback.
            }
          }
          separator = buffer.indexOf('\n\n')
        }
      }
    })()

    return () => controller.abort()
  },
}
