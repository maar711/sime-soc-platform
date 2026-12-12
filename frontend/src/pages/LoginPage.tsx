import { useState, type FormEvent } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'

import { useAuth } from '../components/AuthProvider'
import { ApiError } from '../lib/api'

export function LoginPage() {
  const { login } = useAuth()
  const location = useLocation()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(
    (location.state as { error?: string } | null)?.error ?? ''
  )
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setSubmitting(true)

    try {
      await login(username, password)
      const destination =
        (location.state as { from?: { pathname?: string } } | null)?.from
          ?.pathname ?? '/dashboard'
      navigate(destination, { replace: true })
    } catch (cause) {
      setError(
        cause instanceof ApiError
          ? cause.userMessage
          : 'تعذّر الاتصال بخدمة المصادقة. تحقّق من اتصال المنصة وحاول مجدداً.'
      )
      setPassword('')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="auth-screen" dir="rtl">
      <section className="auth-card" aria-labelledby="login-title">
        <div className="auth-card__mark" aria-hidden="true">S</div>
        <p className="auth-card__eyebrow">منصة المراقبة الأمنية</p>
        <h1 id="login-title">تسجيل الدخول</h1>
        <p className="auth-card__description">
          سجّل الدخول بحسابك للوصول إلى لوحة المراقبة والأحداث.
        </p>

        <form className="auth-form" onSubmit={handleSubmit}>
          <label className="auth-form__field">
            <span>اسم المستخدم</span>
            <input
              autoComplete="username"
              dir="auto"
              name="username"
              required
              value={username}
              onChange={(event) => setUsername(event.target.value)}
            />
          </label>

          <label className="auth-form__field">
            <span>كلمة المرور</span>
            <input
              autoComplete="current-password"
              name="password"
              required
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>

          {error && (
            <div className="auth-form__error" role="alert">
              {error}
            </div>
          )}

          <button
            className="button button--primary auth-form__submit"
            disabled={submitting}
            type="submit"
          >
            {submitting ? 'جارٍ التحقق...' : 'دخول آمن'}
          </button>
        </form>

        <p className="auth-card__security">
          <Link to="/forgot-password">نسيت كلمة المرور؟</Link>
        </p>

        <p className="auth-card__security">
          الاتصال محميّ بالمصادقة، وتُحفظ الرموز في ذاكرة الجلسة فقط.
        </p>
      </section>
    </main>
  )
}
