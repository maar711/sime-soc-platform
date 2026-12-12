import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'

import { api, ApiError } from '../lib/api'

interface PasswordResetIssued {
  accepted: boolean
  message: string
  reset_token: string | null
  expires_in_minutes: number | null
}

export function ForgotPasswordPage() {
  const [identifier, setIdentifier] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [message, setMessage] = useState('')
  const [resetToken, setResetToken] = useState<string | null>(null)
  const [error, setError] = useState('')

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setMessage('')
    setResetToken(null)
    setSubmitting(true)
    try {
      const result = await api.post<PasswordResetIssued>('/auth/forgot-password', {
        identifier,
      })
      setMessage(result.message)
      // يُعاد الرمز في بيئة التطوير المعزولة فقط (AUTH_EXPOSE_RESET_TOKEN=true).
      setResetToken(result.reset_token)
    } catch (cause) {
      setError(
        cause instanceof ApiError
          ? cause.userMessage
          : 'تعذّر إرسال طلب الاستعادة. حاول لاحقاً.'
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="auth-screen" dir="rtl">
      <section className="auth-card" aria-labelledby="forgot-title">
        <div className="auth-card__mark" aria-hidden="true">S</div>
        <p className="auth-card__eyebrow">استعادة الوصول</p>
        <h1 id="forgot-title">نسيت كلمة المرور؟</h1>
        <p className="auth-card__description">
          أدخل اسم المستخدم أو البريد. إن كان الحساب موجوداً فسيُرسَل رمز
          استعادة صالح لفترة محدودة.
        </p>

        <form className="auth-form" onSubmit={handleSubmit}>
          <label className="auth-form__field">
            <span>اسم المستخدم أو البريد</span>
            <input
              autoComplete="username"
              dir="auto"
              name="identifier"
              required
              value={identifier}
              onChange={(event) => setIdentifier(event.target.value)}
            />
          </label>

          {error && (
            <div className="auth-form__error" role="alert">
              {error}
            </div>
          )}

          {message && (
            <div className="auth-form__notice" role="status">
              {message}
            </div>
          )}

          {resetToken && (
            <div className="auth-form__notice" role="status">
              <p>رمز التطوير (لا يظهر في الإنتاج):</p>
              <p dir="ltr" style={{ wordBreak: 'break-all' }}>{resetToken}</p>
              <Link to={`/reset-password?token=${encodeURIComponent(resetToken)}`}>
                متابعة إلى إعادة التعيين
              </Link>
            </div>
          )}

          <button
            className="button button--primary auth-form__submit"
            disabled={submitting}
            type="submit"
          >
            {submitting ? 'جارٍ الإرسال...' : 'إرسال رمز الاستعادة'}
          </button>
        </form>

        <p className="auth-card__security">
          <Link to="/login">العودة إلى تسجيل الدخول</Link>
        </p>
      </section>
    </main>
  )
}
