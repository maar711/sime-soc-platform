import { useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'

import { api, ApiError } from '../lib/api'

interface ChangePasswordResponse {
  changed: boolean
  sessions_revoked: number
}

export function ResetPasswordPage() {
  const [params] = useSearchParams()
  const token = params.get('token') ?? ''
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [done, setDone] = useState(false)
  const [error, setError] = useState('')

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')

    if (newPassword !== confirmPassword) {
      setError('كلمتا المرور غير متطابقتين.')
      return
    }
    if (!token) {
      setError('الرابط لا يحمل رمز استعادة صالحاً.')
      return
    }

    setSubmitting(true)
    try {
      await api.post<ChangePasswordResponse>('/auth/reset-password', {
        token,
        new_password: newPassword,
      })
      setDone(true)
      setNewPassword('')
      setConfirmPassword('')
    } catch (cause) {
      setError(
        cause instanceof ApiError
          ? cause.userMessage
          : 'تعذّر إتمام الاستعادة. اطلب رمزاً جديداً.'
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="auth-screen" dir="rtl">
      <section className="auth-card" aria-labelledby="reset-title">
        <div className="auth-card__mark" aria-hidden="true">S</div>
        <p className="auth-card__eyebrow">تعيين كلمة مرور جديدة</p>
        <h1 id="reset-title">إعادة تعيين كلمة المرور</h1>

        {done ? (
          <>
            <p className="auth-card__description">
              تم تغيير كلمة المرور وإبطال كل الجلسات السابقة. سجّل الدخول من جديد.
            </p>
            <p className="auth-card__security">
              <Link to="/login">الانتقال إلى تسجيل الدخول</Link>
            </p>
          </>
        ) : (
          <>
            <p className="auth-card__description">
              اختر كلمة مرور قوية. ينتهي رمز الاستعادة بعد فترة قصيرة ويُستخدم مرة واحدة.
            </p>

            <form className="auth-form" onSubmit={handleSubmit}>
              <label className="auth-form__field">
                <span>كلمة المرور الجديدة</span>
                <input
                  autoComplete="new-password"
                  minLength={8}
                  name="new_password"
                  required
                  type="password"
                  value={newPassword}
                  onChange={(event) => setNewPassword(event.target.value)}
                />
              </label>

              <label className="auth-form__field">
                <span>تأكيد كلمة المرور</span>
                <input
                  autoComplete="new-password"
                  minLength={8}
                  name="confirm_password"
                  required
                  type="password"
                  value={confirmPassword}
                  onChange={(event) => setConfirmPassword(event.target.value)}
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
                {submitting ? 'جارٍ الحفظ...' : 'حفظ كلمة المرور'}
              </button>
            </form>

            <p className="auth-card__security">
              <Link to="/forgot-password">طلب رمز جديد</Link>
            </p>
          </>
        )}
      </section>
    </main>
  )
}
