# تقرير التحقق الأمني الحي

**التاريخ:** 2026-12-03T19:47:40.251244+00:00
**الهدف:** `http://localhost:8000/api/v1`
**النتيجة:** 20 ناجح / 0 فاشل

| الفحص | النتيجة | الدليل |
|---|---|---|
| API liveness | ✅ ناجح | `HTTP 200` |
| Security header x-content-type-options | ✅ ناجح | `nosniff` |
| Security header x-frame-options | ✅ ناجح | `DENY` |
| Security header referrer-policy | ✅ ناجح | `strict-origin-when-cross-origin` |
| Security header permissions-policy | ✅ ناجح | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| Security header content-security-policy | ✅ ناجح | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` |
| CORS rejects untrusted origin | ✅ ناجح | `allow-origin=none` |
| CSRF/origin guard blocks cross-site POST | ✅ ناجح | `HTTP 403` |
| Protected endpoint requires authentication | ✅ ناجح | `HTTP 401` |
| Admin login | ✅ ناجح | `HTTP 200` |
| Refresh cookie is HttpOnly+SameSite | ✅ ناجح | `soc_refresh=6TCqHwq_3HvdyPOE_9mltyN50gtoKoF-JU-KDkAvIWQ; HttpOnly; Max-Age=28800; Path=/api/v1/auth; SameSite=strict, soc_csrf=7j1wo4aSJFBqfHfipEbzJivNlQmI32uTj` |
| CSRF cookie issued | ✅ ناجح | `soc_csrf present` |
| XSS payload accepted as data | ✅ ناجح | `HTTP 200` |
| SQLi probe does not 500 | ✅ ناجح | `HTTP 200` |
| Event responses are JSON | ✅ ناجح | `application/json` |
| Oversized request is rejected | ✅ ناجح | `HTTP 413` |
| Forgot-password does not enumerate users | ✅ ناجح | `HTTP 200` |
| Invalid reset token rejected | ✅ ناجح | `HTTP 422` |
| Login rate limiting triggers | ✅ ناجح | `statuses=[401, 401, 401, 401, 401, 401, 401, 401, 429, 429, 429, 429, 429, 429, 429]` |
| Rate-limited response carries Retry-After | ✅ ناجح | `13` |

> هذا التقرير يُثبت أن الضوابط المُعلنة تعمل في النسخة المفحوصة. لا يُغني عن مراجعة كود واختبار اختراق بشري.
