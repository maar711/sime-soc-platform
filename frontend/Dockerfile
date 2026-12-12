# ═══════════════════════════════════════════════════════════════════
# SOC Platform — صورة الواجهة الأمامية
# بناء على مرحلتين: Node للبناء، Nginx للتقديم.
# أمر البناء (من جذر المستودع):
#   docker build -f frontend/Dockerfile -t soc-platform-ui:dev ./frontend
# ═══════════════════════════════════════════════════════════════════

# ─── المرحلة 1: البناء ──────────────────────────────────────────────
FROM node:22-alpine AS build

WORKDIR /app

# طبقة الاعتماديات أولاً — تُخزَّن مؤقتاً حتى لا تُعاد عند تغيّر الكود فقط
COPY package.json package-lock.json* ./
RUN npm install

COPY . .

# عنوان الـ API يُثبَّت وقت البناء — Vite يستبدل المتغيّرات في الحزمة النهائية.
# القيمة النسبية تعني: تمرّ عبر Nginx وكيلاً عكسياً (وهو الوضع في Docker).
ARG VITE_API_BASE_URL=/api/v1
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL

RUN npm run build

# ─── المرحلة 2: التقديم ─────────────────────────────────────────────
FROM nginx:1.27-alpine AS runtime

# إعداد الموقع: تقديم الملفات الثابتة + وكالة عكسية للـ API
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q --spider http://localhost/ || exit 1

CMD ["nginx", "-g", "daemon off;"]
