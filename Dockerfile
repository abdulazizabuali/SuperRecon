FROM python:3.11-slim

# ===== تثبيت الأدوات الأساسية ونظام البناء لـ lxml و Playwright =====
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential \
       gcc \
       python3-dev \
       libxml2-dev \
       libxslt1-dev \
       libffi-dev \
       curl \
    && rm -rf /var/lib/apt/lists/*

# تعيين مجلد العمل
WORKDIR /app

# نسخ متطلبات المشروع وتثبيتها
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# تثبيت المتصفح وتبعياته لـ Playwright
RUN playwright install --with-deps chromium

# نسخ الكود الخاص بالتطبيق
COPY ./app ./app

# فتح المنفذ 80
EXPOSE 80

# تشغيل التطبيق باستخدام Uvicorn
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "80"]
