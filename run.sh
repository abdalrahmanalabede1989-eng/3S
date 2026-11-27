#!/data/data/com.termux/files/usr/bin/bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

if [ ! -f "$DIR/3s.py" ]; then
  echo "[!] 3s.py not found in $DIR"
  exit 1
fi

# تثبيت المكتبات الأساسية من requirements.txt (أو الافتراضية إذا لم يوجد الملف)
if [ -f "$DIR/requirements.txt" ]; then
  python -m pip install --quiet --disable-pip-version-check -r "$DIR/requirements.txt" || true
else
  python -m pip install --quiet --disable-pip-version-check requests colorama pysocks || true
fi

# محاولة تثبيت مكتبات فك الضغط الإضافية بشكل اختياري دون إيقاف الأداة
python -m pip install --quiet --disable-pip-version-check pyzipper rarfile py7zr >/dev/null 2>&1 || true

exec python "$DIR/3s.py"
