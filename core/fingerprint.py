# -*- coding: utf-8 -*-
"""
البصمة الموزعة وكشف مصدر النسخة المسرّبة.

كل نسخة بيانات تحمل تعديلات رقمية صغيرة مختلفة في كل صف (مثلًا مرتب
14500 يصبح 14537 عند جلسة و14571 عند أخرى). الربط بين النسخة والجلسة
محفوظ داخليًا فقط في جدول data_copies، ولا يظهر للمهاجم أبدًا.

عند رفع نسخة مشبوهة نطابق الصفوف بالرقم أو الاسم ونقارن القيم
المُبصمة: حذف صفوف أو تغيير الترتيب لا يمنع الكشف، لكن الدليل
الضعيف (أقل من MIN_MATCHES صفوف مطابقة) نتيجته "غير كافٍ" ولا نتهم أحدًا.
"""
import csv
import hashlib
import io

MIN_MATCHES = 8  # أقل من 8 صفوف مطابقة = دليل غير كافٍ


def _delta(seed, dataset, row_key):
    """تعديل صغير ثابت لكل (جلسة، مجموعة، صف) من 1 إلى 89."""
    digest = hashlib.sha256(f"{seed}:{dataset}:{row_key}".encode()).hexdigest()
    return int(digest[:8], 16) % 89 + 1


def mark_value(seed, dataset, row_key, original):
    return original + _delta(seed, dataset, row_key)


def detect_source(csv_text, registry_rows):
    """
    كشف مصدر نسخة مرفوعة. registry_rows: صفوف data_copies (dict-like)
    فيها session_id وrow_key وrow_name وmarked_value وdataset.
    يرجع dict: verdict (identified/insufficient)، total_rows، sources
    مرتبة بعدد الصفوف المطابقة مع نسبة التطابق لكل مصدر.
    """
    try:
        reader = csv.DictReader(io.StringIO((csv_text or "").strip()))
        uploaded = [r for r in reader
                    if any((v or "").strip() for v in r.values())]
    except Exception:
        uploaded = []
    if not uploaded:
        return {"verdict": "insufficient", "total_rows": 0, "sources": [],
                "reason": "empty_or_unreadable", "min_matches": MIN_MATCHES}

    # فهرس السجل الداخلي: بالرقم وبالاسم (لو حذف عمود الرقم نطابق بالاسم)
    by_key, by_name = {}, {}
    for fp in registry_rows:
        by_key.setdefault(str(fp["row_key"]), []).append(fp)
        by_name.setdefault(str(fp["row_name"]).strip().lower(), []).append(fp)

    matched = {}  # session_id -> مجموعة (dataset, row_key) المطابقة
    for row in uploaded:
        values = {(k or "").strip().lower(): (v or "").strip()
                  for k, v in row.items()}
        numeric = set()
        for v in values.values():
            try:
                numeric.add(float(v.replace(",", "")))
            except ValueError:
                pass
        candidates = []
        for key in ("id", "employee_id", "customer_id"):
            if values.get(key) in by_key:
                candidates += by_key[values[key]]
        for key in ("name", "username", "item", "customer", "employee"):
            name = values.get(key, "").lower()
            if name in by_name:
                candidates += by_name[name]
        for fp in candidates:
            if float(fp["marked_value"]) in numeric:
                matched.setdefault(fp["session_id"], set()).add(
                    (fp["dataset"], fp["row_key"]))

    total = len(uploaded)
    sources = [{
        "session_id": session_id,
        "matched_rows": len(rows),
        "match_pct": round(100.0 * len(rows) / total, 1) if total else 0,
    } for session_id, rows in matched.items()]
    sources.sort(key=lambda s: -s["matched_rows"])

    strong = [s for s in sources if s["matched_rows"] >= MIN_MATCHES]
    if not strong:
        return {"verdict": "insufficient", "total_rows": total,
                "sources": sources, "reason": "below_min_matches",
                "min_matches": MIN_MATCHES}
    return {"verdict": "identified", "total_rows": total,
            "sources": strong, "min_matches": MIN_MATCHES}
