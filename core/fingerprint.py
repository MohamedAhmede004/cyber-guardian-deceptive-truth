# -*- coding: utf-8 -*-
"""
البصمة الموزعة وكشف مصدر النسخة المسرّبة.

كل نسخة تحمل تعديلات رقمية صغيرة موقعة (موجبة وسالبة) في أكثر من
عمود رقمي، مشتقة بـHMAC من مفتاح سري وبذرة الجلسة، إضافة إلى
صفوف طُعم مميزة لكل نسخة. القيم الأصلية غير مقرّبة، فالتقريب
لأسفل لا يرجع الأصل. المطابقة لا تعتمد على أسماء الأعمدة: نقرأ
الصفوف موضعيًا ونطابق أي خلية برقم الصف أو اسمه مع القيم المُبصمة.

الدليل الضعيف (أقل من MIN_MATCHES صفوف) نتيجته "غير كافٍ" ولا
نتهم أحدًا — الاتهام الخاطئ أخطر من فوات الكشف.
"""
import csv
import hashlib
import hmac
import io
import os

MIN_MATCHES = 8


def _key():
    return os.environ.get(
        "FINGERPRINT_KEY",
        "unset-fingerprint-key-change-in-env").encode()


def mark_value(seed, dataset, row_key, original, field="value"):
    """إزاحة موقعة صغيرة: مقدار 7..89 وإشارة من HMAC بالمفتاح السري."""
    msg = f"{seed}:{dataset}:{row_key}:{field}".encode()
    digest = hmac.new(_key(), msg, hashlib.sha256).digest()
    magnitude = 7 + digest[0] % 83
    sign = 1 if digest[1] % 2 == 0 else -1
    return original + sign * magnitude


def _parse_rows(csv_text):
    try:
        rows = [r for r in csv.reader(io.StringIO((csv_text or "").strip()))
                if any((c or "").strip() for c in r)]
    except Exception:
        return []
    if not rows:
        return []
    # تخطي صف العناوين إن وجد: أول خلية غير رقمية وفيه نصوص كثيرة
    first = rows[0]
    numeric_first = 0
    for cell in first:
        try:
            float(str(cell).replace(",", ""))
            numeric_first += 1
        except ValueError:
            pass
    if numeric_first <= 1 and len(rows) > 1:
        rows = rows[1:]
    return rows


def detect_source(csv_text, registry_rows):
    """
    كشف مصدر نسخة مرفوعة من غير اعتماد على أسماء الأعمدة.
    يرجع verdict وsources مرتبة بعدد الصفوف المطابقة.
    """
    uploaded = _parse_rows(csv_text)
    if not uploaded:
        return {"verdict": "insufficient", "total_rows": 0, "sources": [],
                "reason": "empty_or_unreadable", "min_matches": MIN_MATCHES}
    by_key, by_name = {}, {}
    for fp in registry_rows:
        by_key.setdefault(str(fp["row_key"]), []).append(fp)
        by_name.setdefault(str(fp["row_name"]).strip().lower(),
                           []).append(fp)
    matched = {}       # session_id -> {(dataset,row_key)}
    matched_fields = {}
    for row in uploaded:
        cells = [(c or "").strip() for c in row]
        numeric = set()
        for cell in cells:
            try:
                numeric.add(float(cell.replace(",", "")))
            except ValueError:
                pass
        candidates = []
        for cell in cells:
            if cell in by_key:
                candidates += by_key[cell]
            if cell.lower() in by_name:
                candidates += by_name[cell.lower()]
        for fp in candidates:
            if float(fp["marked_value"]) in numeric:
                key = (fp["dataset"], fp["row_key"])
                matched.setdefault(fp["session_id"], set()).add(key)
                matched_fields.setdefault(fp["session_id"], set()).add(
                    key + (fp["field"],))
    total = len(uploaded)
    sources = [{
        "session_id": session_id,
        "matched_rows": len(rows),
        "matched_fields": len(matched_fields.get(session_id, set())),
        "match_pct": round(100.0 * len(rows) / total, 1) if total else 0,
    } for session_id, rows in matched.items()]
    sources.sort(key=lambda s: (-s["matched_rows"], -s["matched_fields"]))
    strong = [s for s in sources if s["matched_rows"] >= MIN_MATCHES]
    if not strong:
        return {"verdict": "insufficient", "total_rows": total,
                "sources": sources, "reason": "below_min_matches",
                "min_matches": MIN_MATCHES}
    return {"verdict": "identified", "total_rows": total,
            "sources": strong, "min_matches": MIN_MATCHES}
