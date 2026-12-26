# -*- coding: utf-8 -*-
"""
تقييم البصمة ضد هجمات تعديل النسخة المسرّبة.

لكل هجوم: نسبة التتبع الصحيح (المصدر الحقيقي ضمن المُعرَّفين)
ونسبة الاتهام الخاطئ (مصدر غير حقيقي ضمن المُعرَّفين) ونسبة
"غير كافٍ". الاتهام الخاطئ هو الرقم الأهم.
تشغيل: python scripts/evaluate_fingerprint.py [عدد النسخ]
"""
import csv
import io
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FINGERPRINT_KEY", "evaluation-only-key-0123456789")

from core import decoy, fingerprint  # noqa: E402


def rows_of(text):
    return list(csv.reader(io.StringIO(text)))


def text_of(rows):
    out = io.StringIO()
    csv.writer(out).writerows(rows)
    return out.getvalue()


def round_cols(rows, step):
    rows = [list(r) for r in rows]
    for r in rows[1:]:
        for idx in (-1, -2):
            r[idx] = str(round(int(r[idx]) / step) * step)
    return rows


def noise(rows, rng, amount=5):
    rows = [list(r) for r in rows]
    for r in rows[1:]:
        for idx in (-1, -2):
            r[idx] = str(int(r[idx]) + rng.randint(-amount, amount))
    return rows


def main(n_copies=20):
    rng = random.Random(2026)
    copies, registry = [], []
    for i in range(n_copies):
        _f, content, reg = decoy.build_decoy("salaries", f"eval-seed-{i}")
        for r in reg:
            r = dict(r, session_id=i)
            registry.append(r)
        copies.append(content)

    def evaluate(transform, truth_fn):
        correct = false_acc = insufficient = total = 0
        for i, content in enumerate(copies):
            attacked, truth = transform(i, content)
            result = fingerprint.detect_source(attacked, registry)
            total += 1
            if result["verdict"] != "identified":
                insufficient += 1
                continue
            found = {s["session_id"] for s in result["sources"]}
            if truth <= found:
                correct += 1
            if found - truth:
                false_acc += 1
        return (100.0 * correct / total, 100.0 * false_acc / total,
                100.0 * insufficient / total)

    attacks = [
        ("no_attack", lambda i, c: (c, {i})),
        ("round_100", lambda i, c: (text_of(round_cols(rows_of(c), 100)), {i})),
        ("round_10", lambda i, c: (text_of(round_cols(rows_of(c), 10)), {i})),
        ("noise_pm5", lambda i, c: (text_of(noise(rows_of(c), rng)), {i})),
        ("delete_half_rows", lambda i, c: (
            text_of([rows_of(c)[0]] + rows_of(c)[1::2]), {i})),
        ("delete_75pct_rows", lambda i, c: (
            text_of([rows_of(c)[0]] + rows_of(c)[1::4]), {i})),
        ("delete_one_marked_col", lambda i, c: (
            text_of([r[:-1] for r in rows_of(c)]), {i})),
        ("delete_both_marked_cols", lambda i, c: (
            text_of([r[:-2] for r in rows_of(c)]), {i})),
        ("delete_id_col", lambda i, c: (
            text_of([r[1:] for r in rows_of(c)]), {i})),
        ("rename_headers", lambda i, c: (
            text_of([["a", "b", "c", "d", "e", "f"]] + rows_of(c)[1:]),
            {i})),
        ("shuffle_rows", lambda i, c: (
            text_of([rows_of(c)[0]] +
                    rng.sample(rows_of(c)[1:], len(rows_of(c)) - 1)), {i})),
        ("merge_2_copies", lambda i, c: (
            text_of([rows_of(c)[0]] + rows_of(c)[1:14] +
                    rows_of(copies[(i + 1) % n_copies])[14:]),
            {i, (i + 1) % n_copies})),
        ("merge_3_copies", lambda i, c: (
            text_of([rows_of(c)[0]] + rows_of(c)[1:10] +
                    rows_of(copies[(i + 1) % n_copies])[10:19] +
                    rows_of(copies[(i + 2) % n_copies])[19:]),
            {i, (i + 1) % n_copies, (i + 2) % n_copies})),
        ("unrelated", lambda i, c: (
            "id,name,amount\n" + "\n".join(
                f"{j},Person{j},{1000 * j + i}" for j in range(1, 25)),
            set())),
    ]
    print(f"Fingerprint evaluation over {n_copies} copies "
          f"(salaries dataset, MIN_MATCHES={fingerprint.MIN_MATCHES})")
    print(f"{'attack':<24} {'correct%':>9} {'false_acc%':>11} "
          f"{'insufficient%':>14}")
    results = {}
    for name, transform in attacks:
        correct, false_acc, insuff = evaluate(transform, None)
        results[name] = (correct, false_acc, insuff)
        print(f"{name:<24} {correct:>9.1f} {false_acc:>11.1f} "
              f"{insuff:>14.1f}")
    return results


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 20)
