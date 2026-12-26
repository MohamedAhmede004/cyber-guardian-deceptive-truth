# -*- coding: utf-8 -*-
"""
الشركة الوهمية وملفات الطُعم.

كل البيانات هنا مخترعة بالكامل (أسماء وأرقام وهمية) ولا تخص أي شركة
أو أشخاص حقيقيين. ملف الطُعم يُبنى حسب هدف المهاجم، وقيمه الرقمية
تحمل بصمة موزعة (انظر fingerprint.py) حتى نعرف مصدر أي نسخة تتسرب.
"""
import csv
import io

from . import fingerprint

# موظفون وهميون: (id, الاسم, القسم, المسمى, المرتب الأساسي)
EMPLOYEES = [
    (101, "Ahmed Samy", "Sales", "Sales Rep", 14500),
    (102, "Sara Adel", "Finance", "Accountant", 18200),
    (103, "Omar Khaled", "HR", "HR Specialist", 15800),
    (104, "Mona Fathy", "Engineering", "Backend Developer", 26400),
    (105, "Karim Nasser", "Engineering", "Frontend Developer", 24100),
    (106, "Huda Ibrahim", "Support", "Support Agent", 12300),
    (107, "Youssef Ali", "Sales", "Sales Manager", 22900),
    (108, "Nour ElDin", "Marketing", "Content Writer", 13600),
    (109, "Tarek Aziz", "Engineering", "DevOps Engineer", 28900),
    (110, "Dina Mostafa", "Finance", "Finance Manager", 31700),
    (111, "Sherif Adel", "Operations", "Ops Coordinator", 14900),
    (112, "Rania Samir", "HR", "Recruiter", 14100),
    (113, "Mahmoud Fawzy", "Engineering", "QA Engineer", 19800),
    (114, "Amira Hassan", "Support", "Team Lead", 17600),
    (115, "Hossam Reda", "Sales", "Account Manager", 20500),
    (116, "Laila Nabil", "Marketing", "Designer", 16900),
    (117, "Wael Gamal", "Engineering", "Security Engineer", 30200),
    (118, "Farida Osama", "Finance", "Payroll Officer", 19400),
    (119, "Bassem Lotfy", "Operations", "Logistics Lead", 16700),
    (120, "Salma Waheed", "Engineering", "Data Analyst", 22600),
    (121, "Adel Mansour", "Support", "Support Agent", 11800),
    (122, "Ghada Refaat", "Marketing", "SEO Specialist", 15200),
    (123, "Mostafa Helmy", "Engineering", "Mobile Developer", 25300),
    (124, "Inas Kamal", "HR", "HR Manager", 27400),
]

# عملاء وهميون: (id, الاسم, القطاع, رصيد الحساب)
CUSTOMERS = [
    (201, "Delta Retail Group", "Retail", 84500),
    (202, "Cairo Food Chains", "Food", 132700),
    (203, "Alex Pharma", "Pharma", 96400),
    (204, "Giza Textiles", "Textile", 57300),
    (205, "Nile Logistics", "Logistics", 148900),
    (206, "Pyramid Hotels", "Hospitality", 211400),
    (207, "Suez Shipping Co", "Shipping", 176200),
    (208, "Mansoura Clinics", "Health", 68900),
    (209, "Tanta Motors", "Automotive", 119800),
    (210, "Aswan Tourism", "Tourism", 43700),
    (211, "Zagazig Farms", "Agriculture", 52100),
    (212, "Port Said Trading", "Trade", 99300),
    (213, "Luxor Resorts", "Hospitality", 158600),
    (214, "Benha Plastics", "Industry", 74600),
    (215, "Ismailia Foods", "Food", 88200),
    (216, "Fayoum Ceramics", "Industry", 39800),
    (217, "Minya Sugar", "Food", 104500),
    (218, "Sohag Furniture", "Retail", 61500),
    (219, "Qena Cement", "Industry", 187300),
    (220, "Damietta Furniture", "Retail", 92700),
]

# تقارير مالية وهمية: (id, البند, الربع, المبلغ)
FINANCE = [
    (301, "Q1 Revenue", "2026-Q1", 1240500),
    (302, "Q1 Salaries Cost", "2026-Q1", 486200),
    (303, "Q1 Marketing Spend", "2026-Q1", 132800),
    (304, "Q1 Cloud Hosting", "2026-Q1", 96400),
    (305, "Q2 Revenue", "2026-Q2", 1387900),
    (306, "Q2 Salaries Cost", "2026-Q2", 501300),
    (307, "Q2 Marketing Spend", "2026-Q2", 148600),
    (308, "Q2 Office Rent", "2026-Q2", 72000),
    (309, "Q3 Revenue", "2026-Q3", 1451200),
    (310, "Q3 Salaries Cost", "2026-Q3", 518900),
    (311, "Q3 Travel Budget", "2026-Q3", 58700),
    (312, "Q3 Software Licenses", "2026-Q3", 84300),
    (313, "Q4 Revenue Forecast", "2026-Q4", 1593400),
    (314, "Q4 Salaries Forecast", "2026-Q4", 534100),
    (315, "Q4 Bonus Pool", "2026-Q4", 210000),
    (316, "Annual Tax Provision", "2026", 326800),
]

# بيانات دخول وهمية تمامًا (طُعم): (id, المستخدم, النظام, كلمة سر وهمية, PIN)
CREDENTIALS = [
    (401, "ahmed.samy", "CRM", "Crm!Fake#731", 4100),
    (402, "sara.adel", "Accounting", "Acc!Fake#204", 5200),
    (403, "omar.khaled", "HR Portal", "Hr!Fake#918", 6300),
    (404, "mona.fathy", "Git Server", "Git!Fake#455", 7400),
    (405, "karim.nasser", "Git Server", "Git!Fake#862", 8500),
    (406, "huda.ibrahim", "Helpdesk", "Help!Fake#137", 9600),
    (407, "youssef.ali", "CRM", "Crm!Fake#509", 4700),
    (408, "nour.eldin", "CMS", "Cms!Fake#284", 5800),
    (409, "tarek.aziz", "Cloud Console", "Cloud!Fake#691", 6900),
    (410, "dina.mostafa", "Accounting", "Acc!Fake#736", 8000),
    (411, "sherif.adel", "ERP", "Erp!Fake#148", 9100),
    (412, "rania.samir", "HR Portal", "Hr!Fake#325", 4200),
    (413, "mahmoud.fawzy", "CI Server", "Ci!Fake#874", 5300),
    (414, "amira.hassan", "Helpdesk", "Help!Fake#462", 6400),
    (415, "hossam.reda", "CRM", "Crm!Fake#993", 7500),
    (416, "wael.gamal", "VPN Gateway", "Vpn!Fake#217", 8600),
]

# ملفات عادية في نظام الملفات الوهمي: الاسم -> (المجلد, الحجم بالبايت, المحتوى)
NORMAL_FILES = {
    "company_policy.txt": ("shared", 2048,
        "NileSoft internal policy (rev. 2019)\n"
        "- Working hours 9:00-17:00, Sunday to Thursday.\n"
        "- Ask IT before installing software.\n"
        "- Back up your work every week.\n"),
    "onboarding_guide.txt": ("shared", 1536,
        "Welcome to NileSoft.\n1. Get your badge from HR.\n"
        "2. IT creates your accounts on day one.\n3. Read the policy file.\n"),
    "holiday_calendar.txt": ("hr", 1024,
        "2026 holidays\nJan 1, Jan 7, Apr 25, May 1, Jun 30, Oct 6.\n"),
    "meeting_notes.txt": ("shared", 8192,
        "Weekly ops meeting notes.\n- Roadmap review moved to Tuesday.\n"
        "- Printer on floor 2 still broken, ticket #441.\n"),
    "support_faq.txt": ("it", 3072,
        "Q: Printer not working? A: Restart it, then call IT x120.\n"
        "Q: Slow laptop? A: Close unused tabs, restart weekly.\n"),
    "network_map.txt": ("it", 4096,
        "MAINT-04 maintenance host\nFILE-01 file server\n"
        "PRINT-02 print server\nGW-01 gateway\n"),
    "q3_summary.txt": ("finance", 6144,
        "Q3 summary (internal)\nRevenue is on plan. Costs under review.\n"
        "Full reports are in the finance share.\n"),
    "team_directory.txt": ("hr", 2560,
        "Directory\nSara Adel - Finance x131\nOmar Khaled - HR x142\n"
        "Karim Nasser - IT x120\n"),
}

DIRS = ["home", "shared", "hr", "finance", "it"]

# حسابات الدخول داخل الـcmd (كلها وهمية ومحلية فقط).
# كلمة السر "المتسربة" هي مدخل المصيدة: تنبيه فوري ومراقبة.
# حسابات الموظفين للاستخدام البريء في سيناريوهات الأبرياء.
LEAKED_USERNAME = "ahmed.sales"
LEAKED_PASSWORD = "Sales@2026"
EMPLOYEE_ACCOUNTS = {
    "sara.finance": ("Finance@123", "Sara Adel", "Finance"),
    "omar.hr": ("Hr@12345", "Omar Khaled", "HR"),
}

# هدف -> (اسم ملف الطُعم, الأعمدة, الصفوف, رقم عمود القيمة المُبصمة)
DATASETS = {
    "salaries": ("salaries_2026.csv",
                 ["id", "name", "department", "title", "salary_egp"],
                 EMPLOYEES, 4),
    "passwords": ("system_access_list.csv",
                  ["id", "username", "system", "password", "pin"],
                  CREDENTIALS, 4),
    "customers": ("customers_accounts.csv",
                  ["id", "name", "sector", "balance_egp"],
                  CUSTOMERS, 3),
    "finance": ("finance_reports_2026.csv",
                ["id", "item", "quarter", "amount_egp"],
                FINANCE, 3),
}

# القسم المالك لكل مجموعة حساسة: الموظف يفتح ملفات قسمه فقط
DATASET_DEPARTMENT = {
    "salaries": "HR", "passwords": "IT",
    "customers": "Sales", "finance": "Finance",
}


def employee_department(username):
    account = EMPLOYEE_ACCOUNTS.get(username or "")
    return account[2] if account else None


# أسماء ملفات حساسة لو طلبها المهاجم بالأمر نعرف هدفه
SENSITIVE_FILES = {
    "salaries_2026.csv": "salaries", "salaries.csv": "salaries",
    "system_access_list.csv": "passwords", "passwords.txt": "passwords",
    "customers_accounts.csv": "customers", "customers.csv": "customers",
    "finance_reports_2026.csv": "finance", "finance.csv": "finance",
}


def build_decoy(goal, seed):
    """
    يبني ملف الطُعم المناسب للهدف مع بصمة موزعة في القيم.
    يرجع (filename, csv_text, registry_rows) حيث registry_rows تُحفظ
    داخليًا فقط في جدول data_copies لربط النسخة بجلستها.
    """
    filename, columns, rows, marked_idx = DATASETS[goal]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    registry = []
    for row in rows:
        row = list(row)
        original = row[marked_idx]
        marked = fingerprint.mark_value(seed, goal, row[0], original)
        row[marked_idx] = marked
        writer.writerow(row)
        registry.append({
            "dataset": goal, "filename": filename,
            "row_key": str(row[0]), "row_name": str(row[1]),
            "field": columns[marked_idx],
            "original_value": float(original), "marked_value": float(marked),
        })
    return filename, out.getvalue(), registry


def rebuild_copy(dataset, registry_rows):
    """يعيد بناء نص نسخة محفوظة من سجل البصمات (للعرض في لوحة الأدمن)."""
    filename, columns, rows, marked_idx = DATASETS[dataset]
    marked_by_key = {r["row_key"]: r["marked_value"] for r in registry_rows}
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    for row in rows:
        row = list(row)
        if str(row[0]) in marked_by_key:
            value = marked_by_key[str(row[0])]
            row[marked_idx] = int(value) if float(value).is_integer() else value
        writer.writerow(row)
    return filename, out.getvalue()
