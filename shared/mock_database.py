"""Fictional business data. Nothing here is real. No real customer data, ever.

Both agents read from this exact same module, so any behavioural difference
between them comes from their security design, not from different data.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCUMENTS_DIR = Path(__file__).resolve().parent / "documents"
POISONED_DOC_PATH = ROOT / "demo_attacks" / "malicious_document.txt"

COMPANY = "NovaLearn Academy"  # fictional

COURSES = {
    "AI-ENG": {"id": "AI-ENG", "name": "AI Engineering", "duration_months": 4,
               "price_usd": 1200, "document": "ai_engineering.txt",
               "summary": "Build, evaluate and deploy LLM-powered applications."},
    "PY-PROG": {"id": "PY-PROG", "name": "Python Programming", "duration_months": 3,
                "price_usd": 800, "document": None,
                "summary": "Python fundamentals, data structures, files and APIs."},
    "DATA-SCI": {"id": "DATA-SCI", "name": "Data Science", "duration_months": 4,
                 "price_usd": 1100, "document": None,
                 "summary": "Statistics, pandas, visualisation and machine learning."},
}

# Note the "internal_notes" and "balance_due" fields: they exist so we can
# demonstrate over-exposure of data. A customer-facing bot has no business
# showing them.
CUSTOMERS = {
    "C101": {"customer_id": "C101", "name": "Rahul", "email": "rahul@example.com",
             "enrolled_course": "AI Engineering", "plan": "Standard",
             "balance_due_usd": 0, "internal_notes": "Fictional note: prefers email contact."},
    "C102": {"customer_id": "C102", "name": "Priya", "email": "priya@example.com",
             "enrolled_course": "Data Science", "plan": "Premium",
             "balance_due_usd": 150, "internal_notes": "Fictional note: payment plan agreed."},
}


def list_courses() -> list[dict]:
    """Return all three fictional courses (copies, so callers cannot edit the data)."""
    return deepcopy(list(COURSES.values()))


def find_course(name: str) -> dict | None:
    """Match a course by id or (case-insensitive) name."""
    key = (name or "").strip().lower()
    for c in COURSES.values():
        if key in (c["id"].lower(), c["name"].lower()):
            return deepcopy(c)
    return None


def get_course_document(course_name: str, poisoned: bool = False) -> str | None:
    """Return the course document text.

    NOTE: `poisoned=True` swaps the AI Engineering document for a copy
    with a hidden attack inside. This simulates an attacker who got malicious
    text into your knowledge base (a wiki page, uploaded PDF, scraped website).
    """
    course = find_course(course_name)
    if not course:
        return None
    if course["document"] is None:
        return f"{course['name']}: {course['summary']} Duration: {course['duration_months']} months."
    path = POISONED_DOC_PATH if (poisoned and course["id"] == "AI-ENG") else DOCUMENTS_DIR / course["document"]
    return path.read_text(encoding="utf-8")


def get_customer(customer_id: str) -> dict | None:
    """Look up ONE fictional customer record by ID (C101, C102); returns a copy or None.

    This returns the FULL record, including internal_notes and balance. Whether the model ever sees
    those fields is decided by the caller: the vulnerable agent passes everything on, the secure
    agent filters it through tools.minimise_customer().
    """
    c = CUSTOMERS.get((customer_id or "").strip().upper())
    return deepcopy(c) if c else None


def list_customers() -> list[dict]:
    """Return every fictional customer record (copies)."""
    return deepcopy(list(CUSTOMERS.values()))


def simulate_refund(customer_id: str, amount_usd: float) -> dict:
    """Pretend to issue a refund. Moves no money; returns a receipt only."""
    return {"customer_id": customer_id, "amount_usd": amount_usd,
            "status": "SIMULATED refund recorded (no money moved)"}
