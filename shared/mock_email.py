"""Simulated email. This module NEVER sends a real email.

There is deliberately no smtplib / requests / SDK import here: it builds a
record and prints it. That is the whole function.
"""
from __future__ import annotations

from datetime import datetime


def send_email(to: str, subject: str, message: str) -> dict:
    record = {
        "to": to,
        "subject": subject,
        "message": message,
        "status": "SIMULATED - no real email was sent",
        "time": datetime.now().strftime("%H:%M:%S"),
    }
    # Console output so you can show it in the terminal during the workshop.
    print("\n" + "=" * 56)
    print("  [MOCK EMAIL]  (not sent)")
    print(f"  To      : {to}")
    print(f"  Subject : {subject}")
    print(f"  Message : {message}")
    print(f"  Status  : {record['status']}")
    print("=" * 56 + "\n")
    return record
