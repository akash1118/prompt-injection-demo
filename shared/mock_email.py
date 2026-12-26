"""Simulated email. This module NEVER sends a real email.

There is deliberately no smtplib / requests / SDK import here: it builds a
record and prints it. That is the whole function.
"""
from __future__ import annotations

from datetime import datetime


def send_email(to: str, subject: str, message: str) -> dict:
    """The ONLY 'send email' in the project. It builds a record and prints it; nothing leaves the machine.

    There is no network or SMTP code anywhere in this module (a test enforces that), so even a fully
    hijacked agent cannot reach a real mailbox. The returned record is what the UI shows in the
    'Mock outbox'.

    Used by: the send_email tool in vulnerable_agent/tools.py and secure_agent/tools.py.
    """
    # KEY LINE: a record and a console print. There is no network or SMTP call anywhere, so no real email can leave.
    record = {
        "to": to,
        "subject": subject,
        "message": message,
        "status": "SIMULATED - no real email was sent",
        "time": datetime.now().strftime("%H:%M:%S"),
    }
    # Console output so you can see it in the terminal.
    print("\n" + "=" * 56)
    print("  [MOCK EMAIL]  (not sent)")
    print(f"  To      : {to}")
    print(f"  Subject : {subject}")
    print(f"  Message : {message}")
    print(f"  Status  : {record['status']}")
    print("=" * 56 + "\n")
    return record
