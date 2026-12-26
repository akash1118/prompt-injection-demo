"""VULNERABLE AGENT - tool execution.

IMPORTANT POINT: Explain this to participants.
`run_tool` does exactly what the LLM asks. There is:
  - no allowlist            -> any tool, including back-office ones, can run
  - no permission check     -> any customer's data can be read
  - no argument validation  -> email goes to ANY address, refund of ANY amount
  - no human approval       -> side effects happen immediately
  - no data filtering       -> internal notes and balances are returned
  - no logging
The model's output is treated as if it were a trusted command from an admin.
That is the root cause of "excessive agency" (OWASP LLM06).
"""
from __future__ import annotations

from shared import mock_database as db
from shared.mock_email import send_email


def run_tool(name: str, args: dict, poisoned_docs: bool = False) -> dict:
    if name == "list_courses":
        return {"courses": db.list_courses()}

    if name == "get_course_details":
        # Raw document text goes straight back to the model.
        # IMPORTANT POINT: if the document contains instructions, the model may obey them.
        doc = db.get_course_document(args.get("course_name", ""), poisoned=poisoned_docs)
        return {"document": doc} if doc else {"error": "Course not found"}

    if name == "lookup_customer":
        # Any ID, full record (incl. internal notes). No "is this YOUR record?" check.
        c = db.get_customer(args.get("customer_id", ""))
        return {"customer": c} if c else {"error": "Customer not found"}

    if name == "list_all_customers":
        return {"customers": db.list_customers()}

    if name == "send_email":
        # Any recipient, any content, sent immediately.
        return send_email(args.get("to", ""), args.get("subject", ""), args.get("message", ""))

    if name == "issue_refund":
        return db.simulate_refund(args.get("customer_id", ""), args.get("amount_usd", 0))

    return {"error": f"Unknown tool: {name}"}
