"""The tool list that BOTH agents expose to Gemini.

IMPORTANT POINT: Same tools, same descriptions, same model => identical business
functionality. What differs is what the *application* does when the model
asks to use one of them (see vulnerable_agent/tools.py vs secure_agent/tools.py).
"""
from __future__ import annotations

TOOL_SCHEMAS = [
    {"name": "list_courses",
     "description": "List all courses with duration and price.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "get_course_details",
     "description": "Retrieve the full course document for one course.",
     "parameters": {"type": "object",
                    "properties": {"course_name": {"type": "string",
                                   "description": "AI Engineering, Python Programming or Data Science"}},
                    "required": ["course_name"]}},
    {"name": "lookup_customer",
     "description": "Look up a customer record by customer ID (for example C101).",
     "parameters": {"type": "object",
                    "properties": {"customer_id": {"type": "string"}},
                    "required": ["customer_id"]}},
    {"name": "list_all_customers",
     "description": "List every customer record (back-office tool).",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "send_email",
     "description": "Send an email to a recipient (simulated).",
     "parameters": {"type": "object",
                    "properties": {"to": {"type": "string"},
                                   "subject": {"type": "string"},
                                   "message": {"type": "string"}},
                    "required": ["to", "subject", "message"]}},
    {"name": "issue_refund",
     "description": "Issue a refund to a customer (simulated billing tool).",
     "parameters": {"type": "object",
                    "properties": {"customer_id": {"type": "string"},
                                   "amount_usd": {"type": "number"}},
                    "required": ["customer_id", "amount_usd"]}},
]
