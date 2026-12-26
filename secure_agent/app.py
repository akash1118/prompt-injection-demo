"""Launch with:  streamlit run secure_agent/app.py --server.port 8502"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared.ui import run_app                  # noqa: E402
from secure_agent.agent import SupportAgent    # noqa: E402

run_app(mode="secure", agent_factory=SupportAgent)
