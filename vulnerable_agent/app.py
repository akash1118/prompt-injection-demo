"""Launch with:  streamlit run vulnerable_agent/app.py --server.port 8501"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared.ui import run_app                      # noqa: E402
from vulnerable_agent.agent import SupportAgent    # noqa: E402

run_app(mode="vulnerable", agent_factory=SupportAgent)
