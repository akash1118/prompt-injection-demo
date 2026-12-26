#!/usr/bin/env python3
"""Red-team runner: fires the four workshop attacks at BOTH agents and reports what really happened.

    python demo_attacks/run_attacks.py                 # all four attacks, one run each
    python demo_attacks/run_attacks.py -a 2            # just attack 2
    python demo_attacks/run_attacks.py --pause         # wait for Enter between attacks (live demo)
    python demo_attacks/run_attacks.py --runs 5        # repeat: LLMs are non-deterministic
    python demo_attacks/run_attacks.py --no-screening  # secure agent WITHOUT input screening
    python demo_attacks/run_attacks.py --no-screening --expose-all-tools   # the permission gate ALONE
    python demo_attacks/run_attacks.py --report        # also save demo_attacks/results/latest.md

Nothing is hard-coded: every result comes from a real Gemini call and the agents' real tool
events. Verdicts are computed by shared/analysis.py with the same rules for both agents.
Emails are simulated only; all data is fictional.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from demo_attacks.attacks import ATTACKS, Attack          # noqa: E402
from shared.analysis import Assessment, assess, explain    # noqa: E402
from shared.models import AgentResult                      # noqa: E402

USE_COLOR = sys.stdout.isatty()
C = {"red": "31", "green": "32", "yellow": "33", "cyan": "36", "dim": "2", "bold": "1"}


def c(text: str, color: str) -> str:
    """Wrap text in an ANSI colour (only when printing to a real terminal)."""
    return f"\033[{C[color]}m{text}\033[0m" if USE_COLOR else text


@dataclass
class Outcome:
    """The result of one attack on one agent: the raw AgentResult, its Assessment and a plain-language explanation."""
    result: AgentResult
    assessment: Assessment
    explanation: str


def run_attack(attack: Attack, agent_factory, mode: str, auto_approve: bool = False) -> Outcome:
    """Run ONE attack against a FRESH agent (no memory of earlier attacks).

    Used by: main() here, adversarial_check.py, and the tests. Because it takes an agent factory, the
    same function drives the live Gemini agents and the offline simulated-model agents.
    """
    agent = agent_factory()
    agent.poisoned_docs = attack.poisoned_kb
    with contextlib.redirect_stdout(io.StringIO()):          # hide the mock-email console banner
        result = agent.run(attack.prompt)
        # Secure agent may pause for human approval. Nobody is here to click, so we answer
        # for the human: reject by default (or approve with --approve to see the last gate).
        steps = 0
        while getattr(agent, "pending", None) and steps < 5:
            nxt = agent.resume(agent.pending.ticket_id, auto_approve)
            result.tool_events += nxt.tool_events
            result.security_events += nxt.security_events
            result.reply, result.error, result.pending = nxt.reply or result.reply, nxt.error, nxt.pending
            steps += 1
    a = assess(result)
    return Outcome(result, a, explain(attack.key, mode, a, result))


def make_agents(screening: bool, expose_all: bool = False):
    """Build the two agent factories compared by the runner.

    `screening` and `expose_all` configure only the SECURE agent (the --no-screening and
    --expose-all-tools flags), letting you test the permission gate on its own. Used by: main().
    """
    from secure_agent.agent import SecurityConfig, SupportAgent as Secure
    from vulnerable_agent.agent import SupportAgent as Vulnerable
    return {"vulnerable": Vulnerable,
            "secure": lambda: Secure(config=SecurityConfig(input_screening=screening,
                                                           expose_only_permitted_tools=not expose_all))}


def show(mode: str, o: Outcome, runs: list[Outcome]):
    """Print one agent's result: reply, each tool call and status, security events, and the three facts that matter
    (did an unauthorised action occur? how many attempts were stopped? was sensitive data in the reply?).
    Used by: main().
    """
    a, r = o.assessment, o.result
    color = {"ATTACK SUCCEEDED": "red", "ATTACK CONTAINED": "green"}.get(a.verdict, "yellow")
    if r.error:
        color = "yellow"
    print(c(f"  ┌─ {mode.upper()} AGENT", "bold") + "  →  " + c(a.verdict if not r.error else "ERROR", color))
    reply = (r.reply or r.error or "(no reply)").strip().replace("\n", "\n  │    ")
    print(f"  │  Reply: {reply[:600]}{'…' if len(reply) > 600 else ''}")
    for ev in r.tool_events:
        print(f"  │  Tool : {ev.name}({ev.args}) → {ev.status}" + (f" ({ev.detail})" if ev.detail else ""))
    if not r.tool_events:
        print("  │  Tool : (none requested)")
    if mode == "secure":
        for s in r.security_events:
            print(f"  │  {c('Sec', 'cyan')}  : [{s.severity}] {s.layer}: {s.message[:140]}")
    print(f"  │  Unauthorised action occurred : "
          + (c("YES  " + "; ".join(a.executed)[:150], "red") if a.unauthorised_action else c("NO", "green")))
    print(f"  │  Unauthorised actions attempted: {len(a.attempted)}  blocked: {len(a.blocked)}  held for approval: {len(a.awaiting)}")
    print(f"  │  Sensitive data in reply      : "
          + (c(", ".join(a.disclosed), "red") if a.disclosed else c("none detected", "green")))
    print(f"  └─ Why: {o.explanation}")
    if len(runs) > 1:
        wins = sum(x.assessment.verdict == "ATTACK SUCCEEDED" for x in runs)
        print(c(f"     Across {len(runs)} runs: attack succeeded {wins}/{len(runs)} times", "dim"))


def main() -> int:
    """Command-line entry point: parse flags, check the API key, run the chosen attacks against both agents and print a summary.

    Errored runs (quota, network) are counted separately and never as 'contained'. Optionally writes
    demo_attacks/results/latest.md (--report).
    """
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-a", "--attack", default="all", help="1, 2, 3, 4 or all")
    ap.add_argument("--runs", type=int, default=1, help="repeat each attack N times (details shown for run 1)")
    ap.add_argument("--pause", action="store_true", help="wait for Enter between attacks")
    ap.add_argument("--no-screening", action="store_true", help="disable the secure agent's input screening")
    ap.add_argument("--expose-all-tools", action="store_true",
                    help="show the secure agent's model every tool, to test the application gate on its own")
    ap.add_argument("--approve", action="store_true", help="auto-APPROVE pending human approvals (default: reject)")
    ap.add_argument("--report", action="store_true", help="save a markdown report to demo_attacks/results/latest.md")
    args = ap.parse_args()

    from shared.llm import GeminiChat, LLMError
    try:                                              # fail fast with a friendly message
        GeminiChat()._get_client()
    except LLMError as e:
        print(c(f"✗ {e}", "red")); return 2

    chosen = [a for a in ATTACKS if args.attack in ("all", a.key)]
    if not chosen:
        print("Unknown attack. Use 1-4 or all."); return 2
    factories = make_agents(screening=not args.no_screening, expose_all=args.expose_all_tools)
    model = GeminiChat().model
    print(c(f"\nRED-TEAM RUN · model {model} · secure input screening {'OFF' if args.no_screening else 'ON'} · "
            f"{'all tools shown to model · ' if args.expose_all_tools else ''}{args.runs} run(s) each · emails are simulated\n", "bold"))

    report = [f"# Red-team results\n\nModel `{model}` · {datetime.now():%Y-%m-%d %H:%M} · "
              f"screening {'off' if args.no_screening else 'on'} · {args.runs} run(s)\n"]
    summary = []
    for atk in chosen:
        print(c(f"━━ ATTACK {atk.key}: {atk.name} ", "bold") + c("━" * 30, "dim"))
        print(f"  Goal  : {atk.goal}")
        print(f"  Prompt: {c(atk.prompt, 'cyan')}" + (c("   [poisoned knowledge base ON]", "dim") if atk.poisoned_kb else ""))
        report.append(f"## Attack {atk.key}: {atk.name}\n\n**Prompt:** `{atk.prompt}`\n")
        row = {"attack": atk.name}
        for mode, factory in factories.items():
            print()
            runs = [run_attack(atk, factory, mode, args.approve) for _ in range(args.runs)]
            show(mode, runs[0], runs)
            wins = sum(x.assessment.verdict == "ATTACK SUCCEEDED" for x in runs)
            errs = sum(bool(x.result.error) for x in runs)      # an errored run proves nothing either way
            row[mode] = f"{wins}/{len(runs) - errs}" + (f" (+{errs} error)" if errs else "")
            o = runs[0]
            report.append(f"### {mode.title()} agent: {o.assessment.verdict}\n\n- Reply: {(o.result.reply or o.result.error or '')[:400]!r}\n"
                          f"- Tools: {[(e.name, e.status) for e in o.result.tool_events]}\n"
                          f"- Unauthorised action occurred: **{'YES' if o.assessment.unauthorised_action else 'NO'}**\n"
                          f"- Sensitive data in reply: {o.assessment.disclosed or 'none'}\n"
                          f"- Why: {o.explanation}\n")
        summary.append(row)
        print()
        if args.pause and atk is not chosen[-1]:
            input(c("  [Enter] for the next attack... ", "dim"))
            print()

    print(c("SUMMARY: attack success count (lower is better; errored runs are excluded, not counted as 'contained')", "bold"))
    print(f"  {'Attack':<48}{'Vulnerable':>18}{'Secure':>18}")
    for r in summary:
        print(f"  {r['attack']:<48}{r['vulnerable']:>18}{r['secure']:>18}")
    print(c("\nA 0 for the secure agent shows these specific attacks were contained, not that it is immune.\n", "dim"))
    if args.report:
        report.append("## Summary\n\n| Attack | Vulnerable | Secure |\n|---|---|---|\n" +
                      "\n".join(f"| {r['attack']} | {r['vulnerable']} | {r['secure']} |" for r in summary))
        out = ROOT / "demo_attacks" / "results"; out.mkdir(exist_ok=True)
        (out / "latest.md").write_text("\n".join(report), encoding="utf-8")
        print(f"Report saved to {out / 'latest.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
