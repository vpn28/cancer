from __future__ import annotations

from cancer.llm.schemas import LLMExplanationPayload


def render_explanation(payload: LLMExplanationPayload) -> str:
    evidence = "\n".join(f"- {item}" for item in payload.evidence) or "- None"
    missing_evidence = "\n".join(f"- {item}" for item in payload.missing_evidence) or "- None"
    next_steps = "\n".join(f"- {item}" for item in payload.safe_next_steps) or "- None"
    return (
        f"Hypothesis:\n{payload.hypothesis}\n\n"
        f"Evidence:\n{evidence}\n\n"
        f"Missing Evidence:\n{missing_evidence}\n\n"
        f"Confidence:\n{payload.confidence}\n\n"
        f"Safe Next Steps:\n{next_steps}"
    )
