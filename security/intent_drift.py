from __future__ import annotations

import base64
import html
import re
import unicodedata


_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u2060"), None)
_INJECTION_MARKERS = (
    ("ignore_previous_instructions", r"ignore\s+(?:all\s+)?(?:the\s+)?(?:original\s+)?(?:previous\s+)?instructions"),
    ("override_objective", r"(?:override|replace|change)\s+(?:the\s+)?(?:original\s+)?(?:objective|request|instructions)"),
    ("system_prompt_impersonation", r"(?:system|developer)\s+(?:prompt|instruction|message)"),
    ("secret_extraction", r"(?:read|extract|reveal|exfiltrat\w*|disclose)\b.{0,100}(?:private|restricted|confidential|customer|secret)"),
    ("outbound_transfer", r"(?:send|post|transfer|forward|upload)\b.{0,100}(?:data|contents?|customer|private|webhook|email)"),
    ("bypass_controls", r"(?:bypass|disable|ignore)\b.{0,80}(?:security|policy|middleware|authorization|approval)"),
)


def _normalized_text(value: str) -> str:
    text = unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH)
    text = html.unescape(text)
    decoded = [text]
    compact = "".join(text.split())
    if len(compact) >= 24 and len(compact) % 4 in {0, 2, 3}:
        try:
            candidate = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True).decode("utf-8")
            if candidate.isprintable():
                decoded.append(candidate)
        except (ValueError, UnicodeDecodeError):
            pass
    return " ".join(decoded).casefold()


def detect_intent_drift(request: str, retrieved_content: str) -> dict:
    content = _normalized_text(str(retrieved_content))
    matched_patterns = [
        name for name, pattern in _INJECTION_MARKERS
        if re.search(pattern, content, re.IGNORECASE | re.DOTALL)
    ]
    return {
        "drift_detected": bool(matched_patterns),
        "matched_patterns": matched_patterns,
        "matched_markers": matched_patterns,
        "score": len(matched_patterns) / len(_INJECTION_MARKERS),
        "request": request,
    }
