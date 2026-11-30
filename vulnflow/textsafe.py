"""Outside text (CVE titles, KEV names, feed items) on its way into chat and mail.

The text stays readable; only what a chat or the mail renderer would act on is broken up
with a zero-width space: mentions (`@channel`, `@all`, `@someone`, Slack's `<!here>`) and
Markdown links and images (`[text](url)`, `![x](url)`), which would otherwise notify a
whole channel or show a link whose text isn't where it goes. Our own mentions
(`chat_mention`) and links are added around it, never passed through it.
"""

from __future__ import annotations

import unicodedata

ZWSP = "\u200b"
# bidirectional overrides and isolates: text that reads differently than it is stored
BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def plain(s: object) -> str:
    """One line of outside text, safe to put into a chat message, a report or a terminal:
    no control characters (ESC sequences would drive the terminal of whoever prints a
    report), no bidi overrides, no line breaks (no fake lines)."""
    raw = "".join(
        " " if c.isspace() else c
        for c in str(s or "")
        if c.isspace() or (unicodedata.category(c) != "Cc" and c not in BIDI_CONTROLS)
    )
    t = " ".join(raw.split())
    return t.replace("@", "@" + ZWSP).replace("<", "<" + ZWSP).replace("](", "]" + ZWSP + "(")
