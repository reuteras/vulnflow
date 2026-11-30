"""Outside text (CVE titles, KEV names, feed items) on its way into chat and mail.

The text stays readable; only what a chat or the mail renderer would act on is broken up
with a zero-width space: mentions (`@channel`, `@all`, `@someone`, Slack's `<!here>`) and
Markdown links and images (`[text](url)`, `![x](url)`), which would otherwise notify a
whole channel or show a link whose text isn't where it goes. Our own mentions
(`chat_mention`) and links are added around it, never passed through it.
"""

from __future__ import annotations

ZWSP = "\u200b"


def plain(s: object) -> str:
    """One line of outside text, safe to put into a chat message or a report."""
    t = " ".join(str(s or "").split())  # no line breaks: no fake lines
    return t.replace("@", "@" + ZWSP).replace("<", "<" + ZWSP).replace("](", "]" + ZWSP + "(")
