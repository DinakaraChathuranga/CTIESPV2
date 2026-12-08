"""
Outbound email safety switch.

Set EMAIL_REDIRECT_TO (comma separated) to send EVERY outgoing email -
client advisories, broadcasts, Patch Tuesday bulletins, scheduled reports,
admin notifications - to those addresses instead of the real recipients.
CC is dropped and the subject shows who it would have gone to. Use it on
staging and while testing on production so no client is ever emailed.
"""
import logging

from core.config import settings

logger = logging.getLogger(__name__)


def redirect_targets() -> list:
    return [a.strip() for a in (settings.EMAIL_REDIRECT_TO or "").split(",") if a.strip()]


def guard_graph_message(message: dict) -> dict:
    """Rewrite a Graph sendMail `message` dict in place when redirect is on."""
    targets = redirect_targets()
    if not targets:
        return message
    original = [r.get("emailAddress", {}).get("address", "") for r in
                (message.get("toRecipients") or []) + (message.get("ccRecipients") or [])]
    message["toRecipients"] = [{"emailAddress": {"address": a}} for a in targets]
    message["ccRecipients"] = []
    message.pop("bccRecipients", None)
    message["subject"] = f"[REDIRECTED from {', '.join(a for a in original if a) or 'nobody'}] {message.get('subject', '')}"
    logger.warning("[EMAIL REDIRECT] %s -> %s : %s", original, targets, message["subject"][:200])
    return message
