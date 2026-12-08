"""
Generic outbound email with attachments.

Primary transport is Microsoft Graph (same app registration the advisory
emails use: SMTP_TENANT_ID / SMTP_CLIENT_ID / SMTP_CLIENT_SECRET, sending as
SMTP_USER). If Graph is not configured but SMTP_USER/SMTP_PASS are, plain
SMTP with STARTTLS is used instead.
"""
from __future__ import annotations

import base64
import json
import logging
import smtplib
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Iterable, List, Optional

from core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class Attachment:
    filename: str
    content: bytes
    content_type: str = "application/octet-stream"


class EmailNotConfigured(RuntimeError):
    pass


def graph_configured() -> bool:
    return bool(settings.SMTP_USER and settings.SMTP_CLIENT_ID and settings.SMTP_CLIENT_SECRET)


def smtp_configured() -> bool:
    return bool(settings.SMTP_HOST and settings.SMTP_USER and settings.SMTP_PASS)


def email_configured() -> bool:
    return graph_configured() or smtp_configured()


def _clean(addrs: Optional[Iterable[str]]) -> List[str]:
    return [a.strip() for a in (addrs or []) if a and a.strip()]


def send_email(
    to: Iterable[str],
    subject: str,
    html: str,
    attachments: Optional[List[Attachment]] = None,
    cc: Optional[Iterable[str]] = None,
) -> str:
    """Send an HTML email. Returns the transport used. Raises on failure."""
    to_list, cc_list = _clean(to), _clean(cc)
    if not to_list:
        raise ValueError("No recipients")
    attachments = attachments or []

    from core.mail_guard import redirect_targets
    targets = redirect_targets()
    if targets:  # testing safety switch: never reach real recipients
        logger.warning("[EMAIL REDIRECT] %s -> %s : %s", to_list + cc_list, targets, subject[:200])
        subject = f"[REDIRECTED from {', '.join(to_list + cc_list)}] {subject}"
        to_list, cc_list = targets, []

    if graph_configured():
        _send_graph(to_list, cc_list, subject, html, attachments)
        return "graph"
    if smtp_configured():
        _send_smtp(to_list, cc_list, subject, html, attachments)
        return "smtp"
    raise EmailNotConfigured(
        "Email is not configured: set SMTP_TENANT_ID/SMTP_CLIENT_ID/SMTP_CLIENT_SECRET/SMTP_USER "
        "(Microsoft Graph) or SMTP_HOST/SMTP_USER/SMTP_PASS."
    )


def _send_graph(to_list, cc_list, subject, html, attachments: List[Attachment]) -> None:
    import msal

    app = msal.ConfidentialClientApplication(
        settings.SMTP_CLIENT_ID,
        authority=f"https://login.microsoftonline.com/{settings.SMTP_TENANT_ID}",
        client_credential=settings.SMTP_CLIENT_SECRET,
    )
    token = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    if "access_token" not in token:
        raise RuntimeError(f"OAuth2 token error: {token.get('error_description', token)}")

    message = {
        "subject": subject,
        "body": {"contentType": "HTML", "content": html},
        "toRecipients": [{"emailAddress": {"address": a}} for a in to_list],
        "ccRecipients": [{"emailAddress": {"address": a}} for a in cc_list],
    }
    if attachments:
        message["attachments"] = [
            {
                "@odata.type": "#microsoft.graph.fileAttachment",
                "name": a.filename,
                "contentType": a.content_type,
                "contentBytes": base64.b64encode(a.content).decode("ascii"),
            }
            for a in attachments
        ]

    req = urllib.request.Request(
        f"https://graph.microsoft.com/v1.0/users/{settings.SMTP_USER}/sendMail",
        data=json.dumps({"message": message}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token['access_token']}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Graph API error {e.code}: {e.read().decode(errors='replace')[:500]}")


def _send_smtp(to_list, cc_list, subject, html, attachments: List[Attachment]) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.EMAIL_FROM or settings.SMTP_USER
    msg["To"] = ", ".join(to_list)
    if cc_list:
        msg["Cc"] = ", ".join(cc_list)
    msg.set_content("This message requires an HTML-capable email client.")
    msg.add_alternative(html, subtype="html")
    for a in attachments:
        maintype, _, subtype = a.content_type.partition("/")
        msg.add_attachment(a.content, maintype=maintype or "application",
                           subtype=subtype or "octet-stream", filename=a.filename)
    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=60) as s:
        s.starttls()
        s.login(settings.SMTP_USER, settings.SMTP_PASS)
        s.send_message(msg)
