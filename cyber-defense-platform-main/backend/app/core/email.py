# app/core/email.py
# Sends transactional emails via the Resend API.
# Docs: https://resend.com/docs/api-reference/emails/send-email
#how hard is it to type u r email but you get a pass if your email is from a mnc that shit is bad 

import httpx
import logging
from app.core.config import settings

logger = logging.getLogger(__name__)

RESEND_SEND_URL = "https://api.resend.com/emails"


async def send_password_reset_email(to_email: str, reset_token: str) -> None:
    """
    Sends a password-reset email containing a link with the reset token.
    The link points to FRONTEND_URL/reset-password?token=<token>
    """
    reset_link = f"{settings.FRONTEND_URL}/reset-password?token={reset_token}"

    html_body = f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
    </head>
    <body style="margin:0;padding:0;background:#080c14;font-family:'Courier New',monospace;">
      <table width="100%" cellpadding="0" cellspacing="0" style="background:#080c14;padding:40px 0;">
        <tr>
          <td align="center">
            <table width="520" cellpadding="0" cellspacing="0" style="background:#0e1220;border:1px solid #1e2a42;border-radius:2px;overflow:hidden;">

              <!-- Header -->
              <tr>
                <td style="padding:28px 32px 20px;border-bottom:1px solid #1e2a42;">
                  <p style="margin:0 0 6px;font-size:10px;letter-spacing:0.2em;text-transform:uppercase;color:#00d4e8;opacity:0.7;">
                    farhaankhan.dev
                  </p>
                  <h1 style="margin:0;font-size:22px;font-weight:700;color:#e8eaf0;letter-spacing:-0.01em;">
                    Password Reset Request
                  </h1>
                </td>
              </tr>

              <!-- Body -->
              <tr>
                <td style="padding:28px 32px;">
                  <p style="margin:0 0 16px;font-size:13px;color:#8892a4;line-height:1.6;">
                    A password reset was requested for your operator account on the
                    <strong style="color:#e8eaf0;">Autonomous AI Cyber Defense Platform</strong>.
                  </p>
                  <p style="margin:0 0 24px;font-size:13px;color:#8892a4;line-height:1.6;">
                    Click the button below to set a new password. This link expires in
                    <strong style="color:#e8eaf0;">30 minutes</strong>.
                  </p>

                  <!-- CTA button -->
                  <table cellpadding="0" cellspacing="0" style="margin:0 0 24px;">
                    <tr>
                      <td style="background:#00d4e8;border-radius:2px;">
                        <a href="{reset_link}"
                           style="display:inline-block;padding:14px 28px;font-family:'Courier New',monospace;
                                  font-size:11px;font-weight:700;letter-spacing:0.15em;text-transform:uppercase;
                                  color:#080c14;text-decoration:none;">
                          Reset Password →
                        </a>
                      </td>
                    </tr>
                  </table>

                  <p style="margin:0 0 8px;font-size:11px;color:#4a5a7a;">
                    Or copy this link into your browser:
                  </p>
                  <p style="margin:0 0 24px;font-size:11px;color:#00d4e8;word-break:break-all;">
                    {reset_link}
                  </p>

                  <p style="margin:0;font-size:12px;color:#4a5a7a;line-height:1.5;
                             padding-top:20px;border-top:1px solid #1e2a42;">
                    If you didn't request this, you can safely ignore this email.
                    Your password will not be changed.
                  </p>
                </td>
              </tr>

              <!-- Footer -->
              <tr>
                <td style="padding:16px 32px;border-top:1px solid #1e2a42;">
                  <p style="margin:0;font-size:10px;letter-spacing:0.1em;text-transform:uppercase;color:#4a5a7a;">
                    Cyber Defense Platform · farhaankhan.dev
                  </p>
                </td>
              </tr>

            </table>
          </td>
        </tr>
      </table>
    </body>
    </html>
    """

    text_body = (
        f"Password Reset — Cyber Defense Platform\n\n"
        f"Click the link below to reset your password (expires in 30 minutes):\n\n"
        f"{reset_link}\n\n"
        f"If you didn't request this, ignore this email."
    )

    if not settings.RESEND_API_KEY:
        logger.warning(
            "RESEND_API_KEY not set — skipping email send. Reset link: %s", reset_link
        )
        return

    payload = {
        "from": settings.SMTP_FROM,
        "to": [to_email],
        "subject": "Reset your Cyber Defense Platform password",
        "html": html_body,
        "text": text_body,
    }

    async with httpx.AsyncClient() as client:
        response = await client.post(
            RESEND_SEND_URL,
            headers={
                "Authorization": f"Bearer {settings.RESEND_API_KEY}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=10.0,
        )

    if response.status_code not in (200, 201):
        logger.error(
            "Resend API error %s: %s", response.status_code, response.text
        )
        raise RuntimeError(f"Failed to send reset email (Resend {response.status_code})")

    logger.info("Password reset email sent to %s via Resend", to_email)