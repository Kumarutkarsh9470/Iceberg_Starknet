# TUNABLE PARAMETERS
GMAIL_SCOPES = ("https://www.googleapis.com/auth/gmail.readonly",)

"""Gmail integration package for read-only email queries and safe extraction."""

from .client import GmailClient, GmailOAuthManager, MockGmailClient, get_gmail_client
from .parser import (
    EmailMessage,
    checksum_address,
    extract_candidate_addresses,
    is_valid_address,
    parse_email_message,
    strip_html,
)

__all__ = [
    "EmailMessage",
    "GMAIL_SCOPES",
    "GmailClient",
    "GmailOAuthManager",
    "MockGmailClient",
    "checksum_address",
    "extract_candidate_addresses",
    "get_gmail_client",
    "is_valid_address",
    "parse_email_message",
    "strip_html",
]
