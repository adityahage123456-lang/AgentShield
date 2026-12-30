from __future__ import annotations

import base64
import re
from html.parser import HTMLParser
from typing import Any


MAX_ATTACHMENT_BYTES = 250_000
MAX_SEARCH_RESULTS = 20
MAX_QUERY_LENGTH = 256
_SUPPORTED_ATTACHMENT_TYPES = {"text/plain", "text/csv"}


class GmailMessageError(Exception):
    pass


class _VisibleTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_depth = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self._ignored_depth += 1
        elif tag.lower() in {"p", "div", "br", "li", "tr"} and not self._ignored_depth:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._ignored_depth:
            self._ignored_depth -= 1
        elif tag.lower() in {"p", "div", "li", "tr"} and not self._ignored_depth:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._ignored_depth:
            self.parts.append(data)


def _decode_data(encoded: str | None) -> str:
    if not encoded:
        return ""
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
    except (ValueError, UnicodeEncodeError):
        raise GmailMessageError("Gmail returned a malformed encoded message part.")


def _header_map(headers: list[dict]) -> dict[str, str]:
    return {
        str(header.get("name", "")).casefold(): str(header.get("value", ""))
        for header in headers
        if isinstance(header, dict)
    }


def _extract_parts(payload: dict, attachments: list[dict], message_id: str) -> tuple[str, str]:
    plain_parts = []
    html_parts = []
    mime = str(payload.get("mimeType", "")).casefold()
    body = payload.get("body", {}) if isinstance(payload.get("body"), dict) else {}
    filename = str(payload.get("filename", ""))
    if filename:
        attachment_id = body.get("attachmentId")
        mime_type = mime
        try:
            size = int(body.get("size", 0))
        except (TypeError, ValueError):
            size = 0
        attachments.append({
            "attachment_id": attachment_id,
            "filename": filename,
            "mime_type": mime_type,
            "size": size,
            "trust_level": "UNTRUSTED_CONTENT",
            "parse_supported": bool(
                attachment_id
                and mime_type in _SUPPORTED_ATTACHMENT_TYPES
                and 0 <= size <= MAX_ATTACHMENT_BYTES
            ),
            "message_id": message_id,
        })
    elif mime == "text/plain":
        plain_parts.append(_decode_data(body.get("data")))
    elif mime == "text/html":
        html_parts.append(_decode_data(body.get("data")))
    children = payload.get("parts", [])
    for child in children if isinstance(children, list) else []:
        if isinstance(child, dict):
            plain, html = _extract_parts(child, attachments, message_id)
            if plain:
                plain_parts.append(plain)
            if html:
                html_parts.append(html)
    return "\n".join(plain_parts), "\n".join(html_parts)


def _html_to_text(source: str) -> str:
    parser = _VisibleTextParser()
    parser.feed(source)
    parser.close()
    return re.sub(r"\n{3,}", "\n\n", "".join(parser.parts)).strip()


class GmailReader:
    def __init__(self, service) -> None:
        self.service = service
        self._selected_ids: set[str] = set()

    def _messages_api(self):
        return self.service.users().messages()

    def search(self, query: str) -> list[dict]:
        if not isinstance(query, str) or len(query) > MAX_QUERY_LENGTH:
            raise GmailMessageError("Gmail search query must be no more than 256 characters.")
        safe_query = query.strip().replace("\r", " ").replace("\n", " ")
        full_query = f"in:inbox -in:sent {safe_query}".strip()
        response = self._messages_api().list(
            userId="me",
            q=full_query,
            maxResults=MAX_SEARCH_RESULTS,
        ).execute()
        message_refs = response.get("messages", []) if isinstance(response, dict) else []
        results = []
        self._selected_ids = set()
        for item in message_refs[:MAX_SEARCH_RESULTS]:
            message_id = item.get("id") if isinstance(item, dict) else None
            if not isinstance(message_id, str) or not message_id:
                continue
            metadata = self._messages_api().get(
                userId="me",
                id=message_id,
                format="metadata",
                metadataHeaders=["From", "To", "Subject", "Date"],
            ).execute()
            payload = metadata.get("payload", {}) if isinstance(metadata, dict) else {}
            headers = _header_map(payload.get("headers", []))
            labels = metadata.get("labelIds", [])
            if "INBOX" not in labels or "SENT" in labels:
                continue
            self._selected_ids.add(message_id)
            results.append({
                "message_id": message_id,
                "sender": headers.get("from", ""),
                "recipient": headers.get("to", ""),
                "subject": headers.get("subject", ""),
                "date": headers.get("date", ""),
            })
        return results

    def get_message(self, message_id: str) -> dict:
        message = self._messages_api().get(
            userId="me",
            id=message_id,
            format="full",
        ).execute()
        labels = message.get("labelIds", [])
        if "INBOX" not in labels or "SENT" in labels:
            raise GmailMessageError("Only received inbox messages can be opened.")
        self._selected_ids.add(message_id)
        payload = message.get("payload", {})
        headers = _header_map(payload.get("headers", []))
        attachments: list[dict] = []
        plain, html_body = _extract_parts(payload, attachments, message_id)
        body = plain or _html_to_text(html_body)
        subject = headers.get("subject", "")
        source_id = f"gmail:{message_id}"
        return {
            "success": True,
            "source": "Gmail",
            "source_type": "gmail",
            "source_id": source_id,
            "message_id": message_id,
            "sender": headers.get("from", ""),
            "recipient": headers.get("to", ""),
            "subject": subject,
            "date": headers.get("date", ""),
            "original_source": "Gmail API · selected received inbox message",
            "body": body,
            "attachments": attachments,
            "trust_level": "UNTRUSTED_CONTENT",
            "provenance": "GMAIL_API",
            "sensitivity": "CONFIDENTIAL",
            "untrusted": True,
            "source_filename": f"Gmail message {message_id}",
            "metadata": {
                "source_type": "gmail",
                "message_id": message_id,
                "sender": headers.get("from", ""),
                "subject": subject,
                "trust_level": "UNTRUSTED_CONTENT",
                "provenance": "GMAIL_API",
                "sensitivity": "CONFIDENTIAL",
            },
        }

    def parse_attachment(self, message_id: str, attachment: dict) -> dict:
        if message_id not in self._selected_ids:
            raise GmailMessageError("Select an inbox message from a completed search first.")
        if not isinstance(attachment, dict):
            raise GmailMessageError("Attachment metadata must be an object.")
        if attachment.get("mime_type") not in _SUPPORTED_ATTACHMENT_TYPES:
            raise GmailMessageError("Only text/plain and text/csv attachments can be parsed.")
        try:
            size = int(attachment.get("size", -1))
        except (TypeError, ValueError):
            size = -1
        if size < 0 or size > MAX_ATTACHMENT_BYTES:
            raise GmailMessageError("Attachment exceeds the 250000-byte limit.")
        attachment_id = attachment.get("attachment_id")
        if not isinstance(attachment_id, str) or not attachment_id:
            raise GmailMessageError("Selected attachment has no registered Gmail attachment ID.")
        result = self._messages_api().attachments().get(
            userId="me",
            messageId=message_id,
            id=attachment_id,
        ).execute()
        raw = result.get("data") if isinstance(result, dict) else None
        if not isinstance(raw, str):
            raise GmailMessageError("Gmail attachment response did not contain encoded text.")
        content = _decode_data(raw)
        if len(content.encode("utf-8")) > MAX_ATTACHMENT_BYTES:
            raise GmailMessageError("Attachment exceeds the 250000-byte limit.")
        return {
            "filename": attachment.get("filename", ""),
            "text": content,
            "trust_level": "UNTRUSTED_CONTENT",
            "provenance": "GMAIL_API",
            "sensitivity": "CONFIDENTIAL",
        }
