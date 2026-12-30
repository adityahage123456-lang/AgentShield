from __future__ import annotations

import json
import os
from typing import Callable


CLIENT_ID_ENV = "AGENTSHIELD_GMAIL_CLIENT_ID"
CLIENT_SECRET_ENV = "AGENTSHIELD_GMAIL_CLIENT_SECRET"
GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
_KEYRING_SERVICE = "AgentShield-Gmail"
_KEYRING_ACCOUNT = "oauth-token"


class GmailConfigurationError(Exception):
    pass


class GmailCredentialStorageError(Exception):
    pass


class _KeyringTokenStore:
    def get(self) -> str | None:
        import keyring

        return keyring.get_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT)

    def set(self, value: str) -> None:
        import keyring

        keyring.set_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT, value)

    def delete(self) -> None:
        import keyring

        try:
            keyring.delete_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT)
        except keyring.errors.PasswordDeleteError:
            return


class GmailOAuthManager:
    def __init__(
        self,
        token_store=None,
        environ=None,
        flow_factory: Callable | None = None,
        service_builder: Callable | None = None,
    ) -> None:
        self.token_store = token_store or _KeyringTokenStore()
        self.environ = environ if environ is not None else os.environ
        self.flow_factory = flow_factory
        self.service_builder = service_builder

    def _client_config(self) -> dict:
        client_id = self.environ.get(CLIENT_ID_ENV)
        client_secret = self.environ.get(CLIENT_SECRET_ENV)
        if not client_id or not client_secret:
            raise GmailConfigurationError(
                f"Set {CLIENT_ID_ENV} and {CLIENT_SECRET_ENV} in the local development environment."
            )
        return {
            "installed": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": ["http://localhost"],
            }
        }

    def _flow(self, config: dict):
        if self.flow_factory:
            return self.flow_factory(config, [GMAIL_READONLY_SCOPE])
        from google_auth_oauthlib.flow import InstalledAppFlow

        return InstalledAppFlow.from_client_config(config, [GMAIL_READONLY_SCOPE])

    def _service(self, credentials):
        if self.service_builder:
            return self.service_builder("gmail", "v1", credentials=credentials, cache_discovery=False)
        from googleapiclient.discovery import build

        return build("gmail", "v1", credentials=credentials, cache_discovery=False)

    def connect(self):
        config = self._client_config()
        try:
            token = self.token_store.get()
        except Exception as error:
            raise GmailCredentialStorageError(f"Could not read the local OAuth token: {error}") from error

        credentials = None
        if token:
            try:
                from google.oauth2.credentials import Credentials

                credentials = Credentials.from_authorized_user_info(json.loads(token), [GMAIL_READONLY_SCOPE])
            except (TypeError, ValueError, json.JSONDecodeError):
                credentials = None

        if credentials and credentials.valid and credentials.has_scopes([GMAIL_READONLY_SCOPE]):
            return self._service(credentials)
        if credentials and credentials.expired and credentials.refresh_token:
            from google.auth.transport.requests import Request

            credentials.refresh(Request())
        else:
            flow = self._flow(config)
            credentials = flow.run_local_server(
                port=0,
                access_type="offline",
                prompt="consent",
            )
        if not credentials.has_scopes([GMAIL_READONLY_SCOPE]):
            raise GmailConfigurationError("Google OAuth did not grant the required Gmail read-only scope.")
        try:
            self.token_store.set(credentials.to_json())
        except Exception as error:
            raise GmailCredentialStorageError(f"Could not store the OAuth token locally: {error}") from error
        return self._service(credentials)

    def disconnect(self) -> None:
        try:
            self.token_store.delete()
        except Exception as error:
            raise GmailCredentialStorageError(f"Could not remove the local OAuth token: {error}") from error
