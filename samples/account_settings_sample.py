"""Examples for Mailjet Account Settings, Profile, User, and API Key endpoints."""

from __future__ import annotations

import os
from typing import Any

from mailjet_rest import Client, Config, MockMailjetClient
from mailjet_rest.errors import MailjetApiError


def _get_client(*, dry_run: bool = False) -> Client:
    """Create a Mailjet v3 Client lazily from environment credentials."""
    config = Config(user_agent="account-settings-sample/1.0", dry_run=dry_run)
    return Client(
        auth=(os.environ.get("MJ_APIKEY_PUBLIC", ""), os.environ.get("MJ_APIKEY_PRIVATE", "")),
        config=config,
    )


def list_api_keys(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/apikey."""
    return (client or _get_client()).apikey.get()


def list_api_key_access(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/apikeyaccess."""
    return (client or _get_client()).apikeyaccess.get()


def get_my_profile(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/myprofile."""
    return (client or _get_client()).myprofile.get()


def update_my_profile(company_name: str, client: Client | MockMailjetClient | None = None) -> Any:
    """PUT https://api.mailjet.com/v3/REST/myprofile."""
    return (client or _get_client()).myprofile.update(data={"CompanyName": company_name})


def get_user(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/user."""
    return (client or _get_client()).user.get()


if __name__ == "__main__":
    if not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE"):
        with MockMailjetClient() as mock_client:
            mock_client.set_route_response(
                "myprofile",
                payload={"Count": 1, "Total": 1, "Data": [{"CompanyName": "Example Corp"}]},
            )
            for func in (list_api_keys, list_api_key_access, get_my_profile, get_user):
                res = func(client=mock_client)
                print(f"[offline mock] {func.__name__}: {res.status_code}")
            print(f"[offline mock] recorded calls: {len(mock_client.sent_requests)}")
    else:
        with _get_client() as mailjet30:
            for func in (list_api_keys, list_api_key_access, get_my_profile, get_user):
                try:
                    res = func(client=mailjet30)
                    print(f"{func.__name__}: {res.status_code}")
                except MailjetApiError as exc:
                    print(f"{func.__name__} failed: {exc}")
