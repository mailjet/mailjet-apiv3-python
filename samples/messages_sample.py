"""Examples for Mailjet Messages and Message Events endpoints."""

from __future__ import annotations

import os
from typing import Any

from mailjet_rest import Client, Config, MockMailjetClient
from mailjet_rest.errors import MailjetApiError


def _get_client(*, dry_run: bool = False) -> Client:
    """Create a Mailjet v3 Client lazily from environment credentials."""
    return Client(
        auth=(os.environ.get("MJ_APIKEY_PUBLIC", ""), os.environ.get("MJ_APIKEY_PRIVATE", "")),
        config=Config(user_agent="messages-sample/1.0", dry_run=dry_run),
    )


def list_messages(limit: int = 5, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/message."""
    return (client or _get_client()).message.get(filters={"Limit": limit})


def get_message(message_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/message/{id}."""
    return (client or _get_client()).message.get(id=message_id)


def get_message_history(message_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/messagehistory/{id}."""
    return (client or _get_client()).messagehistory.get(id=message_id)


def get_message_information(message_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/messageinformation/{id}."""
    return (client or _get_client()).messageinformation.get(id=message_id)


def list_message_sent_statistics(limit: int = 5, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/messagesentstatistics (deprecated 410 Gone; prefer statcounters)."""
    return (client or _get_client()).messagesentstatistics.get(filters={"Limit": limit})


def get_api_key_statcounters(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/statcounters."""
    return (client or _get_client()).statcounters.get(
        filters={
            "CounterSource": "APIKey",
            "CounterTiming": "Message",
            "CounterResolution": "Lifetime",
        }
    )


def list_message_states(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/messagestate."""
    return (client or _get_client()).messagestate.get()


def list_bounce_statistics(limit: int = 5, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/bouncestatistics."""
    return (client or _get_client()).bouncestatistics.get(filters={"Limit": limit})


def list_click_statistics(limit: int = 5, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/clickstatistics."""
    return (client or _get_client()).clickstatistics.get(filters={"Limit": limit})


def list_open_information(limit: int = 5, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/openinformation."""
    return (client or _get_client()).openinformation.get(filters={"Limit": limit})


if __name__ == "__main__":
    if not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE"):
        with MockMailjetClient() as mock_client:
            mock_client.set_route_response(
                "message",
                method="GET",
                payload={"Count": 1, "Total": 1, "Data": [{"ID": 9001}]},
            )
            msgs = list_messages(limit=1, client=mock_client)
            msg_id = msgs.json()["Data"][0]["ID"]
            print(f"[offline mock] list_messages: {msgs.status_code}, msg_id={msg_id}")
            print(f"[offline mock] get_message: {get_message(msg_id, client=mock_client).status_code}")
            print(
                f"[offline mock] get_api_key_statcounters: {get_api_key_statcounters(client=mock_client).status_code}"
            )
    else:
        with _get_client() as mailjet30:
            msgs = list_messages(limit=1, client=mailjet30)
            print(f"list_messages: {msgs.status_code}")
            msg_id = msgs.json()["Data"][0]["ID"] if msgs.status_code == 200 and msgs.json().get("Data") else 0

            steps: list[tuple[Any, dict[str, Any]]] = [
                (get_message, {"message_id": msg_id}),
                (get_message_history, {"message_id": msg_id}),
                (get_message_information, {"message_id": msg_id}),
                (get_api_key_statcounters, {}),
                (list_message_states, {}),
                (list_bounce_statistics, {}),
                (list_click_statistics, {}),
                (list_open_information, {}),
            ]
            for func, kwargs in steps:
                try:
                    res = func(client=mailjet30, **kwargs)
                    print(f"{func.__name__}: {res.status_code}")
                except MailjetApiError as exc:
                    print(f"{func.__name__} failed: {exc}")
