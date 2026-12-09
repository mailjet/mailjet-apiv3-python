"""Examples for Mailjet Inbound Parse API route configuration."""

from __future__ import annotations

import json
import os
from typing import Any

from mailjet_rest import Client, Config, MockMailjetClient


def _get_client(*, dry_run: bool = False) -> Client:
    """Create a Mailjet v3 Client lazily from environment credentials."""
    return Client(
        auth=(os.environ.get("MJ_APIKEY_PUBLIC", ""), os.environ.get("MJ_APIKEY_PRIVATE", "")),
        config=Config(user_agent="parse-api-sample/1.0", dry_run=dry_run),
    )


def basic_setup(client: Client | MockMailjetClient | None = None) -> Any:
    """POST / PUT https://api.mailjet.com/v3/REST/parseroute."""
    active_client = client or _get_client()
    data = {"Url": "https://www.mydomain.com/mj_parse.php"}

    get_resp = active_client.parseroute.get()
    if get_resp.status_code == 200 and get_resp.json().get("Data"):
        route_id = get_resp.json()["Data"][0]["ID"]
        return active_client.parseroute.update(id=route_id, data=data)

    return active_client.parseroute.create(data=data)


if __name__ == "__main__":
    if not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE"):
        with MockMailjetClient() as mock_client:
            mock_client.set_route_response(
                "parseroute",
                method="POST",
                status_code=201,
                payload={"Count": 1, "Total": 1, "Data": [{"ID": 10, "Url": "https://www.mydomain.com/mj_parse.php"}]},
            )
            result = basic_setup(client=mock_client)
            print(f"[offline mock] parseroute status: {result.status_code}")
        raise SystemExit(0)

    with _get_client() as mailjet30:
        result = basic_setup(client=mailjet30)
        print(f"Status Code: {result.status_code}")
        try:
            print(json.dumps(result.json(), indent=4))
        except ValueError:
            print(result.text)
