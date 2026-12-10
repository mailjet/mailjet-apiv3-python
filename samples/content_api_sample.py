"""Examples for Mailjet Content API v1 (Bearer tokens, images, and templates)."""

from __future__ import annotations

import base64
import json
import os
import uuid
from typing import Any

from mailjet_rest import Client, Config, MockMailjetClient
from mailjet_rest.errors import MailjetApiError


def _get_auth_client() -> Client:
    """Create a v1 Basic-Auth client lazily for token generation."""
    return Client(
        auth=(os.environ.get("MJ_APIKEY_PUBLIC", ""), os.environ.get("MJ_APIKEY_PRIVATE", "")),
        config=Config(version="v1", user_agent="content-api-sample/1.0"),
    )


def _get_content_client(bearer_token: str | None = None) -> Client:
    """Create a v1 Content API client lazily from MJ_CONTENT_TOKEN or API key credentials."""
    token = bearer_token if bearer_token is not None else os.environ.get("MJ_CONTENT_TOKEN", "")
    if token:
        return Client(auth=token, config=Config(version="v1", user_agent="content-api-sample/1.0"))
    return _get_auth_client()


def generate_token(client: Client | MockMailjetClient | None = None) -> Any:
    """POST https://api.mailjet.com/v1/REST/tokens using a unique name to prevent 409 Conflict."""
    unique_name = f"Sample Access Token {uuid.uuid4().hex[:6]}"
    data = {
        "Name": unique_name,
        "Permissions": ["read_template", "create_template", "create_image"],
    }
    return (client or _get_auth_client()).tokens.create(data=data)


def upload_image(client: Client | MockMailjetClient | None = None) -> Any:
    """POST https://api.mailjet.com/v1/data/images via multipart/form-data."""
    b64_string = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
    image_bytes = base64.b64decode(b64_string)

    files_payload = {
        "Metadata": (None, json.dumps({"Name": "sample_logo.png", "Status": "open"}), "application/json"),
        "file": ("sample_logo.png", image_bytes, "image/png"),
    }

    return (client or _get_content_client()).data_images.create(
        headers={"Content-Type": None},
        files=files_payload,
    )


def list_v1_templates(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v1/REST/templates via `v1_templates` route."""
    return (client or _get_content_client()).v1_templates.get()


def publish_template_contents(template_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """POST https://api.mailjet.com/v1/REST/templates/{id}/contents/publish."""
    return (client or _get_content_client()).template_contents_publish.create(id=template_id)


def unlock_template_contents(template_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """POST https://api.mailjet.com/v1/REST/templates/{id}/contents/unlock."""
    return (client or _get_content_client()).template_contents_unlock.create(id=template_id)


def get_image_by_type(
    image_id: int,
    content_type: str = "image:png",
    client: Client | MockMailjetClient | None = None,
) -> Any:
    """GET https://api.mailjet.com/v1/data/images/{id}/{content_type}."""
    return (client or _get_content_client()).data_images_by_type.get(id=image_id, action_id=content_type)


if __name__ == "__main__":
    bearer_token = os.environ.get("MJ_CONTENT_TOKEN")
    if not bearer_token and (not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE")):
        with MockMailjetClient() as mock_client:
            mock_client.set_route_response(
                "data_images",
                method="POST",
                status_code=201,
                payload={"Count": 1, "Total": 1, "Data": [{"ID": 555}]},
            )
            print(f"[offline mock] generate_token: {generate_token(client=mock_client).status_code}")
            print(f"[offline mock] upload_image: {upload_image(client=mock_client).status_code}")
            print(f"[offline mock] list_v1_templates: {list_v1_templates(client=mock_client).status_code}")
        raise SystemExit(0)

    if not bearer_token:
        with _get_auth_client() as auth_client:
            token_resp = generate_token(client=auth_client)
            print(f"Status Code: {token_resp.status_code}")
            bearer_token = token_resp.json()["Data"][0]["AccessToken"]
            print("\nSuccessfully generated bearer token.")

    with _get_content_client(bearer_token=bearer_token) as content_client:
        try:
            result = upload_image(client=content_client)
            print(f"Status Code: {result.status_code}")
            try:
                print(json.dumps(result.json(), indent=4))
            except ValueError:
                print(result.text)
        except MailjetApiError as exc:
            print(f"Error during image upload: {exc}")
