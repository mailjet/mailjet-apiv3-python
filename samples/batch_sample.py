"""Examples for Mailjet Batch Sending and BatchJob endpoints."""

from __future__ import annotations

import os
from typing import Any

from mailjet_rest import Client, Config, MockMailjetClient
from mailjet_rest.errors import DoesNotExistError, MailjetApiError


def _get_client(*, dry_run: bool = False) -> Client:
    """Create a Mailjet v3 Client lazily from environment credentials."""
    return Client(
        auth=(os.environ.get("MJ_APIKEY_PUBLIC", ""), os.environ.get("MJ_APIKEY_PRIVATE", "")),
        config=Config(user_agent="batch-sample/1.0", dry_run=dry_run),
    )


def send_batch_payload(client: Client | MockMailjetClient | None = None) -> Any:
    """POST https://api.mailjet.com/v3/batch."""
    data = {
        "Action": "send",
        "Requests": [
            {
                "FromEmail": "pilot@mailjet.com",
                "FromName": "Mailjet Pilot",
                "Subject": "Batch message 1",
                "Text-part": "Hello from Mailjet batch!",
                "Recipients": [{"Email": "passenger1@mailjet.com"}],
            }
        ],
    }
    return (client or _get_client()).batch.create(data=data)


def list_batch_jobs(limit: int = 5, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/batchjob."""
    return (client or _get_client()).batchjob.get(filters={"Limit": limit})


def get_batch_job(job_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/batchjob/{id}."""
    return (client or _get_client()).batchjob.get(id=job_id)


def get_batch_job_csv_error(job_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/DATA/batchjob/{id}/CSVError/text:csv."""
    return (client or _get_client()).batchjob_csverror.get(id=job_id)


if __name__ == "__main__":
    if not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE"):
        with MockMailjetClient() as mock_client:
            mock_client.set_route_response(
                "batchjob",
                method="GET",
                payload={"Count": 1, "Total": 1, "Data": [{"ID": 77}]},
            )
            jobs = list_batch_jobs(limit=1, client=mock_client)
            job_id = jobs.json()["Data"][0]["ID"]
            print(f"[offline mock] list_batch_jobs: {jobs.status_code}, job_id={job_id}")
            print(f"[offline mock] get_batch_job: {get_batch_job(job_id, client=mock_client).status_code}")
            print(f"[offline mock] send_batch_payload: {send_batch_payload(client=mock_client).status_code}")
    else:
        with _get_client() as mailjet30:
            jobs = list_batch_jobs(limit=1, client=mailjet30)
            print(f"list_batch_jobs: {jobs.status_code}")
            job_id = jobs.json()["Data"][0]["ID"] if jobs.status_code == 200 and jobs.json().get("Data") else 0

            if job_id:
                for func in (get_batch_job, get_batch_job_csv_error):
                    try:
                        res = func(job_id=job_id, client=mailjet30)
                        print(f"{func.__name__}: {res.status_code}")
                    except DoesNotExistError:
                        if func is get_batch_job_csv_error:
                            print("get_batch_job_csv_error: 404 (no CSV errors recorded for this job)")
                        else:
                            print(f"{func.__name__}: 404 (not found)")
                    except MailjetApiError as exc:
                        print(f"{func.__name__} failed: {exc}")
