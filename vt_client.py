"""vt_client talks to VirusTotal API v3 (Owner: Taimi)

Functions:
get_report()
request_scan()
"""

import base64
import time

import requests

API_BASE = "https://www.virustotal.com/api/v3"
REQUEST_TIMEOUT = 15
POLL_INTERVAL = 15
SCAN_TIMEOUT = 120


class VTError(Exception):
    """Any problem with the VirusTotal API."""


class VTConnectionError(VTError):
    """No internet connection or VirusTotal not reachable."""


class VTAuthError(VTError):
    """HTTP 401: API key missing or invalid."""


class VTQuotaError(VTError):
    """HTTP 429: request limit or daily quota used up."""


def _url_id(url):

    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _headers(api_key):
    return {"accept": "application/json", "x-apikey": api_key}


def _send(method, endpoint, api_key, **kwargs):

    try:
        return requests.request(
            method,
            f"{API_BASE}{endpoint}",
            headers=_headers(api_key),
            timeout=REQUEST_TIMEOUT,
            **kwargs,
        )
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise VTConnectionError("No connection to VirusTotal.") from exc
    except requests.RequestException as exc:
        raise VTError("Request to VirusTotal failed.") from exc


def _check_status(response):

    code = response.status_code
    if code == 401:
        raise VTAuthError("Invalid VirusTotal API key.")
    if code == 429:
        raise VTQuotaError("VirusTotal quota used up.")
    if code >= 400:
        raise VTError(f"VirusTotal returned an error (HTTP {code}).")


def _json(response):
    try:
        return response.json()
    except ValueError as exc:
        raise VTError("VirusTotal sent an unreadable reply.") from exc


def get_report(url, api_key):

    response = _send("GET", f"/urls/{_url_id(url)}", api_key)
    if response.status_code == 404:
        return None
    _check_status(response)
    return _json(response)


def request_scan(url, api_key):

    response = _send("POST", "/urls", api_key, data={"url": url})
    _check_status(response)
    try:
        analysis_id = _json(response)["data"]["id"]
    except (KeyError, TypeError) as exc:
        raise VTError("VirusTotal sent an unexpected reply.") from exc

    deadline = time.monotonic() + SCAN_TIMEOUT
    while True:

        if time.monotonic() + POLL_INTERVAL > deadline:
            raise TimeoutError("The scan took too long.")
        time.sleep(POLL_INTERVAL)

        poll = _send("GET", f"/analyses/{analysis_id}", api_key)
        _check_status(poll)
        reply = _json(poll)
        status = reply.get("data", {}).get("attributes", {}).get("status")
        if status == "completed":
            return reply
