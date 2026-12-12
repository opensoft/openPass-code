import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

BROKER_AUDIENCE = "urn:openpass:opensoft:pilot:github-actions"
SIGNER_AUDIENCE = "urn:openpass:opensoft:pilot:wallet-signer"
TOKEN = re.compile(r"[a-zA-Z0-9_-]+[.][a-zA-Z0-9_-]+[.][a-zA-Z0-9_-]+")
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def private_origin(name):
    origin = os.environ[name]
    url = urllib.parse.urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or not url.port
            or origin != f"https://{url.hostname}:{url.port}"
            or ipaddress.IPv4Address(url.hostname).packed[0] != 10):
        raise ValueError("Expected an exact private origin")
    return origin


def get_token(value):
    if not isinstance(value, str) or len(value) > 8192 or not TOKEN.fullmatch(value):
        raise ValueError("Unexpected token format")
    return value


def get_json(opener, url, token, body=None, proof=None):
    headers = {"Authorization": "Bearer " + token}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if proof is not None:
        headers["X-OpenPass-Wallet-Proof"] = proof
    try:
        with opener.open(urllib.request.Request(url, payload, headers), timeout=8) as response:
            data = response.read(16385)
            if response.status != 200 or len(data) > 16384:
                raise ValueError("Unexpected pilot response")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ValueError("Expected an object")
            return result
    except urllib.error.HTTPError as error:
        error.close()
        raise


def oidc(audience):
    url = urllib.parse.urlsplit(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"])
    if (url.scheme != "https" or not url.hostname or url.username or url.password or url.fragment
            or any(name == "audience" for name, _ in urllib.parse.parse_qsl(url.query))):
        raise ValueError("Unexpected Actions OIDC URL")
    query = url.query + ("&" if url.query else "") + urllib.parse.urlencode({"audience": audience})
    target = url._replace(query=query).geturl()
    with_token = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    response = get_json(urllib.request.build_opener(NoRedirect()), target, with_token)
    return get_token(response["value"])


def exercise(request_id):
    broker = private_origin("PILOT_BROKER_ORIGIN")
    signer = private_origin("PILOT_SIGNER_ORIGIN")
    if len({broker, signer}) != 2:
        raise ValueError("Expected separate broker and signer origins")
    item = os.environ["PILOT_ITEM_ID"]
    assignment = os.environ["PILOT_ASSIGNMENT_ID"]
    if not IDENTIFIER.fullmatch(item) or not IDENTIFIER.fullmatch(assignment):
        raise ValueError("Invalid pilot assignment")
    body = {
        "request_id": request_id,
        "item_id": item,
        "grant_id": assignment,
        "operation": "github-repository-metadata-read",
    }
    context = ssl.create_default_context(cafile="/etc/openpass-pilot/runner-ca.pem")
    opener = urllib.request.build_opener(
        NoRedirect(), urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    broker_token = oidc(BROKER_AUDIENCE)
    proof_body = get_json(opener, signer + "/v1/wallet/proofs", oidc(SIGNER_AUDIENCE), body)
    if set(proof_body) != {"proof"}:
        raise ValueError("Unexpected signer response")
    result = get_json(opener, broker + "/v1/agent/uses", broker_token, body, get_token(proof_body["proof"]))
    if result != {"request_id": request_id, "status": "ready"}:
        raise ValueError("Unexpected broker projection")


def main():
    request_id = str(uuid.uuid4())
    print(f"openPass pilot request {request_id}", flush=True)
    try:
        exercise(request_id)
    except Exception:
        print("Pilot request failed. Check the protected broker and service audit.", file=sys.stderr)
        return 1
    print("Approved Metadata read succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
