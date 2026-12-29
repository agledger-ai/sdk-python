"""Errors on the binary (SCITT, attestation) routes."""

import base64
import subprocess
import sys

import httpx
import pytest
import respx

from agledger import AgledgerClient
from agledger._errors import APIError, BadRequestError, NotFoundError
from agledger._problem_details import read_concise_problem_details

BASE = "https://agledger.example.com"
ENTRY = "00000000-0000-0000-0000-000000000000"
# The declared length of `detail` runs past the end of the body.
CBOR_PROBLEM = b"\xa2\x20\x69Not Found\x21\x78\x1ascitt entry x is not found!"
# The body the Server answers to one zero byte on POST /v1/scitt/entries.
SCITT_PROBLEM = base64.b64decode(
    "oyBrQmFkIFJlcXVlc3QheDlib2R5IGNvdWxkIG5vdCBiZSBkZWNvZGVkIGFzIGEgdGFnZ2VkIENPU0Vf"
    "U2lnbjEgZW52ZWxvcGUjeBwvcHJvYmxlbXMvc2NyYXBpLWJhZC1yZXF1ZXN0"
)


@respx.mock
def test_cbor_that_cannot_be_read_stays_on_raw_body_and_the_status_names_the_error():
    respx.get(f"{BASE}/v1/scitt/entries/{ENTRY}").mock(
        return_value=httpx.Response(
            404,
            content=CBOR_PROBLEM,
            headers={"content-type": "application/concise-problem-details+cbor"},
        )
    )
    with pytest.raises(NotFoundError) as excinfo:
        AgledgerClient(base_url=BASE, api_key="k").scitt.entries.get(ENTRY)
    assert excinfo.value.detail == "Not Found"
    assert excinfo.value.raw_body == CBOR_PROBLEM


@respx.mock
def test_a_json_problem_on_a_binary_route_maps_its_code_and_detail():
    respx.get(f"{BASE}/v1/scitt/entries/x").mock(
        return_value=httpx.Response(
            400,
            json={
                "error": "VALIDATION_ERROR",
                "detail": 'params/entryId must match format "uuid"',
            },
            headers={"content-type": "application/problem+json"},
        )
    )
    with pytest.raises(BadRequestError) as excinfo:
        AgledgerClient(base_url=BASE, api_key="k").scitt.entries.get("x")
    assert excinfo.value.code == "VALIDATION_ERROR"
    assert excinfo.value.detail == 'params/entryId must match format "uuid"'


@respx.mock
def test_a_text_error_page_is_still_the_message():
    respx.get(f"{BASE}/v1/records").mock(
        return_value=httpx.Response(
            502, text="upstream connect error", headers={"content-type": "text/plain"}
        )
    )
    with pytest.raises(Exception) as excinfo:
        AgledgerClient(base_url=BASE, api_key="k", max_retries=0).records.list()
    assert getattr(excinfo.value, "detail", None) == "upstream connect error"


@respx.mock
def test_a_proxy_html_page_on_a_json_route_stays_on_raw_body():
    page = b"<html>bad gateway</html>"
    respx.get(f"{BASE}/v1/records/x").mock(
        return_value=httpx.Response(502, content=page, headers={"content-type": "text/html"})
    )
    with pytest.raises(APIError) as excinfo:
        AgledgerClient(base_url=BASE, api_key="k", max_retries=0).records.get("x")
    err = excinfo.value
    assert err.status == 502
    assert err.raw_body == page
    assert err.detail == page.decode()
    assert err.body == {}


@respx.mock
def test_a_json_error_body_leaves_raw_body_unset():
    respx.get(f"{BASE}/v1/records/x").mock(
        return_value=httpx.Response(
            404, json={"error": "NOT_FOUND", "detail": "gone"}, headers={"content-type": "application/problem+json"}
        )
    )
    with pytest.raises(NotFoundError) as excinfo:
        AgledgerClient(base_url=BASE, api_key="k").records.get("x")
    assert excinfo.value.raw_body is None
    assert excinfo.value.body == {"error": "NOT_FOUND", "detail": "gone"}


@respx.mock
def test_a_json_array_error_body_is_not_an_object_and_does_not_crash():
    respx.get(f"{BASE}/v1/records/x").mock(
        return_value=httpx.Response(400, json=["nope"], headers={"content-type": "application/json"})
    )
    with pytest.raises(BadRequestError) as excinfo:
        AgledgerClient(base_url=BASE, api_key="k").records.get("x")
    assert excinfo.value.raw_body == b'["nope"]'
    assert excinfo.value.body == {}


@respx.mock
@pytest.mark.parametrize("via", ["binary call", "JSON call"])
def test_cbor_problem_details_name_the_error(via):
    respx.post(f"{BASE}/v1/scitt/entries").mock(
        return_value=httpx.Response(
            400,
            content=SCITT_PROBLEM,
            headers={"content-type": "application/concise-problem-details+cbor"},
        )
    )
    client = AgledgerClient(base_url=BASE, api_key="k")
    with pytest.raises(BadRequestError) as excinfo:
        if via == "binary call":
            client.scitt.entries.register(b"\x00")
        else:
            client.request("POST", "/v1/scitt/entries", json={})
    err = excinfo.value
    assert err.title == "Bad Request"
    assert err.detail == str(err) == "body could not be decoded as a tagged COSE_Sign1 envelope"
    assert err.type == "/problems/scrapi-bad-request"
    assert err.code == "unknown"
    assert err.body == {"title": err.title, "detail": err.detail, "type": err.type}
    assert err.raw_body == SCITT_PROBLEM


def test_the_problem_reader_keeps_other_members_and_reads_language_tagged_text():
    # {-1: 38(["en", "Hi"]), -4: 160, 7: [1, -500, true, null], "requestId": "r-1"}
    data = bytes.fromhex("a4 20 d826 82 62656e 624869 23 18a0 07 84 01 3901f3 f5 f6 69726571756573744964 63722d31")
    assert read_concise_problem_details(data) == {
        "title": "Hi", "-4": 160, "7": [1, -500, True, None], "requestId": "r-1",
    }


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x01",
        b"\xa1\x23\x61x",  # names neither a title nor a detail
        b"\xa1\x20\x69N",  # cut short
        b"\xa1\x20\x7b" + b"\xff" * 8,  # a length no body could hold
        b"\xa1\x20\x61x\x00",  # trailing bytes
        b"\xa1\x20\x61\xff",  # invalid UTF-8
        b"\xbf\x20\x61x\xff",  # indefinite length
        b"\xbb" + b"\xff" * 8,  # more members than it holds
        b"\xa1\x20" + b"\x81" * 5000 + b"\x00",  # nested past the limit
    ],
)
def test_the_problem_reader_returns_none_on_anything_else(data):
    assert read_concise_problem_details(data) is None


def test_the_client_decodes_problem_details_without_cbor2():
    script = (
        "import sys; sys.modules['cbor2'] = None\n"
        "from agledger._problem_details import read_concise_problem_details as read\n"
        f"print(read({SCITT_PROBLEM!r})['type'])"
    )
    env_path = [p for p in sys.path if p]
    out = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path[:0] = {env_path!r}\n{script}"],
        capture_output=True, text=True, check=True,
    )
    assert out.stdout.strip() == "/problems/scrapi-bad-request"
