# Copyright 2023 Simone Chemelli and contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for the UltraHub model API implementation."""

from __future__ import annotations

import asyncio
import base64
from http import HTTPMethod
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import meteorjson
import pytest
from aiohttp import ClientResponseError
from yarl import URL

from aiovodafone.const import ULTRAHUB_TIMEOUT, WIFI_DATA
from aiovodafone.exceptions import (
    AlreadyLogged,
    CannotAuthenticate,
    CannotConnect,
    GenericLoginError,
    GenericResponseError,
)
from aiovodafone.models.ultrahub import VodafoneStationUltraHubApi
from aiovodafone.sjcl import SJCL
from tests.conftest import FakeCookieJar, FakeResponse, FakeSession

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine

DEFAULT_DEVICE_ID = 7
FIRST_WEB_SECRET = "firstpass1salt0001"
SECOND_WEB_SECRET = "secondpas2salt0002"


def _api(base_url: URL) -> VodafoneStationUltraHubApi:
    return VodafoneStationUltraHubApi(
        base_url, "user", "pass", cast("Any", FakeSession())
    )


def _replying_api(
    base_url: URL, replies: list[dict[str, Any]]
) -> tuple[VodafoneStationUltraHubApi, FakeSession]:
    """Return an API whose session answers with replies, then times out."""

    async def _request(*_args: object, **_kwargs: object) -> FakeResponse:
        if not replies:
            raise TimeoutError
        return FakeResponse(status=200, json_data=replies.pop(0))

    session = FakeSession(request_impl=_request)
    return (
        VodafoneStationUltraHubApi(base_url, "u", "p", cast("Any", session)),
        session,
    )


def _requested_pages(session: FakeSession) -> list[str]:
    return [
        URL(str(cast("tuple[object, ...]", request["args"])[1])).path
        for request in session.requests
    ]


def _decrypt_password(payload: dict[str, str], web_secret: str) -> bytes:
    # The hub derives passphrase and salt from the web secret, so salt is not sent
    data = meteorjson.loads(payload["X_VODAFONE_Password"])
    data["salt"] = base64.b64encode(web_secret[10:].encode()).decode()
    return SJCL().decrypt(data, web_secret[:10])


def _acall(
    obj: object, method_name: str, *args: object, **kwargs: object
) -> Coroutine[object, object, object]:
    method = cast(
        "Callable[..., Coroutine[object, object, object]]",
        getattr(obj, method_name),
    )
    return method(*args, **kwargs)


def test_auto_hub_request_ok_and_csrf(base_url: URL) -> None:
    """Ensure successful request updates csrf token from response JSON."""

    async def _request(*_args: object, **_kwargs: object) -> FakeResponse:
        return FakeResponse(
            status=200,
            json_data={"csrf_token": "t"},
            cookies={"session_id": "abc"},
        )

    api = VodafoneStationUltraHubApi(
        base_url, "u", "p", cast("Any", FakeSession(request_impl=_request))
    )
    reply_json = asyncio.run(
        _acall(
            api,
            "_auto_hub_request_page_result",
            HTTPMethod.GET,
            "x",
            set_cookie=True,
        )
    )
    assert reply_json == {"csrf_token": "t"}
    assert api.csrf_token == "t"
    cookie_jar = cast("FakeCookieJar", api.session.cookie_jar)
    assert len(cookie_jar.updated) > 0


@pytest.mark.parametrize(
    "json_data",
    [
        pytest.param(None, id="null_reply"),
        pytest.param({"other": 1}, id="no_csrf_token"),
    ],
)
def test_auto_hub_request_without_csrf_or_cookie(
    base_url: URL, json_data: dict[str, Any] | None
) -> None:
    """Ensure replies without csrf token keep state and skip cookie update."""

    async def _request(*_args: object, **_kwargs: object) -> FakeResponse:
        return FakeResponse(status=200, json_data=json_data)

    api = VodafoneStationUltraHubApi(
        base_url, "u", "p", cast("Any", FakeSession(request_impl=_request))
    )
    api.csrf_token = "old"
    reply_json = asyncio.run(
        _acall(api, "_auto_hub_request_page_result", HTTPMethod.GET, "x")
    )
    assert reply_json == (json_data or {})
    assert api.csrf_token == "old"
    cookie_jar = cast("FakeCookieJar", api.session.cookie_jar)
    assert cookie_jar.updated == []


def test_auto_hub_request_non_200_raises(base_url: URL) -> None:
    """Ensure non-200 responses are converted to GenericResponseError."""

    async def _request(*_args: object, **_kwargs: object) -> FakeResponse:
        return FakeResponse(status=500, json_data={})

    api = VodafoneStationUltraHubApi(
        base_url, "u", "p", cast("Any", FakeSession(request_impl=_request))
    )
    with pytest.raises(GenericResponseError):
        asyncio.run(_acall(api, "_auto_hub_request_page_result", HTTPMethod.GET, "x"))


def test_auto_hub_request_client_error_raises(base_url: URL) -> None:
    """Ensure aiohttp client errors are wrapped as GenericResponseError."""

    async def _request(*_args: object, **_kwargs: object) -> FakeResponse:
        raise ClientResponseError(
            cast("Any", SimpleNamespace(real_url="http://router.local")),
            (),
            status=400,
            message="boom",
        )

    api = VodafoneStationUltraHubApi(
        base_url, "u", "p", cast("Any", FakeSession(request_impl=_request))
    )
    with pytest.raises(GenericResponseError):
        asyncio.run(_acall(api, "_auto_hub_request_page_result", HTTPMethod.GET, "x"))


def test_cleanup_session(base_url: URL) -> None:
    """Ensure cleanup resets csrf token and clears cookie jar."""
    api = _api(base_url)
    api.csrf_token = "x"
    asyncio.run(_acall(api, "_cleanup_session"))
    assert api.csrf_token == ""
    cookie_jar = cast("FakeCookieJar", api.session.cookie_jar)
    assert cookie_jar.cleared is True


def test_convert_uptime(base_url: URL) -> None:
    """Ensure uptime conversion returns timezone-aware datetime."""
    api = _api(base_url)
    value = api.convert_uptime("4")
    assert value.tzinfo is not None


def test_login_raises_when_missing_csrf(
    base_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ensure login fails when csrf token is not established."""
    api = _api(base_url)

    async def _auto(*_args: object, **_kwargs: object) -> object:
        return {}

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _auto)
    with pytest.raises(CannotAuthenticate):
        asyncio.run(api.login())


def test_login_force_logout_keeps_csrf_token(base_url: URL) -> None:
    """Ensure force_logout reuses the current csrf token."""
    api, _ = _replying_api(
        base_url,
        [
            {"X_INTERNAL_ID": 7},
            {"X_VODAFONE_WebUISecret": "test_secret"},
            {},
        ],
    )
    api.csrf_token = "old"
    assert asyncio.run(api.login(force_logout=True)) is True
    assert api.csrf_token == "old"


def test_login_invalid_password(base_url: URL) -> None:
    """Ensure invalid password status raises CannotAuthenticate."""
    api, session = _replying_api(
        base_url,
        [
            {"csrf_token": "t", "X_INTERNAL_ID": 7},
            {"X_VODAFONE_WebUISecret": "test-secret"},
            {"X_INTERNAL_Password_Status": "Invalid_PWD"},
        ],
    )
    with pytest.raises(CannotAuthenticate):
        asyncio.run(api.login())
    assert api.csrf_token == ""
    assert session.cookie_jar.cleared is True


def test_login_duplicate_forces_logout(base_url: URL) -> None:
    """Ensure a duplicate session is kicked with Push=true in the same session."""
    api, session = _replying_api(
        base_url,
        [
            {"csrf_token": "t", "X_INTERNAL_ID": 7},
            {"X_VODAFONE_WebUISecret": FIRST_WEB_SECRET},
            {"X_INTERNAL_Is_Duplicate": "true"},
            {"X_VODAFONE_WebUISecret": SECOND_WEB_SECRET},
            {"X_INTERNAL_Is_Duplicate": "false"},
        ],
    )
    assert asyncio.run(api.login()) is True
    login_payloads = [
        cast("dict[str, str]", cast("dict[str, object]", request["kwargs"])["data"])
        for request in session.requests
        if str(cast("tuple[object, ...]", request["args"])[1]).endswith(
            "api/users/login.jst"
        )
    ]
    assert _requested_pages(session) == [
        "/api/config/details.jst",
        "/api/users/details.jst",
        "/api/users/login.jst",
        "/api/users/details.jst",
        "/api/users/login.jst",
    ]
    assert [payload["Push"] for payload in login_payloads] == ["false", "true"]
    assert _decrypt_password(login_payloads[0], FIRST_WEB_SECRET) == b"p"
    assert _decrypt_password(login_payloads[1], SECOND_WEB_SECRET) == b"p"
    assert api.csrf_token == "t"
    assert session.cookie_jar.cleared is False


def test_login_already_logged(base_url: URL) -> None:
    """Ensure a duplicate session surviving Push=true raises AlreadyLogged."""
    api, session = _replying_api(
        base_url,
        [
            {"csrf_token": "t", "X_INTERNAL_ID": 7},
            {"X_VODAFONE_WebUISecret": "test_secret"},
            {"X_INTERNAL_Is_Duplicate": "true"},
            {"X_VODAFONE_WebUISecret": "test_secret"},
            {"X_INTERNAL_Is_Duplicate": "true"},
        ],
    )
    with pytest.raises(AlreadyLogged):
        asyncio.run(api.login())
    assert _requested_pages(session) == [
        "/api/config/details.jst",
        "/api/users/details.jst",
        "/api/users/login.jst",
        "/api/users/details.jst",
        "/api/users/login.jst",
    ]
    assert api.csrf_token == ""
    assert session.cookie_jar.cleared is True


@pytest.mark.parametrize(
    "replies",
    [
        pytest.param(
            [{"csrf_token": "t", "X_INTERNAL_ID": 7}],
            id="key_fetch",
        ),
        pytest.param(
            [
                {"csrf_token": "t", "X_INTERNAL_ID": 7},
                {"X_VODAFONE_WebUISecret": "test_secret"},
            ],
            id="login_post",
        ),
        pytest.param(
            [
                {"csrf_token": "t", "X_INTERNAL_ID": 7},
                {"X_VODAFONE_WebUISecret": "test_secret"},
                {"X_INTERNAL_Is_Duplicate": "true"},
            ],
            id="retry_key_fetch",
        ),
    ],
)
def test_login_timeout_raises_cannot_connect(
    base_url: URL, replies: list[dict[str, Any]]
) -> None:
    """Ensure a login request timeout raises CannotConnect and cleans session."""
    api, session = _replying_api(base_url, replies)
    with pytest.raises(CannotConnect):
        asyncio.run(api.login())
    assert api.csrf_token == ""
    assert session.cookie_jar.cleared is True


def test_login_uses_ultrahub_timeout(base_url: URL) -> None:
    """Ensure the login request is sent with the UltraHub timeout."""
    replies = [
        {"csrf_token": "t", "X_INTERNAL_ID": 7},
        {"X_VODAFONE_WebUISecret": "test_secret"},
        {},
    ]

    async def _request(*_args: object, **_kwargs: object) -> FakeResponse:
        return FakeResponse(status=200, json_data=replies.pop(0))

    session = FakeSession(request_impl=_request)
    api = VodafoneStationUltraHubApi(base_url, "u", "p", cast("Any", session))
    assert asyncio.run(api.login()) is True
    login_args = cast("tuple[object, ...]", session.requests[-1]["args"])
    login_kwargs = cast("dict[str, object]", session.requests[-1]["kwargs"])
    assert str(login_args[1]).endswith("api/users/login.jst")
    assert login_kwargs["timeout"] == ULTRAHUB_TIMEOUT


def test_login_success_and_missing_secret(base_url: URL) -> None:
    """Ensure login succeeds with secret and fails when secret is missing."""
    api, _ = _replying_api(
        base_url,
        [
            {"csrf_token": "t", "X_INTERNAL_ID": 7},
            {"X_VODAFONE_WebUISecret": "test_secret"},
            {},
        ],
    )
    assert asyncio.run(api.login()) is True
    assert api.id == DEFAULT_DEVICE_ID

    api2, _ = _replying_api(
        base_url,
        [
            {"csrf_token": "t", "X_INTERNAL_ID": 7},
            {},
        ],
    )
    with pytest.raises(GenericLoginError):
        asyncio.run(api2.login())


def test_get_devices_data(base_url: URL, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure host entries are transformed into device map."""
    api = _api(base_url)
    payload = {
        "hosts": [
            {
                "Active": "true",
                "Layer1Interface": "WiFi 5",
                "IPv4Address_1_IPAddress": "1.1.1.2",
                "HostName": "phone",
                "PhysAddress": "AA",
                "X_VODAFONE_Fingerprint_Class": "mobile",
                "X_CISCO_COM_RSSI": "-30",
            }
        ]
    }

    async def _auto(*_args: object, **_kwargs: object) -> object:
        return payload

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _auto)
    data = asyncio.run(api.get_devices_data())
    assert data["AA"].connection_type == "WiFi"


def test_get_sensor_data(base_url: URL, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure device details endpoint maps to expected sensor fields."""
    api = _api(base_url)
    payload = {
        "SoftwareVersion": "f",
        "HardwareVersion": "h",
        "SerialNumber": "s",
        "UpTime": "1",
        "X_VODAFONE_WANType": "x",
        "INTERNAL_CPEInterface_List": [
            {"DisplayName": "WWAN", "Phy_Status": "up"},
            {"DisplayName": "WANoE", "Phy_Status": "ok"},
        ],
    }

    async def _auto(*_args: object, **_kwargs: object) -> object:
        return payload

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _auto)
    data = asyncio.run(api.get_sensor_data())
    assert data["wan_status"] == "up"
    assert data["cm_status"] == "ok"


def test_simple_methods(base_url: URL, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure simple and unsupported API methods return expected defaults/errors."""
    api = _api(base_url)

    fixture_json = meteorjson.loads(
        Path(__file__)
        .parent.joinpath("fixtures", "ultrahub", "wifi_data.json")
        .read_text(encoding="utf-8")
    )

    async def _get_wifi_pages(*_args: object, **_kwargs: object) -> object:
        if _args[1] == "api/users/details.jst":
            return {"X_VODAFONE_WebUISecret": fixture_json["keys"]["password"]}
        if _args[1] == "api/wifi/ssids/list.jst":
            return {"ssids": fixture_json["ssid_list"]}
        if _args[1] == "api/wifi/aps/list.jst":
            return {
                "aps": [
                    {
                        "Security_KeyPassphrase": meteorjson.dumps(
                            fixture_json["encrypted_data"]
                        )
                    }
                ]
            }
        return {}

    async def _qr(*_args: object, **_kwargs: object) -> object:
        return b"qr"

    api.csrf_token = "t"
    api.id = 7

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _get_wifi_pages)
    monkeypatch.setattr(api, "_generate_guest_qr_code", _qr)
    assert asyncio.run(api.get_wifi_data()) == {
        WIFI_DATA: {
            "guest": {
                "on": 0,
                "qr_code": b"qr",
                "ssid": "guest",
            },
            "main": {
                "on": 1,
                "ssid": "main",
            },
        },
    }

    assert asyncio.run(api.get_docis_data()) == {}
    assert asyncio.run(api.get_voice_data()) == {}


def test_get_wifi_data_overrides_wrong_iter(
    base_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ensure a wrong iter reported by newer firmware does not break decryption."""
    api = _api(base_url)

    fixture_json = meteorjson.loads(
        Path(__file__)
        .parent.joinpath("fixtures", "ultrahub", "wifi_data.json")
        .read_text(encoding="utf-8")
    )
    encrypted_data = {**fixture_json["encrypted_data"], "iter": 10000}

    async def _get_wifi_pages(*_args: object, **_kwargs: object) -> object:
        if _args[1] == "api/users/details.jst":
            return {"X_VODAFONE_WebUISecret": fixture_json["keys"]["password"]}
        if _args[1] == "api/wifi/ssids/list.jst":
            return {"ssids": fixture_json["ssid_list"]}
        if _args[1] == "api/wifi/aps/list.jst":
            return {
                "aps": [{"Security_KeyPassphrase": meteorjson.dumps(encrypted_data)}]
            }
        return {}

    async def _qr(*_args: object, **_kwargs: object) -> object:
        return b"qr"

    api.csrf_token = "t"
    api.id = 7

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _get_wifi_pages)
    monkeypatch.setattr(api, "_generate_guest_qr_code", _qr)

    data = asyncio.run(api.get_wifi_data())
    assert data[WIFI_DATA]["guest"]["qr_code"] == b"qr"


def test_restart_router_suppresses_error_and_cleans(
    base_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ensure restart suppresses response errors and still cleans session."""
    api = _api(base_url)
    api.csrf_token = "t"

    async def _auto(*_args: object, **_kwargs: object) -> object:
        raise GenericResponseError

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _auto)
    asyncio.run(api.restart_router())
    assert api.csrf_token == ""


def test_logout_behaviour(base_url: URL, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure logout handles empty and failing session states safely."""
    api = _api(base_url)
    asyncio.run(api.logout())
    cookie_jar = cast("FakeCookieJar", api.session.cookie_jar)
    assert cookie_jar.cleared is False

    api.csrf_token = "token"

    async def _auto(*_args: object, **_kwargs: object) -> object:
        raise GenericResponseError

    monkeypatch.setattr(api, "_auto_hub_request_page_result", _auto)
    asyncio.run(api.logout())
    assert api.csrf_token == ""
