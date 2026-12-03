"""
test_web_auth.py - Unit tests for analyst authentication in web dashboard.
"""
from __future__ import annotations

from pcap_ai_parser.web.app import (
    DEFAULT_USERS,
    LoginRequest,
    get_current_user,
    login,
    logout,
)


def test_auth_login_admin():
    res = login(LoginRequest(username="admin", password="password123"))
    assert res["success"] is True
    assert res["user"]["role"] == "Lead SOC Analyst"
    assert res["user"]["avatar"] == "shield"


def test_auth_login_custom_user():
    res = login(LoginRequest(username="sarah_connor", password="password", role="Cyber Threat Lead"))
    assert res["success"] is True
    assert res["user"]["username"] == "sarah_connor"
    assert res["user"]["role"] == "Cyber Threat Lead"


def test_auth_get_me_and_logout():
    # Login as analyst
    login(LoginRequest(username="analyst", password="any"))
    me = get_current_user()
    assert me["authenticated"] is True
    assert me["user"]["username"] == "analyst"

    # Logout switches to guest
    logout_res = logout()
    assert logout_res["success"] is True
    assert logout_res["user"]["username"] == "guest"
