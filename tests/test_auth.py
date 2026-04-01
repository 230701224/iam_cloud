import pytest
import httpx

BASE_URL = "http://127.0.0.1:8888"

@pytest.fixture(scope="session")
def client():
    return httpx.Client(base_url=BASE_URL)

@pytest.fixture(scope="session")
def auth_token(client):
    r = client.post("/auth/login", json={
        "email": "admin@test.com",
        "password": "SecurePass123"
    })
    assert r.status_code == 200, f"Login failed: {r.text}"
    return r.json()["access_token"]

@pytest.fixture(scope="session")
def auth_headers(auth_token):
    return {"Authorization": f"Bearer {auth_token}"}


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_register_new_user(client):
    r = client.post("/auth/register", json={
        "email": "testuser@example.com",
        "password": "TestPass123"
    })
    assert r.status_code in [200, 400]


def test_register_weak_password(client):
    r = client.post("/auth/register", json={
        "email": "weak@example.com",
        "password": "123"
    })
    assert r.status_code == 400


def test_login_success(client):
    r = client.post("/auth/login", json={
        "email": "admin@test.com",
        "password": "SecurePass123"
    })
    assert r.status_code == 200
    data = r.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


def test_login_wrong_password(client):
    r = client.post("/auth/login", json={
        "email": "admin@test.com",
        "password": "WrongPassword"
    })
    assert r.status_code == 401


def test_login_unknown_user(client):
    r = client.post("/auth/login", json={
        "email": "nobody@nowhere.com",
        "password": "SomePass123"
    })
    assert r.status_code == 401


def test_get_me_without_token(client):
    r = client.get("/auth/me")
    assert r.status_code == 403


def test_get_me_with_token(client, auth_headers):
    r = client.get("/auth/me", headers=auth_headers)
    assert r.status_code == 200
    data = r.json()
    assert "user_id" in data
    assert "admin" in data["roles"]
    assert "users:read" in data["permissions"]


def test_get_me_with_invalid_token(client):
    r = client.get("/auth/me",
                   headers={"Authorization": "Bearer faketoken123"})
    assert r.status_code == 401


def test_token_refresh(client):
    r = client.post("/auth/login", json={
        "email": "admin@test.com",
        "password": "SecurePass123"
    })
    refresh_token = r.json()["refresh_token"]
    r2 = client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert r2.status_code == 200
    assert "access_token" in r2.json()


def test_security_headers(client):
    r = client.get("/health")
    assert "x-frame-options" in r.headers
    assert "x-content-type-options" in r.headers
    assert "strict-transport-security" in r.headers
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"


def test_rbac_list_roles(client, auth_headers):
    r = client.get("/rbac/roles", headers=auth_headers)
    assert r.status_code == 200
    role_names = [role["name"] for role in r.json()]
    assert "admin" in role_names
    assert "editor" in role_names
    assert "viewer" in role_names


def test_audit_logs_accessible(client, auth_headers):
    r = client.get("/audit/logs", headers=auth_headers)
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_audit_chain_intact(client, auth_headers):
    r = client.get("/audit/verify", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["chain_intact"] is True


# ── Logout must be LAST — it blacklists the shared token ──
def test_logout(client, auth_headers):
    r = client.post("/auth/logout", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["message"] == "Logged out successfully"