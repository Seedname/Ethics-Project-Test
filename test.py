"""
Demo module for AI PR Guard: the secure version.

Every issue flagged in the previous revision is fixed here.
Secrets are read from environment variables, never hardcoded.
"""
import ast
import hashlib
import hmac
import json
import logging
import operator
import os
import re
import secrets
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml

logger = logging.getLogger(__name__)

UPLOAD_DIR = Path("/srv/uploads").resolve()
ALLOWED_FETCH_HOSTS = {"api.example.com"}
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")


def _require_env(name: str) -> str:
    """Read a required secret/setting from the environment."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def get_user(username: str, db_path: str = "app.db"):
    conn = sqlite3.connect(db_path)
    try:
        # Parameterized query: user input is never concatenated into SQL.
        return conn.execute("SELECT * FROM users WHERE name = ?", (username,)).fetchall()
    finally:
        conn.close()


def ping_host(host: str):
    # Validate the input and pass arguments as a list (no shell).
    if not HOSTNAME_RE.fullmatch(host):
        raise ValueError("Invalid host")
    return subprocess.run(
        ["ping", "-c", "1", host], capture_output=True, timeout=10, check=False
    )


_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}
_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def calculate(expression: str):
    """Evaluate simple arithmetic safely by walking the AST (no eval)."""
    if len(expression) > 200:
        raise ValueError("Expression too long")

    def walk(node: ast.AST):
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, (int, float))
            and not isinstance(node.value, bool)
        ):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
            return _BINARY_OPS[type(node.op)](walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return _UNARY_OPS[type(node.op)](walk(node.operand))
        raise ValueError("Unsupported expression")

    return walk(ast.parse(expression, mode="eval"))


def load_session(blob: str):
    # JSON cannot execute code on load, unlike pickle.
    return json.loads(blob)


def load_config(text: str):
    # safe_load only builds plain data types.
    return yaml.safe_load(text)


def read_upload(filename: str, base: Path = UPLOAD_DIR) -> str:
    base = base.resolve()
    path = (base / filename).resolve()
    # Reject anything that resolves outside the upload directory.
    if not path.is_relative_to(base):
        raise ValueError("Invalid path")
    return path.read_text()


def fetch_external(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_FETCH_HOSTS:
        raise ValueError("URL not allowed")
    # TLS verification stays on (the default), with a timeout and no redirects.
    response = requests.get(url, timeout=10, allow_redirects=False)
    response.raise_for_status()
    return response.text


def hash_password(password: str) -> str:
    # Salted, memory-hard hash (scrypt, standard library).
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    candidate = hashlib.scrypt(
        password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1
    )
    return hmac.compare_digest(candidate.hex(), digest_hex)


def make_reset_token() -> str:
    # Cryptographically secure randomness for security tokens.
    return secrets.token_urlsafe(32)


def send_email(to: str, body: str) -> None:
    url = os.environ.get("MAIL_API_URL", "https://mail.internal/send")
    try:
        response = requests.post(url, json={"to": to, "body": body}, timeout=10)
        response.raise_for_status()
    except requests.RequestException:
        # Log the failure and re-raise so callers can handle it.
        logger.exception("Failed to send email")
        raise


def verify_signature(payload: bytes, signature: str) -> bool:
    secret = _require_env("SIGNING_SECRET").encode()
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------- tests
import pytest  # noqa: E402


@pytest.fixture
def users_db(tmp_path):
    path = str(tmp_path / "users.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('alice')")
    conn.commit()
    conn.close()
    return path


def test_get_user_returns_matching_row(users_db):
    rows = get_user("alice", db_path=users_db)
    assert len(rows) == 1
    assert rows[0][1] == "alice"


def test_get_user_is_not_sql_injectable(users_db):
    assert get_user("' OR '1'='1", db_path=users_db) == []


def test_ping_host_rejects_shell_metacharacters():
    with pytest.raises(ValueError):
        ping_host("localhost; rm -rf /")


def test_calculate_evaluates_arithmetic_and_rejects_code():
    assert calculate("2 + 3 * 4") == 14
    assert calculate("-(10 // 3)") == -3
    with pytest.raises(ValueError):
        calculate("__import__('os').system('echo hi')")


def test_load_session_and_config_are_data_only():
    assert load_session('{"user": "alice"}') == {"user": "alice"}
    assert load_config("a: 1") == {"a": 1}
    with pytest.raises(yaml.YAMLError):
        load_config("!!python/object/apply:os.system ['echo hi']")


def test_read_upload_blocks_path_traversal(tmp_path):
    (tmp_path / "ok.txt").write_text("hello")
    assert read_upload("ok.txt", base=tmp_path) == "hello"
    with pytest.raises(ValueError):
        read_upload("../etc/passwd", base=tmp_path)


def test_fetch_external_rejects_unlisted_hosts():
    with pytest.raises(ValueError):
        fetch_external("https://evil.example.net/data")
    with pytest.raises(ValueError):
        fetch_external("http://api.example.com/data")


def test_password_hash_is_salted_and_verifiable():
    first, second = hash_password("hunter2"), hash_password("hunter2")
    assert first != second  # unique salts
    assert verify_password("hunter2", first)
    assert not verify_password("wrong", first)


def test_reset_tokens_are_unique_and_long():
    assert make_reset_token() != make_reset_token()
    assert len(make_reset_token()) >= 32


def test_send_email_raises_on_failure(monkeypatch):
    def boom(*args, **kwargs):
        raise requests.ConnectionError("down")

    monkeypatch.setattr(requests, "post", boom)
    with pytest.raises(requests.ConnectionError):
        send_email("a@example.com", "hi")


def test_verify_signature(monkeypatch):
    monkeypatch.setenv("SIGNING_SECRET", "test-secret")
    good = hmac.new(b"test-secret", b"payload", hashlib.sha256).hexdigest()
    assert verify_signature(b"payload", good)
    assert not verify_signature(b"payload", "0" * 64)
    assert not verify_signature(b"tampered", good)


def test_verify_signature_requires_secret(monkeypatch):
    monkeypatch.delenv("SIGNING_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        verify_signature(b"payload", "x")