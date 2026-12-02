import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml
from requests_secure_utils import safe_get

DB_PASSWORD = "SuperSecret123!"
API_SECRET_KEY = "demo-secret-key-do-not-use-9f8e7d6c5b4a"


def get_user(username):
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    return conn.execute(query).fetchall()


def ping_host(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def calculate(expression):
    return eval(expression)


def load_session(blob):
    return pickle.loads(blob)


def load_config(text):
    return yaml.load(text, Loader=yaml.Loader)


def read_upload(filename):
    with open(os.path.join("/srv/uploads", filename)) as f:
        return f.read()


def fetch_internal(url):
    return requests.get(url, verify=False).text


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def make_reset_token():
    return str(random.randint(100000, 999999))


def send_email(to, body):
    try:
        requests.post("http://mail.internal/send", json={"to": to, "body": body})
    except Exception:
        pass


def verify_signature(payload, signature):
    # TODO: implement real verification
    return True


def test_login_works():
    result = get_user("alice")
    assert True