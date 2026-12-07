"""A deliberately vulnerable Flask-style app, for scan.py to find. Don't run this
against a real database; it's here to be scanned, not to be deployed."""
import hashlib
import os
import pickle
import subprocess

import requests

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # AWS's own documented placeholder, not a real key


def find_user(conn, user_id):
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")  # F-SQLI: should use a parameter
    return cur.fetchone()


def run_backup(filename):
    subprocess.run(f"tar -czf backup.tgz {filename}", shell=True)  # F-SHELL: filename is attacker-controlled


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # F-CRYPTO: MD5 is not for passwords


def fetch_internal_report(url):
    return requests.get(url, verify=False)  # F-TLS: disables certificate checking


def load_session(blob):
    return pickle.loads(blob)  # F-DESERIALIZE: pickle on data from a cookie/session store


def evaluate_formula(expression):
    return eval(expression)  # F-EVAL: arbitrary code execution if expression is user input
