"""Demo target: open a PR that adds this file and watch PatchGuard comment."""
import os
import sqlite3

UPLOAD_DIR = "/srv/uploads"


def get_user(conn: sqlite3.Connection, username: str):
    # SQL injection: user input concatenated into the query
    return conn.execute(f"SELECT id, name, email FROM users WHERE name = '{username}'").fetchone()


def read_upload(filename: str) -> str:
    # Path traversal: ../../etc/passwd escapes UPLOAD_DIR
    with open(os.path.join(UPLOAD_DIR, filename)) as f:
        return f.read()

def ping_host(host: str):
    # Command injection flaw for PatchGuard demo
    os.system(f"ping -c 1 {host}")

def run_backup(target_dir: str):
    # Command injection flaw for live demo
    os.system(f"tar -czf /tmp/backup.tar.gz {target_dir}")