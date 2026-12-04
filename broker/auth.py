"""Authentication, salted PBKDF2 password verification, HMAC-SHA256 session tokens,
and brute-force / credential-stuffing tarpit tracking for athena_broker.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class AuthError(Exception):
    """Base authentication error."""


class InvalidTokenError(AuthError):
    """Raised when a session token is missing, malformed, tampered, expired, or revoked."""


@dataclass(frozen=True)
class SessionInfo:
    session_id: str
    user_id: str
    username: str
    client_ip: str
    issued_at: int
    expires_at: int
    is_trapped: bool
    trap_reason: str | None = None


@dataclass(frozen=True)
class LoginOutcome:
    authenticated: bool
    trapped: bool
    trap_reason: str | None
    token: str | None = None
    session: SessionInfo | None = None
    failure_count: int = 0


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def hash_password(password: str, iterations: int = 310_000) -> tuple[str, str]:
    """Hash a password with a fresh 16-byte cryptographic salt using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, digest_hex: str, iterations: int) -> bool:
    """Verify a password against stored hex salt and PBKDF2-HMAC-SHA256 digest."""
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


class AuthManager:
    """SQLite-backed user store, HMAC-SHA256 token issuer/verifier, and trap tracker."""

    def __init__(
        self,
        sqlite_path: str | Path,
        token_secret: str,
        session_ttl_seconds: int = 3600,
        pbkdf2_iterations: int = 310_000,
        max_failed_attempts: int = 3,
        burst_window_seconds: int = 60,
        burst_max_attempts: int = 6,
        burst_distinct_usernames: int = 3,
    ) -> None:
        if not token_secret or len(token_secret) < 16:
            raise ValueError("token_secret must be at least 16 characters")
        self.sqlite_path = Path(sqlite_path)
        self.token_secret = token_secret
        self.session_ttl_seconds = session_ttl_seconds
        self.pbkdf2_iterations = pbkdf2_iterations
        self.max_failed_attempts = max_failed_attempts
        self.burst_window_seconds = burst_window_seconds
        self.burst_max_attempts = burst_max_attempts
        self.burst_distinct_usernames = burst_distinct_usernames

        self._lock = threading.RLock()
        if str(self.sqlite_path) != ":memory:":
            self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.sqlite_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL UNIQUE,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    iterations INTEGER NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    is_trapped INTEGER NOT NULL DEFAULT 0,
                    trap_reason TEXT,
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );

                CREATE TABLE IF NOT EXISTS login_failures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    attempted_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_login_failures_ip_time
                    ON login_failures (ip, attempted_at);

                CREATE TABLE IF NOT EXISTS consecutive_failures (
                    entity_key TEXT PRIMARY KEY,
                    entity_type TEXT NOT NULL,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS trapped_entities (
                    entity_key TEXT PRIMARY KEY,
                    entity_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    trapped_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS oauth_accounts (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    google_sub TEXT,
                    mode TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    encrypted_access_token TEXT NOT NULL DEFAULT '',
                    encrypted_refresh_token TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER,
                    updated_at REAL NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def upsert_user(
        self,
        username: str,
        password: str,
        user_id: str | None = None,
        role: str = "user",
        is_active: bool = True,
    ) -> str:
        """Create or update a user with a salted PBKDF2-HMAC-SHA256 password hash."""
        uid = user_id or f"usr_{secrets.token_hex(8)}"
        salt_hex, digest_hex = hash_password(password, iterations=self.pbkdf2_iterations)
        now = time.time()
        with self._lock:
            existing = self._conn.execute(
                "SELECT user_id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if existing is not None and user_id is None:
                uid = str(existing["user_id"])
            self._conn.execute(
                """
                INSERT INTO users (username, user_id, password_salt, password_hash, iterations, role, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    password_salt = excluded.password_salt,
                    password_hash = excluded.password_hash,
                    iterations = excluded.iterations,
                    role = excluded.role,
                    is_active = excluded.is_active
                """,
                (username, uid, salt_hex, digest_hex, self.pbkdf2_iterations, role, int(is_active), now),
            )
            self._conn.commit()
        return uid

    def seed_from_env_or_file(self, users_json_path: str | Path | None = None) -> None:
        """Optionally seed users from users.json (if present) or environment variables when DB is empty."""
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
            if count > 0:
                return

        if users_json_path:
            path = Path(users_json_path)
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                for entry in data if isinstance(data, list) else data.get("users", []):
                    username = entry.get("username")
                    password = entry.get("password")
                    if username and password:
                        self.upsert_user(
                            username=username,
                            password=password,
                            user_id=entry.get("user_id"),
                            role=entry.get("role", "user"),
                        )
                return

        admin_user = os.getenv("ATHENA_SEED_ADMIN_USER")
        admin_pass = os.getenv("ATHENA_SEED_ADMIN_PASSWORD")
        if admin_user and admin_pass:
            self.upsert_user(username=admin_user, password=admin_pass, user_id="usr_admin", role="admin")

        analyst_user = os.getenv("ATHENA_SEED_ANALYST_USER")
        analyst_pass = os.getenv("ATHENA_SEED_ANALYST_PASSWORD")
        if analyst_user and analyst_pass:
            self.upsert_user(username=analyst_user, password=analyst_pass, user_id="usr_analyst", role="analyst")

    def mark_trapped(self, entity_type: str, entity_value: str, reason: str) -> None:
        """Mark an IP, session, or username as trapped in the tarpit/honeypot pool."""
        key = f"{entity_type}:{entity_value}"
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO trapped_entities (entity_key, entity_type, reason, trapped_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(entity_key) DO UPDATE SET
                    reason = excluded.reason,
                    trapped_at = excluded.trapped_at
                """,
                (key, entity_type, reason, now),
            )
            if entity_type == "session":
                self._conn.execute(
                    "UPDATE sessions SET is_trapped = 1, trap_reason = ? WHERE session_id = ?",
                    (reason, entity_value),
                )
            elif entity_type == "ip":
                self._conn.execute(
                    "UPDATE sessions SET is_trapped = 1, trap_reason = ? WHERE client_ip = ? AND revoked_at IS NULL",
                    (reason, entity_value),
                )
            self._conn.commit()

    def get_trap_reason(
        self,
        client_ip: str | None = None,
        session_id: str | None = None,
        username: str | None = None,
    ) -> str | None:
        """Return the trap reason if the IP or session (or user-scoped trap) is flagged."""
        keys: list[str] = []
        if session_id:
            keys.append(f"session:{session_id}")
        if client_ip:
            keys.append(f"ip:{client_ip}")
        if username and client_ip:
            keys.append(f"ip_user:{client_ip}:{username}")
        if not keys:
            return None
        placeholders = ",".join("?" for _ in keys)
        with self._lock:
            row = self._conn.execute(
                f"SELECT reason FROM trapped_entities WHERE entity_key IN ({placeholders}) ORDER BY trapped_at DESC LIMIT 1",
                tuple(keys),
            ).fetchone()
            if row:
                return str(row["reason"])
            if session_id:
                srow = self._conn.execute(
                    "SELECT is_trapped, trap_reason FROM sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                if srow and srow["is_trapped"]:
                    return str(srow["trap_reason"] or "session_trapped")
        return None

    def _increment_failure_counter(self, entity_key: str, entity_type: str, now: float) -> int:
        self._conn.execute(
            """
            INSERT INTO consecutive_failures (entity_key, entity_type, failure_count, updated_at)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(entity_key) DO UPDATE SET
                failure_count = consecutive_failures.failure_count + 1,
                updated_at = excluded.updated_at
            """,
            (entity_key, entity_type, now),
        )
        row = self._conn.execute(
            "SELECT failure_count FROM consecutive_failures WHERE entity_key = ?",
            (entity_key,),
        ).fetchone()
        return int(row["failure_count"]) if row else 1

    def _reset_failure_counters(self, client_ip: str, username: str) -> None:
        self._conn.execute(
            "DELETE FROM consecutive_failures WHERE entity_key IN (?, ?, ?)",
            (f"ip:{client_ip}", f"user:{username}", f"ip_user:{client_ip}:{username}"),
        )

    def _record_failed_attempt(self, username: str, client_ip: str) -> tuple[int, str | None]:
        """Track per-IP and per-username failed logins; return (ip_failure_count, trap_reason_if_triggered)."""
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO login_failures (ip, username, attempted_at) VALUES (?, ?, ?)",
                (client_ip, username, now),
            )
            ip_count = self._increment_failure_counter(f"ip:{client_ip}", "ip", now)
            user_count = self._increment_failure_counter(f"user:{username}", "user", now)
            ip_user_count = self._increment_failure_counter(f"ip_user:{client_ip}:{username}", "ip_user", now)

            window_start = now - self.burst_window_seconds
            burst_row = self._conn.execute(
                """
                SELECT COUNT(*) AS total_attempts, COUNT(DISTINCT username) AS distinct_users
                FROM login_failures
                WHERE ip = ? AND attempted_at >= ?
                """,
                (client_ip, window_start),
            ).fetchone()
            total_burst = int(burst_row["total_attempts"]) if burst_row else 0
            distinct_users = int(burst_row["distinct_users"]) if burst_row else 0

            trap_reason: str | None = None
            if ip_count >= self.max_failed_attempts or ip_user_count >= self.max_failed_attempts:
                trap_reason = f"brute_force_consecutive_failures:{max(ip_count, ip_user_count)}"
            elif user_count >= self.max_failed_attempts:
                trap_reason = f"username_brute_force:{user_count}"
            elif total_burst >= self.burst_max_attempts or distinct_users >= self.burst_distinct_usernames:
                trap_reason = f"credential_stuffing_burst:attempts={total_burst},users={distinct_users}"

            if trap_reason:
                self.mark_trapped("ip", client_ip, trap_reason)
            self._conn.commit()
            return max(ip_count, ip_user_count, user_count), trap_reason

    def _sign_payload(self, payload: dict[str, Any]) -> str:
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig = hmac.new(
            self.token_secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    def issue_session_token(
        self,
        user_id: str,
        username: str,
        client_ip: str,
        is_trapped: bool = False,
        trap_reason: str | None = None,
    ) -> tuple[str, SessionInfo]:
        """Persist a new session and return its HMAC-SHA256 signed token."""
        now = int(time.time())
        expires_at = now + self.session_ttl_seconds
        session_id = f"sess_{secrets.token_urlsafe(18)}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sessions (session_id, user_id, username, client_ip, is_trapped, trap_reason, issued_at, expires_at, revoked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (session_id, user_id, username, client_ip, int(is_trapped), trap_reason, now, expires_at),
            )
            self._conn.commit()

        payload = {
            "uid": user_id,
            "sub": username,
            "sid": session_id,
            "iat": now,
            "exp": expires_at,
            "trap": is_trapped,
        }
        token = self._sign_payload(payload)
        session = SessionInfo(
            session_id=session_id,
            user_id=user_id,
            username=username,
            client_ip=client_ip,
            issued_at=now,
            expires_at=expires_at,
            is_trapped=is_trapped,
            trap_reason=trap_reason,
        )
        return token, session

    def authenticate(self, username: str, password: str, client_ip: str) -> LoginOutcome:
        """Authenticate a user once; detect brute force / credential stuffing and trap malicious IPs."""
        existing_trap = self.get_trap_reason(client_ip=client_ip)
        with self._lock:
            user = self._conn.execute(
                "SELECT username, user_id, password_salt, password_hash, iterations, is_active FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        valid = False
        if user is not None and int(user["is_active"]) == 1:
            valid = verify_password(
                password=password,
                salt_hex=str(user["password_salt"]),
                digest_hex=str(user["password_hash"]),
                iterations=int(user["iterations"]),
            )

        if not valid:
            failure_count, new_trap = self._record_failed_attempt(username=username, client_ip=client_ip)
            trap_reason = existing_trap or new_trap
            return LoginOutcome(
                authenticated=False,
                trapped=trap_reason is not None,
                trap_reason=trap_reason,
                failure_count=failure_count,
            )

        if existing_trap is not None:
            # Previously trapped IP: issue a trap-flagged decoy session so subsequent calls stay in honeypot
            token, session = self.issue_session_token(
                user_id=str(user["user_id"]),
                username=str(user["username"]),
                client_ip=client_ip,
                is_trapped=True,
                trap_reason=existing_trap,
            )
            return LoginOutcome(
                authenticated=True,
                trapped=True,
                trap_reason=existing_trap,
                token=token,
                session=session,
                failure_count=0,
            )

        with self._lock:
            self._reset_failure_counters(client_ip=client_ip, username=username)
            self._conn.commit()

        token, session = self.issue_session_token(
            user_id=str(user["user_id"]),
            username=str(user["username"]),
            client_ip=client_ip,
            is_trapped=False,
            trap_reason=None,
        )
        return LoginOutcome(
            authenticated=True,
            trapped=False,
            trap_reason=None,
            token=token,
            session=session,
            failure_count=0,
        )

    def verify_token(self, token: str, client_ip: str | None = None) -> SessionInfo:
        """Verify HMAC-SHA256 signature, expiration, and SQLite session revocation state."""
        if not token or "." not in token:
            raise InvalidTokenError("Malformed or missing session token")
        parts = token.split(".")
        if len(parts) != 2:
            raise InvalidTokenError("Malformed session token format")

        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self.token_secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
            payload_raw = _b64url_decode(payload_b64)
            payload = json.loads(payload_raw.decode("utf-8"))
        except Exception as exc:
            raise InvalidTokenError("Corrupted session token encoding") from exc

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise InvalidTokenError("Invalid session token signature")

        if not isinstance(payload, dict):
            raise InvalidTokenError("Invalid session token payload")

        session_id = payload.get("sid")
        user_id = payload.get("uid")
        username = payload.get("sub")
        issued_at = payload.get("iat")
        expires_at = payload.get("exp")
        if not all([session_id, user_id, username]) or not isinstance(expires_at, int):
            raise InvalidTokenError("Incomplete session token claims")

        now = int(time.time())
        if expires_at <= now:
            raise InvalidTokenError("Session token has expired")

        with self._lock:
            row = self._conn.execute(
                """
                SELECT s.session_id, s.user_id, s.username, s.client_ip, s.is_trapped, s.trap_reason,
                       s.issued_at, s.expires_at, s.revoked_at, u.is_active
                FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.session_id = ?
                """,
                (session_id,),
            ).fetchone()

        if row is None:
            raise InvalidTokenError("Session not found")
        if row["revoked_at"] is not None:
            raise InvalidTokenError("Session has been revoked")
        if int(row["is_active"]) != 1:
            raise InvalidTokenError("User account is inactive")
        if int(row["expires_at"]) <= now:
            raise InvalidTokenError("Session expired")
        if str(row["user_id"]) != str(user_id) or str(row["username"]) != str(username):
            raise InvalidTokenError("Session claim mismatch")

        trap_reason = self.get_trap_reason(client_ip=client_ip, session_id=str(session_id))
        is_trapped = bool(row["is_trapped"]) or (trap_reason is not None)
        return SessionInfo(
            session_id=str(row["session_id"]),
            user_id=str(row["user_id"]),
            username=str(row["username"]),
            client_ip=str(row["client_ip"]),
            issued_at=int(row["issued_at"]),
            expires_at=int(row["expires_at"]),
            is_trapped=is_trapped,
            trap_reason=trap_reason or row["trap_reason"],
        )

    def revoke_session(self, session_id: str) -> bool:
        """Revoke an active session on logout."""
        now = int(time.time())
        with self._lock:
            cur = self._conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
                (now, session_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def _fernet(self) -> Fernet:
        raw_key = os.getenv("ATHENA_OAUTH_TOKEN_KEY", "").strip() or self.token_secret
        digest = hashlib.sha256(f"athena-broker-oauth:{raw_key}".encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))

    def _encrypt_secret(self, plaintext: str | None) -> str:
        if not plaintext:
            return ""
        return self._fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")

    def _decrypt_secret(self, ciphertext: str | None) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except InvalidToken:
            return ""

    def create_oauth_state(self, redirect_uri: str = "") -> str:
        """Mint a short-lived HMAC-signed OAuth state parameter to prevent CSRF."""
        payload = {
            "nonce": secrets.token_urlsafe(16),
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
            "redirect_uri": redirect_uri,
        }
        return self._sign_payload(payload)

    def verify_oauth_state(self, state: str) -> dict[str, Any]:
        """Verify HMAC signature and expiry on OAuth state token."""
        if not state or "." not in state:
            raise InvalidTokenError("Malformed OAuth state parameter")
        parts = state.split(".")
        if len(parts) != 2:
            raise InvalidTokenError("Invalid OAuth state format")
        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self.token_secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise InvalidTokenError("Corrupted OAuth state encoding") from exc
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise InvalidTokenError("Invalid OAuth state signature")
        if int(payload.get("exp", 0)) <= int(time.time()):
            raise InvalidTokenError("OAuth state expired")
        return payload

    def upsert_oauth_session(
        self,
        *,
        email: str,
        display_name: str,
        google_sub: str = "",
        mode: str = "google_oauth",
        scopes: list[str] | None = None,
        access_token: str = "",
        refresh_token: str = "",
        expires_in: int | None = None,
        client_ip: str = "127.0.0.1",
    ) -> LoginOutcome:
        """Create/update an OAuth or demo account with encrypted token storage and issue session."""
        norm_email = email.strip().lower()
        existing_trap = self.get_trap_reason(client_ip=client_ip)
        with self._lock:
            existing = self._conn.execute(
                "SELECT user_id FROM users WHERE username = ?",
                (norm_email,),
            ).fetchone()
            uid = str(existing["user_id"]) if existing else f"usr_{secrets.token_hex(8)}"
            if existing is None:
                salt_hex, digest_hex = hash_password(secrets.token_urlsafe(32), iterations=self.pbkdf2_iterations)
                self._conn.execute(
                    """
                    INSERT INTO users (username, user_id, password_salt, password_hash, iterations, role, is_active, created_at)
                    VALUES (?, ?, ?, ?, ?, 'user', 1, ?)
                    """,
                    (norm_email, uid, salt_hex, digest_hex, self.pbkdf2_iterations, time.time()),
                )

            existing_oauth = self._conn.execute(
                "SELECT encrypted_access_token, encrypted_refresh_token FROM oauth_accounts WHERE user_id = ?",
                (uid,),
            ).fetchone()
            enc_access = (
                self._encrypt_secret(access_token)
                if access_token
                else (str(existing_oauth["encrypted_access_token"]) if existing_oauth else "")
            )
            enc_refresh = (
                self._encrypt_secret(refresh_token)
                if refresh_token
                else (str(existing_oauth["encrypted_refresh_token"]) if existing_oauth else "")
            )
            exp_ts = (int(time.time()) + int(expires_in)) if expires_in else None
            self._conn.execute(
                """
                INSERT INTO oauth_accounts (
                    user_id, email, display_name, google_sub, mode, scopes_json,
                    encrypted_access_token, encrypted_refresh_token, expires_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    email = excluded.email,
                    display_name = excluded.display_name,
                    google_sub = excluded.google_sub,
                    mode = excluded.mode,
                    scopes_json = excluded.scopes_json,
                    encrypted_access_token = excluded.encrypted_access_token,
                    encrypted_refresh_token = excluded.encrypted_refresh_token,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at
                """,
                (
                    uid,
                    norm_email,
                    display_name or norm_email,
                    google_sub,
                    mode,
                    json.dumps(scopes or []),
                    enc_access,
                    enc_refresh,
                    exp_ts,
                    time.time(),
                ),
            )
            self._conn.commit()

        token, session = self.issue_session_token(
            user_id=uid,
            username=norm_email,
            client_ip=client_ip,
            is_trapped=existing_trap is not None,
            trap_reason=existing_trap,
        )
        return LoginOutcome(
            authenticated=True,
            trapped=existing_trap is not None,
            trap_reason=existing_trap,
            token=token,
            session=session,
            failure_count=0,
        )

    def get_oauth_profile(self, user_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT email, display_name, google_sub, mode, scopes_json, encrypted_access_token, encrypted_refresh_token, expires_at FROM oauth_accounts WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "email": str(row["email"]),
            "display_name": str(row["display_name"]),
            "google_sub": str(row["google_sub"] or ""),
            "mode": str(row["mode"]),
            "scopes": json.loads(str(row["scopes_json"] or "[]")),
            "has_stored_tokens": bool(row["encrypted_access_token"] or row["encrypted_refresh_token"]),
            "expires_at": row["expires_at"],
        }

    def get_oauth_tokens(self, user_id: str) -> tuple[str, str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT encrypted_access_token, encrypted_refresh_token FROM oauth_accounts WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return "", ""
        return (
            self._decrypt_secret(str(row["encrypted_access_token"] or "")),
            self._decrypt_secret(str(row["encrypted_refresh_token"] or "")),
        )
