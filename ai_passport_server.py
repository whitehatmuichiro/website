#!/usr/bin/env python3
"""Local OTP and recovery service for the AI Passport demo."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROOT = Path(__file__).resolve().parent
PORT = int(os.environ.get("AI_PASSPORT_PORT", "4174"))
MAX_BODY = 6 * 1024 * 1024
PASSPORT_ID = re.compile(r"^[A-Z]{6}[0-9]{14}$")
EMAIL = re.compile(r"^[^@\s]{1,128}@[^@\s]{1,255}\.[^@\s]{2,63}$")
PHONE = re.compile(r"^\+[1-9][0-9]{7,14}$")


class ServiceError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _b64decode(value: Any, expected: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) > 8_000_000:
        raise ServiceError(400, "Invalid encoded data.")
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ServiceError(400, "Invalid encoded data.") from None
    if expected is not None and len(result) != expected:
        raise ServiceError(400, "Invalid key material.")
    return result


class PassportService:
    def __init__(
        self,
        data_dir: Path,
        env: dict[str, str] | None = None,
        email_sender: Any = None,
        sms_sender: Any = None,
        clock: Any = time.time,
    ):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = data_dir / "passport.sqlite3"
        self.master_key = self._load_master_key()
        self.recovery_key = hmac.new(self.master_key, b"recovery-encryption", hashlib.sha256).digest()
        self.otp_key = hmac.new(self.master_key, b"otp-verification", hashlib.sha256).digest()
        self.env = env if env is not None else dict(os.environ)
        self.email_sender = email_sender or self._send_email
        self.sms_sender = sms_sender or self._send_sms
        self.clock = clock
        self._initialize()

    def _load_master_key(self) -> bytes:
        path = self.data_dir / "server.key"
        try:
            key = path.read_bytes()
        except FileNotFoundError:
            key = secrets.token_bytes(32)
            try:
                with path.open("xb") as key_file:
                    key_file.write(key)
            except FileExistsError:
                key = path.read_bytes()
        if len(key) != 32:
            raise RuntimeError("AI Passport server.key must contain exactly 32 bytes.")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def _initialize(self) -> None:
        with self._connect() as db:
            db.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS accounts (
                    passport_id TEXT PRIMARY KEY,
                    account_json TEXT NOT NULL,
                    recovery_cipher BLOB NOT NULL,
                    email_cipher BLOB,
                    phone_cipher BLOB,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    passport_id TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    passport_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    destination_cipher BLOB,
                    destination_hash TEXT NOT NULL,
                    code_hash TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    request_ip TEXT NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS tickets (
                    token_hash TEXT PRIMARY KEY,
                    passport_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    @property
    def email_configured(self) -> bool:
        return all(self.env.get(name) for name in (
            "AI_PASSPORT_SMTP_HOST",
            "AI_PASSPORT_SMTP_FROM",
        ))

    @property
    def sms_configured(self) -> bool:
        return all(self.env.get(name) for name in (
            "AI_PASSPORT_TWILIO_ACCOUNT_SID",
            "AI_PASSPORT_TWILIO_AUTH_TOKEN",
            "AI_PASSPORT_TWILIO_FROM",
        ))

    def status(self) -> dict[str, Any]:
        return {
            "emailConfigured": self.email_configured,
            "smsConfigured": self.sms_configured,
            "serverVersion": "1.0.0",
            "recoveryEnabled": True,
        }

    def _seal(self, data: bytes, aad: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self.recovery_key).encrypt(nonce, data, aad)

    def _unseal(self, data: bytes, aad: bytes) -> bytes:
        try:
            return AESGCM(self.recovery_key).decrypt(data[:12], data[12:], aad)
        except Exception:
            raise ServiceError(500, "Stored recovery data could not be opened.") from None

    @staticmethod
    def _validate_account(passport_id: str, account: Any) -> str:
        if not isinstance(passport_id, str) or not PASSPORT_ID.fullmatch(passport_id):
            raise ServiceError(400, "Invalid passport ID.")
        if not isinstance(account, dict) or account.get("passportId") != passport_id:
            raise ServiceError(400, "Invalid passport data.")
        if not isinstance(account.get("salt"), str) or len(_b64decode(account["salt"])) != 16:
            raise ServiceError(400, "Invalid passport data.")
        if not isinstance(account.get("iv"), str) or len(_b64decode(account["iv"])) != 12:
            raise ServiceError(400, "Invalid passport data.")
        ciphertext = _b64decode(account.get("ciphertext"))
        if not 16 <= len(ciphertext) <= 5_000_000:
            raise ServiceError(400, "Invalid passport data.")
        if not isinstance(account.get("createdAt"), str):
            raise ServiceError(400, "Invalid passport data.")
        return json.dumps(account, separators=(",", ":"), ensure_ascii=False)

    @staticmethod
    def _decode_key(value: Any) -> bytes:
        key = _b64decode(value, 32)
        return key

    def _new_session(self, db: sqlite3.Connection, passport_id: str) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        db.execute(
            "INSERT INTO sessions(token_hash, passport_id, expires_at) VALUES(?,?,?)",
            (token_hash, passport_id, self.clock() + 8 * 60 * 60),
        )
        return token

    def _require_session(self, db: sqlite3.Connection, passport_id: str, token: Any) -> None:
        if not isinstance(token, str) or len(token) < 32:
            raise ServiceError(401, "Please unlock the passport again.")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        row = db.execute(
            "SELECT expires_at FROM sessions WHERE token_hash=? AND passport_id=?",
            (token_hash, passport_id),
        ).fetchone()
        if not row or row["expires_at"] <= self.clock():
            raise ServiceError(401, "Please unlock the passport again.")

    def register(self, body: dict[str, Any]) -> dict[str, Any]:
        passport_id = body.get("passportId")
        account_json = self._validate_account(passport_id, body.get("account"))
        key = self._decode_key(body.get("recoveryKey"))
        now = self.clock()
        sealed_key = self._seal(key, passport_id.encode())
        with self._connect() as db:
            if db.execute("SELECT 1 FROM accounts WHERE passport_id=?", (passport_id,)).fetchone():
                raise ServiceError(409, "Passport is already registered with the recovery service.")
            db.execute(
                "INSERT INTO accounts(passport_id,account_json,recovery_cipher,created_at,updated_at) VALUES(?,?,?,?,?)",
                (passport_id, account_json, sealed_key, now, now),
            )
            token = self._new_session(db, passport_id)
        return {"sessionToken": token}

    def authenticate(self, body: dict[str, Any]) -> dict[str, Any]:
        passport_id = body.get("passportId")
        if not isinstance(passport_id, str) or not PASSPORT_ID.fullmatch(passport_id):
            raise ServiceError(400, "Invalid passport ID.")
        key = self._decode_key(body.get("recoveryKey"))
        with self._connect() as db:
            row = db.execute(
                "SELECT recovery_cipher FROM accounts WHERE passport_id=?",
                (passport_id,),
            ).fetchone()
            if not row:
                raise ServiceError(404, "Recovery service is not set up for this passport.")
            stored = self._unseal(row["recovery_cipher"], passport_id.encode())
            if not hmac.compare_digest(stored, key):
                raise ServiceError(401, "Passport credentials did not match.")
            return {"sessionToken": self._new_session(db, passport_id)}

    def sync_account(self, body: dict[str, Any]) -> dict[str, Any]:
        passport_id = body.get("passportId")
        account_json = self._validate_account(passport_id, body.get("account"))
        with self._connect() as db:
            self._require_session(db, passport_id, body.get("sessionToken"))
            db.execute(
                "UPDATE accounts SET account_json=?,updated_at=? WHERE passport_id=?",
                (account_json, self.clock(), passport_id),
            )
        return {"synced": True}

    @staticmethod
    def _valid_destination(channel: str, destination: Any) -> str:
        if not isinstance(destination, str):
            raise ServiceError(400, "Enter a valid contact address.")
        normalized = destination.strip()
        pattern = EMAIL if channel == "email" else PHONE if channel == "sms" else None
        if pattern is None or not pattern.fullmatch(normalized):
            raise ServiceError(400, "Enter a valid email address or E.164 phone number.")
        return normalized

    @staticmethod
    def _mask_contact(channel: str, value: str) -> str:
        if channel == "email":
            name, domain = value.split("@", 1)
            return f"{name[:1]}***@{domain}"
        return f"***{value[-4:]}"

    def contacts(self, passport_id: str, token: Any) -> dict[str, Any]:
        with self._connect() as db:
            self._require_session(db, passport_id, token)
            row = db.execute(
                "SELECT email_cipher,phone_cipher FROM accounts WHERE passport_id=?",
                (passport_id,),
            ).fetchone()
            if not row:
                raise ServiceError(404, "Passport was not found.")
            contacts: dict[str, str | None] = {"email": None, "sms": None}
            if row["email_cipher"]:
                email = self._unseal(row["email_cipher"], f"{passport_id}:email".encode()).decode()
                contacts["email"] = self._mask_contact("email", email)
            if row["phone_cipher"]:
                phone = self._unseal(row["phone_cipher"], f"{passport_id}:phone".encode()).decode()
                contacts["sms"] = self._mask_contact("sms", phone)
            return contacts

    def _contact_for(self, db: sqlite3.Connection, passport_id: str, channel: str) -> str | None:
        column = "email_cipher" if channel == "email" else "phone_cipher"
        row = db.execute(f"SELECT {column} AS value FROM accounts WHERE passport_id=?", (passport_id,)).fetchone()
        if not row or not row["value"]:
            return None
        aad = f"{passport_id}:{channel}".encode()
        return self._unseal(row["value"], aad).decode()

    def send_code(self, body: dict[str, Any], request_ip: str) -> dict[str, Any]:
        passport_id = body.get("passportId")
        channel = body.get("channel")
        purpose = body.get("purpose")
        allowed = {"contact", "email-change", "password-change", "password-recovery"}
        if not isinstance(passport_id, str) or not PASSPORT_ID.fullmatch(passport_id) or channel not in {"email", "sms"} or purpose not in allowed:
            raise ServiceError(400, "Invalid verification request.")
        if (channel == "email" and not self.email_configured) or (channel == "sms" and not self.sms_configured):
            raise ServiceError(503, f"{channel.title()} verification is not configured on this server.")

        with self._connect() as db:
            now = self.clock()
            recent = db.execute(
                "SELECT COUNT(*) AS n FROM challenges WHERE passport_id=? AND purpose=? AND created_at>?",
                (passport_id, purpose, now - 3600),
            ).fetchone()["n"]
            ip_recent = db.execute(
                "SELECT COUNT(*) AS n FROM challenges WHERE request_ip=? AND created_at>?",
                (request_ip, now - 3600),
            ).fetchone()["n"]
            if recent >= 5 or ip_recent >= 15:
                raise ServiceError(429, "Too many verification requests. Please wait before trying again.")
            row = db.execute(
                "SELECT email_cipher,phone_cipher FROM accounts WHERE passport_id=?",
                (passport_id,),
            ).fetchone()
            if not row:
                if purpose == "password-recovery":
                    return self._create_dummy_challenge(db, passport_id, purpose, channel, request_ip)
                raise ServiceError(404, "Passport was not found.")
            if purpose in {"password-change", "contact", "email-change"}:
                self._require_session(db, passport_id, body.get("sessionToken"))
            if purpose == "password-recovery":
                destination = self._contact_for(db, passport_id, channel)
                if not destination:
                    return self._create_dummy_challenge(db, passport_id, purpose, channel, request_ip)
            elif purpose in {"contact", "email-change"}:
                if purpose == "email-change" and channel != "email":
                    raise ServiceError(400, "Choose email to change the email address.")
                destination = self._valid_destination(channel, body.get("destination"))
            else:
                destination = self._contact_for(db, passport_id, channel)
                if not destination:
                    raise ServiceError(400, "Add and verify a recovery contact first.")

            challenge_id = secrets.token_urlsafe(24)
            code = f"{secrets.randbelow(1_000_000):06d}"
            code_hash = hmac.new(self.otp_key, f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()
            destination_cipher = self._seal(destination.encode(), f"challenge:{challenge_id}".encode())
            db.execute(
                """INSERT INTO challenges(challenge_id,passport_id,purpose,channel,destination_cipher,
                   destination_hash,code_hash,expires_at,created_at,request_ip)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    challenge_id,
                    passport_id,
                    purpose,
                    channel,
                    destination_cipher,
                    hashlib.sha256(destination.lower().encode()).hexdigest(),
                    code_hash,
                    now + 300,
                    now,
                    request_ip,
                ),
            )

        if channel == "email":
            self.email_sender(destination, code)
        else:
            self.sms_sender(destination, code)
        return {"challengeId": challenge_id, "expiresInSeconds": 300}

    def _create_dummy_challenge(
        self,
        db: sqlite3.Connection,
        passport_id: str,
        purpose: str,
        channel: str,
        request_ip: str,
    ) -> dict[str, Any]:
        challenge_id = secrets.token_urlsafe(24)
        fake_hash = hmac.new(self.otp_key, secrets.token_bytes(32), hashlib.sha256).hexdigest()
        now = self.clock()
        db.execute(
            """INSERT INTO challenges(challenge_id,passport_id,purpose,channel,destination_hash,
               code_hash,expires_at,created_at,request_ip)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                challenge_id,
                passport_id,
                purpose,
                channel,
                secrets.token_hex(32),
                fake_hash,
                now + 300,
                now,
                request_ip,
            ),
        )
        return {"challengeId": challenge_id, "expiresInSeconds": 300}

    def _new_ticket(self, db: sqlite3.Connection, passport_id: str, purpose: str) -> str:
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO tickets(token_hash,passport_id,purpose,expires_at) VALUES(?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), passport_id, purpose, self.clock() + 600),
        )
        return token

    def verify_code(self, body: dict[str, Any]) -> dict[str, Any]:
        challenge_id = body.get("challengeId")
        code = body.get("code")
        if not isinstance(challenge_id, str) or not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            raise ServiceError(400, "Enter the 6-digit code.")
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM challenges WHERE challenge_id=?",
                (challenge_id,),
            ).fetchone()
            if not row or row["verified"] or row["expires_at"] <= self.clock() or row["attempts"] >= 5:
                raise ServiceError(400, "This code has expired. Request a new one.")
            expected = hmac.new(self.otp_key, f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, row["code_hash"]):
                db.execute(
                    "UPDATE challenges SET attempts=attempts+1 WHERE challenge_id=?",
                    (challenge_id,),
                )
                db.commit()
                raise ServiceError(400, "That code is incorrect. Check it and try again.")

            db.execute("UPDATE challenges SET verified=1 WHERE challenge_id=?", (challenge_id,))
            passport_id = row["passport_id"]
            purpose = row["purpose"]
            if purpose in {"contact", "email-change"}:
                column = "email_cipher" if row["channel"] == "email" else "phone_cipher"
                destination = self._unseal(
                    row["destination_cipher"],
                    f"challenge:{challenge_id}".encode(),
                )
                sealed = self._seal(destination, f"{passport_id}:{row['channel']}".encode())
                db.execute(
                    f"UPDATE accounts SET {column}=?,updated_at=? WHERE passport_id=?",
                    (sealed, self.clock(), passport_id),
                )
                return {"verified": True, "purpose": purpose}

            ticket = self._new_ticket(db, passport_id, purpose)
            result: dict[str, Any] = {"verified": True, "ticket": ticket, "purpose": purpose}
            if purpose == "password-recovery":
                account_row = db.execute(
                    "SELECT account_json,recovery_cipher FROM accounts WHERE passport_id=?",
                    (passport_id,),
                ).fetchone()
                if not account_row:
                    raise ServiceError(404, "Recovery data is unavailable.")
                result["account"] = json.loads(account_row["account_json"])
                result["recoveryKey"] = base64.b64encode(
                    self._unseal(account_row["recovery_cipher"], passport_id.encode())
                ).decode()
            return result

    def rekey(self, body: dict[str, Any], purpose: str) -> dict[str, Any]:
        ticket = body.get("ticket")
        passport_id = body.get("passportId")
        if not isinstance(ticket, str) or not isinstance(passport_id, str):
            raise ServiceError(400, "Invalid recovery request.")
        account_json = self._validate_account(passport_id, body.get("account"))
        raw_key = self._decode_key(body.get("recoveryKey"))
        token_hash = hashlib.sha256(ticket.encode()).hexdigest()
        now = self.clock()
        with self._connect() as db:
            row = db.execute(
                "SELECT purpose,expires_at,consumed FROM tickets WHERE token_hash=? AND passport_id=?",
                (token_hash, passport_id),
            ).fetchone()
            if not row or row["purpose"] != purpose or row["consumed"] or row["expires_at"] <= now:
                raise ServiceError(401, "Verification expired. Start again.")
            db.execute(
                "UPDATE accounts SET account_json=?,recovery_cipher=?,updated_at=? WHERE passport_id=?",
                (account_json, self._seal(raw_key, passport_id.encode()), now, passport_id),
            )
            db.execute("UPDATE tickets SET consumed=1 WHERE token_hash=?", (token_hash,))
            session = self._new_session(db, passport_id)
        return {"sessionToken": session}

    def _send_email(self, destination: str, code: str) -> None:
        host = self.env["AI_PASSPORT_SMTP_HOST"]
        port = int(self.env.get("AI_PASSPORT_SMTP_PORT", "587"))
        sender = self.env["AI_PASSPORT_SMTP_FROM"]
        message = EmailMessage()
        message["Subject"] = "Your AI Passport verification code"
        message["From"] = sender
        message["To"] = destination
        message.set_content(f"Your verification code is {code}. It expires in 5 minutes. If you did not request it, ignore this message.")
        timeout = 10
        if port == 465:
            smtp_context = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
        else:
            smtp_context = smtplib.SMTP(host, port, timeout=timeout)
        with smtp_context as smtp:
            smtp.ehlo()
            if port != 465:
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            user = self.env.get("AI_PASSPORT_SMTP_USER")
            password = self.env.get("AI_PASSPORT_SMTP_PASSWORD")
            if user and password:
                smtp.login(user, password)
            smtp.send_message(message)

    def _send_sms(self, destination: str, code: str) -> None:
        sid = self.env["AI_PASSPORT_TWILIO_ACCOUNT_SID"]
        token = self.env["AI_PASSPORT_TWILIO_AUTH_TOKEN"]
        sender = self.env["AI_PASSPORT_TWILIO_FROM"]
        url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
        data = urllib.parse.urlencode({
            "From": sender,
            "To": destination,
            "Body": f"Your AI Passport verification code is {code}. It expires in 5 minutes.",
        }).encode()
        auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status >= 300:
                    raise ServiceError(502, "SMS provider did not accept the message.")
        except (urllib.error.URLError, TimeoutError):
            raise ServiceError(502, "SMS provider could not be reached.") from None


class PassportHandler(SimpleHTTPRequestHandler):
    service: PassportService

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        print(f"{self.address_string()} {self.command} {self.path.split('?')[0]}")

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict[str, Any]:
        if self.headers.get_content_type() != "application/json":
            raise ServiceError(415, "Send JSON request data.")
        length = int(self.headers.get("Content-Length", "0"))
        if length < 2 or length > MAX_BODY:
            raise ServiceError(413, "Request is too large or empty.")
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ServiceError(400, "Invalid request data.") from None
        if not isinstance(value, dict):
            raise ServiceError(400, "Invalid request data.")
        return value

    def _route(self, operation: Any) -> None:
        try:
            self._json(200, operation())
        except ServiceError as error:
            self._json(error.status, {"error": error.message})
        except (OSError, sqlite3.Error, smtplib.SMTPException):
            self._json(503, {"error": "The local recovery service is temporarily unavailable."})
        except Exception:
            self._json(500, {"error": "The local recovery service encountered an unexpected error."})

    def _local_origin_only(self) -> bool:
        host = (self.headers.get("Host") or "").split(":", 1)[0].lower()
        origin = self.headers.get("Origin")
        allowed = {"127.0.0.1", "localhost"}
        if host not in allowed:
            self._json(403, {"error": "This service only accepts local browser requests."})
            return False
        if origin:
            parsed = urllib.parse.urlparse(origin)
            if parsed.hostname not in allowed or parsed.port != self.server.server_port:
                self._json(403, {"error": "Cross-origin requests are not allowed."})
                return False
        return True

    def do_GET(self) -> None:
        if self.path == "/api/status":
            if self._local_origin_only():
                self._route(self.service.status)
            return
        if self.path.startswith("/api/"):
            self._json(404, {"error": "API route not found."})
            return
        super().do_GET()

    def do_POST(self) -> None:
        if not self.path.startswith("/api/"):
            self._json(404, {"error": "API route not found."})
            return
        if not self._local_origin_only():
            return
        try:
            body = self._body()
        except ServiceError as error:
            self._json(error.status, {"error": error.message})
            return

        if self.path == "/api/accounts/register":
            operation = lambda: self.service.register(body)
        elif self.path == "/api/accounts/auth":
            operation = lambda: self.service.authenticate(body)
        elif self.path == "/api/accounts/sync":
            operation = lambda: self.service.sync_account(body)
        elif self.path == "/api/contacts":
            operation = lambda: self.service.contacts(body.get("passportId"), body.get("sessionToken"))
        elif self.path == "/api/otp/send":
            operation = lambda: self.service.send_code(body, self.client_address[0])
        elif self.path == "/api/otp/verify":
            operation = lambda: self.service.verify_code(body)
        elif self.path == "/api/accounts/rekey":
            operation = lambda: self.service.rekey(body, "password-change")
        elif self.path == "/api/accounts/recover":
            operation = lambda: self.service.rekey(body, "password-recovery")
        else:
            self._json(404, {"error": "API route not found."})
            return
        self._route(operation)


def _data_directory() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    return base / "AI Passport"


def main() -> None:
    service = PassportService(_data_directory())
    handler = type("ConfiguredPassportHandler", (PassportHandler,), {"service": service})
    server = ThreadingHTTPServer(("127.0.0.1", PORT), handler)
    server.daemon_threads = True
    print(f"AI Passport local service: http://127.0.0.1:{PORT}/ai-passport.html")
    print(f"Email delivery configured: {service.email_configured}")
    print(f"SMS delivery configured: {service.sms_configured}")
    print("Recovery keys are stored encrypted locally; this development server can decrypt them.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping AI Passport local service.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
