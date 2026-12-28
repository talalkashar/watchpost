"""Users, sessions, API tokens, and role checks."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from . import totp
from .db import audit, iso, now_iso, parse_iso, row_to_dict, transaction, utcnow

ROLES = {"viewer": 1, "analyst": 2, "admin": 3}
TOKEN_CAPABILITIES = {"read", "ingest", "triage"}
PBKDF2_ITERATIONS = int(os.environ.get("SIEM_PBKDF2_ITERATIONS", "600000"))
_DUMMY_HASH = None
MFA_TOKEN_TTL_SECONDS = 300
SESSION_SEEN_INTERVAL_SECONDS = 60  # last_seen_at is refreshed at most this often per session


class AuthError(Exception):
    def __init__(self, message, status=401):
        super().__init__(message)
        self.status = status


def hash_password(password, iterations=None):
    iterations = iterations or PBKDF2_ITERATIONS
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def _stored_iterations(stored):
    """Round count written into a `pbkdf2_sha256` hash, or None when the hash is not that format."""
    try:
        algo, iterations, _salt, _digest = stored.split("$")
        count = int(iterations)
    except (ValueError, TypeError, AttributeError):
        return None
    if algo != "pbkdf2_sha256" or count < 1:
        return None
    return count


def verify_password(password, stored, *, disabled=False):
    try:
        if not isinstance(password, str):
            return False
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        try:
            secret = password.encode()
        except UnicodeEncodeError:
            return False
        rounds = int(iterations)
        salt = base64.b64decode(salt)
        candidate = hashlib.pbkdf2_hmac("sha256", secret, salt, rounds)
        matches = hmac.compare_digest(candidate, base64.b64decode(digest))
        if (disabled or not matches) and rounds < PBKDF2_ITERATIONS:
            # Rejected legacy credentials should cost as many rounds as the dummy hash.
            hashlib.pbkdf2_hmac("sha256", secret, salt, PBKDF2_ITERATIONS - rounds)
        return matches
    except (ValueError, TypeError, OverflowError, AttributeError):
        return False


def _needs_rehash(stored):
    """True when the stored round count is below the current default."""
    count = _stored_iterations(stored)
    return count is not None and count < PBKDF2_ITERATIONS


def _store_rehash(conn, row, upgraded):
    """Save a stronger hash for the password just verified. A changed row is left alone.

    The new digest is computed before the write transaction. This update matches the
    hash that was checked, so a concurrent password change is not overwritten.
    """
    if upgraded is None:
        return row
    changed = conn.execute(
        "UPDATE users SET pw_hash = ? WHERE id = ? AND pw_hash = ?",
        (upgraded, row["id"], row["pw_hash"]),
    ).rowcount
    if not changed:
        return row
    current = dict(row)
    current["pw_hash"] = upgraded
    return current


def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


def validate_password_strength(password):
    if not isinstance(password, str) or len(password) < 12:
        raise AuthError("password must be at least 12 characters", 400)
    if len(password) > 256:
        raise AuthError("password is too long", 400)
    try:
        password.encode()
    except UnicodeEncodeError:
        raise AuthError("password must be valid UTF-8", 400) from None


def _stored_username(conn, username):
    """The saved spelling of `username`. `COLLATE NOCASE` folds ASCII letters only.

    `Admin` is the stored `admin`. `Érin` is not `érin`. The table's UNIQUE index is
    case-sensitive, so this lookup is what refuses the second spelling.
    """
    row = conn.execute(
        "SELECT username FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    return None if row is None else row["username"]


def _username_taken(stored):
    raise AuthError(f"a user named {stored!r} already exists", 409)


def create_user(conn, username, password, role, actor="system"):
    if role not in ROLES:
        raise AuthError(f"role must be one of {', '.join(ROLES)}", 400)
    if not isinstance(username, str) or not (3 <= len(username) <= 32) or not username.replace("_", "").isalnum():
        raise AuthError("username must be 3-32 letters, digits, or underscores", 400)
    validate_password_strength(password)
    with transaction(conn):
        stored = _stored_username(conn, username)
        if stored is not None:
            _username_taken(stored)
        try:
            # Hash only after the name is free. A taken spelling never reaches PBKDF2.
            conn.execute(
                "INSERT INTO users(username, pw_hash, role, created_at) VALUES (?,?,?,?)",
                (username, hash_password(password), role, now_iso()),
            )
        except sqlite3.IntegrityError:
            # A concurrent insert of the same spelling can pass the lookup and still hit UNIQUE.
            stored = _stored_username(conn, username)
            _username_taken(stored if stored is not None else username)
        audit(conn, actor, "user_created", username, {"role": role})


def bootstrap_users(conn, config, data_dir):
    """Create the initial admin and analyst accounts on an empty database.

    Passwords come from environment variables; otherwise they are generated and
    written to a 0600 file, never printed to logs. The read-only `viewer` account is
    created only when SIEM_VIEWER_PASSWORD is set, on any start where no user named
    `viewer` exists yet (so an existing database can gain one). It is never generated.
    """
    path = None
    if not conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        path = _bootstrap_initial(conn, config, data_dir)
    viewer_password = getattr(config, "viewer_password", None)
    if viewer_password and conn.execute("SELECT 1 FROM users WHERE username = 'viewer'").fetchone() is None:
        create_user(conn, "viewer", viewer_password, "viewer")
    return path


def _bootstrap_initial(conn, config, data_dir):
    generated = {}
    for username, role, supplied in (("admin", "admin", config.admin_password),
                                     ("analyst", "analyst", config.analyst_password)):
        password = supplied or secrets.token_urlsafe(15)
        if not supplied:
            generated[username] = password
        create_user(conn, username, password, role)
    if generated:
        path = Path(data_dir) / "initial_credentials.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        # Mode on open applies only when the file is created. A pre-existing looser file stays loose.
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write("# Watchpost initial credentials. Store them safely, then delete this file.\n")
            for username, password in generated.items():
                handle.write(f"{username}: {password}\n")
        return str(path)
    return None


def get_setting_int(conn, key, default):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return int(row["value"]) if row else default


class MfaChallenge:
    """The password was right, but the account has TOTP enrolled: a code must follow with this token."""

    def __init__(self, mfa_token):
        self.mfa_token = mfa_token


def _lockout_settings(conn):
    return get_setting_int(conn, "login_lockout_threshold", 5), get_setting_int(conn, "login_lockout_minutes", 15)


def _count_failure(conn, user_id):
    """Add one failure to the account inside the caller's transaction, locking it at the threshold.

    The count is re-read under BEGIN IMMEDIATE, so concurrent attempts cannot overwrite each other's increment.
    Returns True when this failure locks the account.
    """
    threshold, lock_minutes = _lockout_settings(conn)
    failures = conn.execute("SELECT failed_logins FROM users WHERE id = ?", (user_id,)).fetchone()[0] + 1
    locked_until = None
    if failures >= threshold:
        locked_until = iso(utcnow() + timedelta(minutes=lock_minutes))
        failures = 0
    conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?", (failures, locked_until, user_id))
    return bool(locked_until)


_LOCKED = "account temporarily locked after repeated failures; try again later"
_EXPIRED = "sign-in step expired; sign in again"


def _locked(user):
    return user["locked_until"] and parse_iso(user["locked_until"]) > utcnow()


@contextmanager
def _verification_slot(conn, user_id, challenge=None):
    """Reserve remaining guess capacity across connections without charging a failure.

    A crashed verifier's lease expires. Its late result then has no authority to
    change account state. Each reservation belongs to one request and challenge.
    """
    attempt = secrets.token_hex(16)
    with transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS login_verifications ("
                     "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
                     "attempt TEXT NOT NULL, challenge TEXT, expires_at TEXT NOT NULL,"
                     "PRIMARY KEY(user_id, attempt))")
        user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if user is None:
            raise AuthError(_EXPIRED if challenge else "invalid username or password")
        conn.execute("DELETE FROM login_verifications WHERE user_id=? AND expires_at <= ?", (user_id, now_iso()))
        pending = conn.execute("SELECT COUNT(*) FROM login_verifications WHERE user_id=?", (user_id,)).fetchone()[0]
        threshold, _ = _lockout_settings(conn)
        # A newly lowered policy may already be below the stored count. Allow one
        # attempt to settle it through the normal success or timed-lock path.
        if user["disabled"]:
            blocked = pending >= threshold
        else:
            blocked = _locked(user) or pending >= max(1, threshold - user["failed_logins"])
        if blocked:
            if user["disabled"]:
                audit(conn, user["username"], "login_failed", None, {"reason": "disabled"})
            else:
                audit(conn, user["username"], "login_blocked", None, {"reason": "locked" if _locked(user) else "busy"})
        else:
            conn.execute("INSERT INTO login_verifications VALUES (?,?,?,?)",
                         (user_id, attempt, challenge, iso(utcnow() + timedelta(seconds=MFA_TOKEN_TTL_SECONDS))))
    if blocked:
        if user["disabled"]:
            raise AuthError("invalid username or password")
        raise AuthError(_LOCKED, 429)
    try:
        yield attempt
    finally:
        conn.execute("DELETE FROM login_verifications WHERE user_id=? AND attempt=?", (user_id, attempt))


def _consume_slot(conn, user_id, attempt, challenge=None):
    return conn.execute("DELETE FROM login_verifications WHERE user_id=? AND attempt=?"
                        " AND challenge IS ? AND expires_at > ?", (user_id, attempt, challenge, now_iso())).rowcount


def _start_session(conn, user, ttl_seconds, detail=None, *, public_demo=False):
    if not public_demo:
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],))
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    created = now_iso()
    conn.execute(
        "INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at, sid, last_seen_at, public_demo)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (sha256(token), user["id"], csrf, created, iso(utcnow() + timedelta(seconds=ttl_seconds)),
         secrets.token_hex(8), created, public_demo),
    )
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_iso(),))
    audit(conn, user["username"], "login", None, detail)
    return token, csrf, {"username": user["username"], "role": user["role"]}


DEMO_SESSION_MAX_SECONDS = 7200


def _demo_viewer(user):
    return (user is not None and user["username"] == "viewer" and user["role"] == "viewer"
            and not user["disabled"] and not user["totp_secret"])


def demo_viewer(conn):
    user = conn.execute("SELECT * FROM users WHERE username = 'viewer'").fetchone()
    return user if _demo_viewer(user) else None


def demo_session(conn, ttl_seconds):
    """A password-free session for the public read-only `viewer` account (SIEM_PUBLIC_DEMO=1).

    Only the account named `viewer` with the viewer role, enabled and without MFA qualifies; anything
    else is a 404, as if the route did not exist. The password path and its failure counter are not
    touched, so strangers mistyping the published viewer password cannot lock this door.
    """
    with transaction(conn):
        user = demo_viewer(conn)
        if user is None:
            raise AuthError("not found", 404)
        return _start_session(conn, user, min(ttl_seconds, DEMO_SESSION_MAX_SECONDS), {"via": "public_demo"},
                              public_demo=True)


# Same cap as create-user. A longer value is never passed to PBKDF2.
PASSWORD_MAX_LEN = 256
_TIMING_PASSWORD = "dummy-password-for-timing"


def _password_is_login_shaped(password):
    return isinstance(password, str) and len(password) <= PASSWORD_MAX_LEN


def _reject_unknown_login(conn, password):
    """Same work and response as a missing account, so a bad length is not a distinct failure.

    The dummy hash stays the short fixed string. A password that is not a string, or is longer
    than 256 characters, is not hashed: the timing check uses that short string instead.
    """
    global _DUMMY_HASH
    _DUMMY_HASH = _DUMMY_HASH or hash_password(_TIMING_PASSWORD)
    checked = password if _password_is_login_shaped(password) else _TIMING_PASSWORD
    verify_password(checked, _DUMMY_HASH)
    audit(conn, "anonymous", "login_failed", None, {"reason": "unknown user"})
    raise AuthError("invalid username or password")


def _reject_disabled_login(conn, user, password):
    """Check the stored hash, then the same 401 as a wrong password.

    Returning before verify_password was faster than a wrong password and wrote no
    audit row. failed_logins is not incremented and the account is not locked.
    The error text does not say the account is disabled.
    """
    verify_password(password, user["pw_hash"], disabled=True)
    audit(conn, user["username"], "login_failed", None, {"reason": "disabled"})
    raise AuthError("invalid username or password")


def login(conn, username, password, ttl_seconds):
    """Check the password. Returns (token, csrf, user), or an MfaChallenge when the account has TOTP enrolled.

    For an enrolled account the password step does not reset the failure count: only a correct code does,
    so knowing the password does not buy unlimited code guesses.

    Usernames are 3–32 characters. A value outside that is rejected before the lookup and is not sliced,
    so a longer string cannot match a stored prefix.

    A password that is not a string, or is longer than 256 characters, is rejected before the lookup
    and before any hash of that value. The response matches an unknown account.

    A disabled account still checks the stored hash, then returns that same 401. It does not
    increment failed_logins and it does not lock. The error text does not say the account is disabled.

    Password verification runs outside the write transaction. The final decision
    uses the current account and commits atomically with the audit entry.

    A correct password whose stored round count is below PBKDF2_ITERATIONS is hashed
    again at the current default and saved with the session or the MFA challenge.
    A wrong password does not change the stored hash. `SIEM_PBKDF2_ITERATIONS` still
    overrides that default.
    """
    if not _password_is_login_shaped(password) or not isinstance(username, str) or not 3 <= len(username) <= 32:
        _reject_unknown_login(conn, password)
    try:
        username.encode()
    except UnicodeEncodeError:
        _reject_unknown_login(conn, password)
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        _reject_unknown_login(conn, password)
    with _verification_slot(conn, user["id"]) as attempt:
        if user["disabled"]:
            _reject_disabled_login(conn, user, password)
        for rechecking in (False, True):
            ok = verify_password(password, user["pw_hash"])
            # Hash outside the write lock. The transaction stores it only after the password is accepted.
            upgraded = hash_password(password) if ok and not _locked(user) and _needs_rehash(user["pw_hash"]) else None
            with transaction(conn):
                row = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
                if (not rechecking and upgraded is not None and row is not None and not row["disabled"]
                        and row["pw_hash"] != user["pw_hash"]):
                    # A concurrent login may have migrated the same password. Release the
                    # write lock and verify the new hash once, keeping this request's slot.
                    user = row
                    continue
                if not _consume_slot(conn, user["id"], attempt) or row is None:
                    raise AuthError("invalid username or password")
                if row["disabled"] or row["pw_hash"] != user["pw_hash"] or (rechecking and not ok):
                    reason = "disabled" if row["disabled"] else "credential_changed"
                    audit(conn, username, "login_failed", None, {"reason": reason})
                elif _locked(row):
                    audit(conn, username, "login_blocked", None, {"reason": "locked"})
                elif not ok:
                    audit(conn, username, "login_failed", None, {"locked": _count_failure(conn, row["id"])})
                elif row["totp_secret"]:
                    return _issue_challenge(conn, _store_rehash(conn, row, upgraded))
                else:
                    _store_rehash(conn, row, upgraded)
                    return _start_session(conn, row, ttl_seconds)
            break
    if _locked(row) and not row["disabled"]:
        raise AuthError(_LOCKED, 429)
    raise AuthError("invalid username or password")


def _challenge_token(nonce, user):
    # Bind the password proof to both factors at issuance, without storing either twice.
    message = json.dumps([nonce, user["totp_secret"]]).encode()
    return nonce + "." + hmac.new(user["pw_hash"].encode(), message, hashlib.sha256).hexdigest()


def _issue_challenge(conn, user):
    token = _challenge_token(secrets.token_urlsafe(32), user)
    conn.execute("DELETE FROM mfa_pending WHERE expires_at < ? OR user_id = ?", (now_iso(), user["id"]))
    conn.execute("INSERT INTO mfa_pending(token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)",
                 (sha256(token), user["id"], now_iso(), iso(utcnow() + timedelta(seconds=MFA_TOKEN_TTL_SECONDS))))
    audit(conn, user["username"], "login_mfa_challenge", None)
    return MfaChallenge(token)


def _pending_user(conn, token, digest):
    user = conn.execute("SELECT u.* FROM mfa_pending p JOIN users u ON u.id=p.user_id"
                        " WHERE p.token_hash=? AND p.expires_at > ?", (digest, now_iso())).fetchone()
    if (user is None or user["disabled"] or not user["totp_secret"]
            or not hmac.compare_digest(token, _challenge_token(token.partition(".")[0], user))):
        raise AuthError(_EXPIRED)
    return user


def complete_mfa(conn, mfa_token, code, ttl_seconds):
    """Only the current password proof may charge a wrong code or issue a session."""
    if not isinstance(mfa_token, str) or not mfa_token or not mfa_token.isascii():
        raise AuthError(_EXPIRED)
    digest = sha256(mfa_token)
    user = _pending_user(conn, mfa_token, digest)
    with _verification_slot(conn, user["id"], digest) as attempt:
        step = totp.verify(user["totp_secret"], code, user["totp_last_step"])
        with transaction(conn):
            current = _pending_user(conn, mfa_token, digest)
            if not _consume_slot(conn, current["id"], attempt, digest):
                raise AuthError(_EXPIRED)
            if _locked(current):
                audit(conn, current["username"], "login_blocked", None, {"reason": "locked"})
            elif step is not None and _claim_step(conn, current["id"], step):
                conn.execute("DELETE FROM mfa_pending WHERE user_id=?", (current["id"],))
                return _start_session(conn, current, ttl_seconds, {"mfa": True})
            else:
                locked = _count_failure(conn, current["id"])
                if locked:
                    conn.execute("DELETE FROM mfa_pending WHERE user_id=?", (current["id"],))
                audit(conn, current["username"], "login_failed", None, {"reason": "mfa", "locked": locked})
    if _locked(current):
        raise AuthError(_LOCKED, 429)
    raise AuthError("invalid authentication code")


def _claim_step(conn, user_id, step):
    return conn.execute(
        "UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        (step, user_id, step),
    ).rowcount == 1


def logout(conn, token):
    # A bearer request can reach logout with no session cookie. sha256(None) must not 500.
    if not isinstance(token, str) or not token:
        return
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (sha256(token),))


def session_user(conn, token, *, public_demo=False):
    if not token:
        return None
    row = conn.execute(
        "SELECT u.username, u.role, u.disabled, u.totp_secret, s.csrf_token, s.expires_at, s.sid,"
        " s.last_seen_at, s.public_demo FROM sessions s"
        " JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (sha256(token),),
    ).fetchone()
    if row is None or row["disabled"] or parse_iso(row["expires_at"]) < utcnow():
        return None
    if row["public_demo"] and not (public_demo and _demo_viewer(row)):
        return None
    now = utcnow()
    if not row["last_seen_at"] or \
            (now - parse_iso(row["last_seen_at"])).total_seconds() >= SESSION_SEEN_INTERVAL_SECONDS:
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (iso(now), sha256(token)))
    user = {"username": row["username"], "role": row["role"], "csrf": row["csrf_token"], "via": "session",
            "sid": row["sid"]}
    if row["public_demo"]:
        user["public_demo"] = True
    return user


# --- TOTP enrollment ------------------------------------------------------------------------

def _user_row(conn, username):
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        raise AuthError("user not found", 404)
    return user


def mfa_status(conn, username):
    user = _user_row(conn, username)
    return {"enabled": bool(user["totp_secret"]), "pending": bool(user["totp_pending"]),
            "available": ROLES.get(user["role"], 0) >= ROLES["analyst"]}


def mfa_enroll(conn, username):
    """Start (or restart) an enrollment: a new pending secret, active only once confirmed with a code."""
    user = _user_row(conn, username)
    if ROLES.get(user["role"], 0) < ROLES["analyst"]:
        raise AuthError("this account cannot enroll in two-factor authentication", 403)
    if user["totp_secret"]:
        raise AuthError("two-factor authentication is already on; disable it first", 409)
    secret = totp.generate_secret()
    conn.execute("UPDATE users SET totp_pending = ? WHERE id = ?", (secret, user["id"]))
    audit(conn, username, "mfa_enroll_started", username)
    return {"secret": secret, "otpauth_uri": totp.otpauth_uri(username, secret)}


def mfa_confirm(conn, username, code):
    user = _user_row(conn, username)
    if not user["totp_pending"]:
        raise AuthError("no enrollment in progress; start one first", 409)
    step = totp.verify(user["totp_pending"], code)
    if step is None:
        raise AuthError("invalid authentication code", 400)
    # The confirming step is recorded as used, so the same code cannot also sign in.
    conn.execute("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = ?",
                 (step, user["id"]))
    audit(conn, username, "mfa_enabled", username)
    return {"enabled": True}


def _clear_mfa(conn, user_id):
    conn.execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL WHERE id = ?",
                 (user_id,))
    conn.execute("DELETE FROM mfa_pending WHERE user_id = ?", (user_id,))


def mfa_disable(conn, username, code):
    """Turn TOTP off for your own account; needs a current code (or cancels an unconfirmed enrollment)."""
    user = _user_row(conn, username)
    if not user["totp_secret"]:
        if user["totp_pending"]:
            _clear_mfa(conn, user["id"])
            audit(conn, username, "mfa_enroll_cancelled", username)
            return {"enabled": False}
        raise AuthError("two-factor authentication is not on", 409)
    # Same budget as signing in, so a stolen session cannot guess codes to turn the second factor off.
    with _verification_slot(conn, user["id"]) as attempt:
        step = totp.verify(user["totp_secret"], code, user["totp_last_step"])
        with transaction(conn):
            current = _user_row(conn, username)
            if (not _consume_slot(conn, user["id"], attempt) or current["disabled"]
                    or current["totp_secret"] != user["totp_secret"] or current["pw_hash"] != user["pw_hash"]):
                raise AuthError("account changed; sign in again")
            if _locked(current):
                audit(conn, username, "login_blocked", None, {"reason": "locked"})
            elif step is not None and _claim_step(conn, user["id"], step):
                conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],))
                _clear_mfa(conn, user["id"])
                audit(conn, username, "mfa_disabled", username)
                return {"enabled": False}
            else:
                if _count_failure(conn, user["id"]):
                    conn.execute("DELETE FROM mfa_pending WHERE user_id=?", (user["id"],))
                audit(conn, username, "mfa_disable_failed", username)
    if _locked(current):
        raise AuthError(_LOCKED, 429)
    raise AuthError("invalid authentication code", 400)


def mfa_admin_reset(conn, username, actor):
    """The recovery path: an admin turns off another user's TOTP. There are no recovery codes.

    The name matches ASCII case (`COLLATE NOCASE`) and the reset applies to the stored
    account. `Admin` resets `admin` when that is the only match. Two accounts that share
    the fold are 409 and nobody is reset. `Érin` does not match `érin`. A name outside
    3–32 stays unmatched (404), with no slice. Resetting your own account stays 400.
    """
    if not isinstance(username, str) or not (3 <= len(username) <= 32):
        raise AuthError("user not found", 404)
    with transaction(conn):
        users = conn.execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchall()
        if len(users) > 1:
            raise AuthError("username matches more than one account", 409)
        if not users:
            raise AuthError("user not found", 404)
        user = users[0]
        if user["username"] == actor:
            raise AuthError("use your own disable step (with a current code) for your account", 400)
        if not user["totp_secret"] and not user["totp_pending"]:
            raise AuthError("that user has no two-factor authentication to reset", 409)
        _clear_mfa(conn, user["id"])
        audit(conn, actor, "mfa_reset", user["username"])
    return {"enabled": False}


# --- Sessions -------------------------------------------------------------------------------

# Active sessions returned by the list routes, newest by created_at then sid.
SESSION_LIST_LIMIT = 100
# API tokens, newest by id. A revoked row in that page keeps revoked_at.
TOKEN_LIST_LIMIT = 100
_TOKEN_LIST_COLUMNS = (
    "id, name, prefix, created_by, created_at, last_used_at, revoked_at, role, capabilities, expires_at"
)


def list_sessions(conn, username=None, current_sid=None, limit=SESSION_LIST_LIMIT, *, fold_user=False):
    """Active sessions, newest by created_at then sid, and how many were left out.

    All users when `username` is None. With `fold_user`, the name matches ASCII
    case only (`Admin` is `admin` and `Admin`; `Érin` is not `érin`). The count
    is only those matches. The second value is 0 when the list fits, including
    when none are active and when the name matches nobody. An expired session
    is not a row and is not part of that count. The rows never include the
    token or its hash. A later created_at wins. The same timestamp keeps the
    greater sid.
    """
    where = " WHERE s.expires_at >= ?"
    args = [now_iso()]
    if username is not None:
        # The signed-in list stays that account. Only the admin ?user= filter folds.
        where += " AND u.username = ? COLLATE NOCASE" if fold_user else " AND u.username = ?"
        args.append(username)
    base = "FROM sessions s JOIN users u ON u.id = s.user_id" + where
    total = conn.execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    rows = conn.execute(
        "SELECT s.sid, u.username, s.created_at, s.last_seen_at, s.expires_at " + base
        + " ORDER BY s.created_at DESC, s.sid DESC LIMIT ?",
        (*args, limit)).fetchall()
    listed = [{"id": r["sid"], "username": r["username"], "created_at": r["created_at"],
               "last_seen_at": r["last_seen_at"], "expires_at": r["expires_at"],
               "current": r["sid"] == current_sid} for r in rows]
    return listed, total - len(listed)


def revoke_session(conn, sid, actor, owner=None):
    """End one session by its id. With `owner`, only that user's sessions match (404 otherwise)."""
    sql = "SELECT s.token_hash, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.sid = ?"
    args = [str(sid)]
    if owner is not None:
        sql += " AND u.username = ?"
        args.append(owner)
    row = conn.execute(sql, args).fetchone()
    if row is None:
        raise AuthError("session not found", 404)
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
    audit(conn, actor, "session_revoked", row["username"], {"session": sid})
    return {"ok": True}


def list_api_tokens(conn, limit=TOKEN_LIST_LIMIT):
    """API tokens, newest id first, and how many the limit left out.

    The second value is 0 when the list fits, including an empty table.
    A later created_at on a lower id is the one left out. A revoked row
    in the page keeps revoked_at. The rows never include the secret or
    its hash. Callers that return the bare array send that count as
    X-Watchpost-Omitted.
    """
    total = conn.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0]
    rows = [row_to_dict(r, json_fields=("capabilities",)) for r in conn.execute(
        "SELECT " + _TOKEN_LIST_COLUMNS + " FROM api_tokens ORDER BY id DESC LIMIT ?", (limit,))]
    return rows, total - len(rows)


def create_api_token(conn, name, actor, role="analyst", capabilities=None, expires_in_days=None):
    if not isinstance(name, str) or not (1 <= len(name.strip()) <= 64):
        raise AuthError("token name must be 1-64 characters", 400)
    capabilities = ["ingest"] if capabilities is None else capabilities
    if role not in ("viewer", "analyst"):
        raise AuthError("token role must be viewer or analyst", 400)
    if not isinstance(capabilities, list) or not capabilities or any(
            not isinstance(item, str) for item in capabilities):
        raise AuthError("capabilities must be a non-empty list", 400)
    if len(set(capabilities)) != len(capabilities) or not set(capabilities) <= TOKEN_CAPABILITIES:
        raise AuthError("capabilities must be unique and chosen from read, ingest, triage", 400)
    if role == "viewer" and capabilities != ["read"]:
        raise AuthError("viewer tokens can only have the read capability", 400)
    if expires_in_days is not None and (isinstance(expires_in_days, bool)
                                        or not isinstance(expires_in_days, int)
                                        or not 1 <= expires_in_days <= 365):
        raise AuthError("expires_in_days must be an integer from 1 to 365", 400)
    expires_at = iso(utcnow() + timedelta(days=expires_in_days)) if expires_in_days is not None else None
    token = "wp_" + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO api_tokens(name, token_hash, prefix, created_by, created_at, role, capabilities, expires_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (name.strip(), sha256(token), token[:7], actor, now_iso(), role, json.dumps(capabilities), expires_at),
    )
    audit(conn, actor, "api_token_created", name.strip(),
          {"role": role, "capabilities": capabilities, "expires_at": expires_at})
    return token


def token_user(conn, token, *, record_use=True):
    """Return a bearer principal when the token is active and unexpired."""
    if not token or not token.startswith("wp_"):
        return None
    row = conn.execute(
        "SELECT id, name, role, capabilities, expires_at FROM api_tokens"
        " WHERE token_hash = ? AND revoked_at IS NULL", (sha256(token),)
    ).fetchone()
    if row is None or row["role"] not in ("viewer", "analyst"):
        return None
    try:
        capabilities = json.loads(row["capabilities"])
        expired = row["expires_at"] and parse_iso(row["expires_at"]) <= utcnow()
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if expired or not isinstance(capabilities, list) or not capabilities \
            or any(not isinstance(item, str) for item in capabilities) \
            or len(set(capabilities)) != len(capabilities) or not set(capabilities) <= TOKEN_CAPABILITIES \
            or row["role"] == "viewer" and capabilities != ["read"]:
        return None
    if record_use:
        conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (now_iso(), row["id"]))
    return {"username": f"token:{row['name']}", "role": row["role"],
            "capabilities": capabilities, "via": "token"}


def has_role(user, minimum):
    return user is not None and ROLES.get(user["role"], 0) >= ROLES[minimum]
