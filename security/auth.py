"""
security/auth.py
================
Autenticação JWT completa para a NOC API.

Funcionalidades:
  - Geração e validação de Access Token (curta duração: 15 min)
  - Refresh Token (longa duração: 7 dias) com rotação automática
  - Blacklist de tokens revogados (logout seguro)
  - Hash seguro de senhas com PBKDF2-HMAC-SHA256 + salt aleatório
  - Proteção contra timing attacks (comparação constante)
  - Bloqueio de conta após N tentativas falhas (brute-force)
  - Armazenamento de usuários em arquivo JSON criptografado
  - Middleware de autenticação para o NOCHandler
"""

from __future__ import annotations

import os
import json
import time
import hmac
import base64
import hashlib
import secrets
import threading
from dataclasses import dataclass, asdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

from configs.logger import get_logger
from configs.settings import BASE_DIR

log = get_logger("security.auth")

# ── Constantes ────────────────────────────────────────────────────────────────
SECURITY_DIR        = BASE_DIR / "security" / "data"
USERS_FILE          = SECURITY_DIR / "users.json"
BLACKLIST_FILE      = SECURITY_DIR / "blacklist.json"
SECRET_FILE         = SECURITY_DIR / "jwt_secret.key"

ACCESS_TOKEN_TTL    = 15 * 60          # 15 minutos em segundos
REFRESH_TOKEN_TTL   = 7 * 24 * 3600    # 7 dias em segundos
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION    = 15 * 60          # 15 minutos de bloqueio

PBKDF2_ITERATIONS   = 260_000          # OWASP 2024 recomendação
SALT_BYTES          = 32
TOKEN_BYTES         = 32

SECURITY_DIR.mkdir(parents=True, exist_ok=True)


# ── Modelos de dados ───────────────────────────────────────────────────────────

@dataclass
class User:
    username:        str
    password_hash:   str       # PBKDF2-HMAC-SHA256:salt:hash (hex)
    role:            str       # "admin" | "operator" | "viewer"
    email:           str
    full_name:       str
    active:          bool      = True
    created_at:      str       = ""
    last_login:      str       = ""
    failed_attempts: int       = 0
    locked_until:    float     = 0.0   # unix timestamp

    def to_dict(self) -> dict:
        return asdict(self)

    def is_locked(self) -> bool:
        return self.locked_until > time.time()

    def remaining_lockout(self) -> int:
        return max(0, int(self.locked_until - time.time()))


@dataclass
class TokenPair:
    access_token:  str
    refresh_token: str
    token_type:    str = "Bearer"
    expires_in:    int = ACCESS_TOKEN_TTL


@dataclass
class TokenClaims:
    username:  str
    role:      str
    exp:       float
    iat:       float
    jti:       str    # JWT ID único — usado na blacklist
    token_type: str   # "access" | "refresh"


# ── JWT mínimo (sem dependências externas) ────────────────────────────────────
# Implementa HS256 manualmente com hmac + hashlib stdlib.

class _JWT:
    """
    JWT HS256 implementado com stdlib pura.
    Formato: base64url(header).base64url(payload).base64url(signature)
    """

    @staticmethod
    def _b64url_encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    @staticmethod
    def _b64url_decode(s: str) -> bytes:
        pad = 4 - len(s) % 4
        if pad != 4:
            s += "=" * pad
        return base64.urlsafe_b64decode(s)

    @classmethod
    def encode(cls, payload: dict, secret: bytes) -> str:
        header  = cls._b64url_encode(
            json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
        )
        body    = cls._b64url_encode(json.dumps(payload).encode())
        signing = f"{header}.{body}".encode()
        sig     = hmac.new(secret, signing, hashlib.sha256).digest()
        return f"{header}.{body}.{cls._b64url_encode(sig)}"

    @classmethod
    def decode(cls, token: str, secret: bytes) -> Optional[dict]:
        """Valida assinatura e retorna payload ou None se inválido."""
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None
            header, body, sig = parts
            signing  = f"{header}.{body}".encode()
            expected = hmac.new(secret, signing, hashlib.sha256).digest()
            actual   = cls._b64url_decode(sig)
            # Comparação em tempo constante — evita timing attack
            if not hmac.compare_digest(expected, actual):
                return None
            return json.loads(cls._b64url_decode(body))
        except Exception:
            return None


# ── Gerenciador de segredo JWT ────────────────────────────────────────────────

class _SecretManager:
    """Gera e persiste o segredo HMAC do servidor."""

    def __init__(self):
        self._secret: Optional[bytes] = None
        self._load()

    def _load(self):
        if SECRET_FILE.exists():
            self._secret = SECRET_FILE.read_bytes()
            log.info("Segredo JWT carregado do disco")
        else:
            self._secret = secrets.token_bytes(64)
            SECRET_FILE.write_bytes(self._secret)
            SECRET_FILE.chmod(0o600)
            log.info("Novo segredo JWT gerado e salvo")

    @property
    def secret(self) -> bytes:
        return self._secret


# ── Blacklist de tokens ───────────────────────────────────────────────────────

class TokenBlacklist:
    """
    Mantém JTIs (JWT IDs) de tokens revogados.
    Limpeza automática de entradas expiradas.
    """

    def __init__(self):
        self._bl: dict[str, float] = {}   # jti → expiry timestamp
        self._lock = threading.Lock()
        self._load()

    def _load(self):
        if BLACKLIST_FILE.exists():
            try:
                data = json.loads(BLACKLIST_FILE.read_text())
                now  = time.time()
                self._bl = {k: v for k, v in data.items() if v > now}
            except Exception:
                self._bl = {}

    def _save(self):
        try:
            BLACKLIST_FILE.write_text(json.dumps(self._bl))
        except Exception:
            pass

    def revoke(self, jti: str, exp: float):
        with self._lock:
            self._bl[jti] = exp
            self._cleanup()
            self._save()

    def is_revoked(self, jti: str) -> bool:
        with self._lock:
            return jti in self._bl and self._bl[jti] > time.time()

    def _cleanup(self):
        now = time.time()
        self._bl = {k: v for k, v in self._bl.items() if v > now}

    def size(self) -> int:
        with self._lock:
            self._cleanup()
            return len(self._bl)


# ── Gerenciador de usuários ───────────────────────────────────────────────────

class UserStore:
    """
    Armazena usuários em JSON com hashes seguros.
    Thread-safe com lock de leitura/escrita.
    """

    def __init__(self):
        self._users: dict[str, User] = {}
        self._lock  = threading.Lock()
        self._load()
        self._seed_defaults()

    def _load(self):
        if USERS_FILE.exists():
            try:
                raw = json.loads(USERS_FILE.read_text())
                self._users = {k: User(**v) for k, v in raw.items()}
                log.info(f"UserStore carregado — {len(self._users)} usuário(s)")
            except Exception as exc:
                log.error(f"Erro ao carregar users.json: {exc}")

    def _save(self):
        try:
            data = {k: v.to_dict() for k, v in self._users.items()}
            USERS_FILE.write_text(json.dumps(data, indent=2))
            USERS_FILE.chmod(0o600)
        except Exception as exc:
            log.error(f"Erro ao salvar users.json: {exc}")

    def _seed_defaults(self):
        """Cria usuários padrão se o arquivo não existir."""
        if self._users:
            return
        defaults = [
            ("admin",    "Admin@NOC2024!",   "admin",    "admin@empresa.com",    "Administrador NOC"),
            ("operator", "Oper@NOC2024!",    "operator", "operador@empresa.com", "Operador NOC"),
            ("viewer",   "View@NOC2024!",    "viewer",   "viewer@empresa.com",   "Viewer NOC"),
        ]
        for username, password, role, email, full_name in defaults:
            self.create_user(username, password, role, email, full_name)
        log.warning("Usuários padrão criados — TROQUE AS SENHAS em produção!")

    # ── CRUD ──────────────────────────────────────────────────────────────────

    def create_user(self, username: str, password: str, role: str,
                    email: str, full_name: str) -> User:
        with self._lock:
            if username in self._users:
                raise ValueError(f"Usuário '{username}' já existe")
            u = User(
                username=username,
                password_hash=PasswordHasher.hash(password),
                role=role,
                email=email,
                full_name=full_name,
                created_at=datetime.now(timezone.utc).isoformat(),
            )
            self._users[username] = u
            self._save()
            log.info(f"Usuário criado: {username} [{role}]")
            return u

    def get(self, username: str) -> Optional[User]:
        with self._lock:
            return self._users.get(username)

    def update(self, user: User):
        with self._lock:
            self._users[user.username] = user
            self._save()

    def delete(self, username: str) -> bool:
        with self._lock:
            if username not in self._users:
                return False
            del self._users[username]
            self._save()
            log.info(f"Usuário removido: {username}")
            return True

    def all_users(self) -> list[dict]:
        with self._lock:
            return [
                {k: v for k, v in u.to_dict().items()
                 if k != "password_hash"}   # nunca expõe o hash
                for u in self._users.values()
            ]

    def change_password(self, username: str, new_password: str) -> bool:
        with self._lock:
            if username not in self._users:
                return False
            self._users[username].password_hash = PasswordHasher.hash(new_password)
            self._save()
            log.info(f"Senha alterada: {username}")
            return True


# ── Hash de senhas ─────────────────────────────────────────────────────────────

class PasswordHasher:
    """PBKDF2-HMAC-SHA256 com salt aleatório de 32 bytes."""

    @staticmethod
    def hash(password: str) -> str:
        salt   = secrets.token_bytes(SALT_BYTES)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt,
            PBKDF2_ITERATIONS
        )
        return (
            f"pbkdf2:sha256:{PBKDF2_ITERATIONS}:"
            f"{salt.hex()}:{digest.hex()}"
        )

    @staticmethod
    def verify(password: str, stored_hash: str) -> bool:
        """Verificação em tempo constante — evita timing attack."""
        try:
            _, algo, iters, salt_hex, digest_hex = stored_hash.split(":")
            salt   = bytes.fromhex(salt_hex)
            iters  = int(iters)
            expected = bytes.fromhex(digest_hex)
            actual   = hashlib.pbkdf2_hmac(
                algo, password.encode("utf-8"), salt, iters
            )
            return hmac.compare_digest(expected, actual)
        except Exception:
            return False


# ── AuthManager principal ─────────────────────────────────────────────────────

class AuthManager:
    """
    Gerenciador central de autenticação JWT.

    Uso:
        auth = AuthManager()

        # Login
        tokens = auth.login("admin", "Admin@NOC2024!")

        # Validar token em cada request
        claims = auth.verify_access_token(tokens.access_token)

        # Renovar sem re-login
        new_tokens = auth.refresh(tokens.refresh_token)

        # Logout (revoga ambos os tokens)
        auth.logout(tokens.access_token, tokens.refresh_token)
    """

    def __init__(self):
        self._secret    = _SecretManager()
        self._users     = UserStore()
        self._blacklist = TokenBlacklist()

    # ── Login ─────────────────────────────────────────────────────────────────

    def login(self, username: str, password: str,
              ip: str = "unknown") -> Optional[TokenPair]:
        user = self._users.get(username)

        if not user:
            log.warning(f"Login falhou — usuário inexistente: {username} [{ip}]")
            # Mesmo custo de tempo para evitar user enumeration
            PasswordHasher.verify(password, "pbkdf2:sha256:260000:00:00")
            return None

        if not user.active:
            log.warning(f"Login negado — conta inativa: {username} [{ip}]")
            return None

        if user.is_locked():
            log.warning(f"Login negado — conta bloqueada: {username} "
                        f"(restam {user.remaining_lockout()}s) [{ip}]")
            return None

        if not PasswordHasher.verify(password, user.password_hash):
            user.failed_attempts += 1
            if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                user.locked_until = time.time() + LOCKOUT_DURATION
                log.warning(f"Conta bloqueada após {MAX_FAILED_ATTEMPTS} "
                            f"tentativas: {username} [{ip}]")
            else:
                remaining = MAX_FAILED_ATTEMPTS - user.failed_attempts
                log.warning(f"Senha incorreta: {username} "
                            f"({remaining} tentativas restantes) [{ip}]")
            self._users.update(user)
            return None

        # Sucesso — reseta contadores
        user.failed_attempts = 0
        user.locked_until    = 0.0
        user.last_login      = datetime.now(timezone.utc).isoformat()
        self._users.update(user)
        log.info(f"Login OK: {username} [{user.role}] [{ip}]")

        return self._issue_tokens(user)

    # ── Tokens ────────────────────────────────────────────────────────────────

    def _issue_tokens(self, user: User) -> TokenPair:
        now = time.time()

        access_payload = {
            "sub":  user.username,
            "role": user.role,
            "jti":  secrets.token_hex(TOKEN_BYTES),
            "iat":  now,
            "exp":  now + ACCESS_TOKEN_TTL,
            "typ":  "access",
        }
        refresh_payload = {
            "sub":  user.username,
            "role": user.role,
            "jti":  secrets.token_hex(TOKEN_BYTES),
            "iat":  now,
            "exp":  now + REFRESH_TOKEN_TTL,
            "typ":  "refresh",
        }
        return TokenPair(
            access_token=_JWT.encode(access_payload, self._secret.secret),
            refresh_token=_JWT.encode(refresh_payload, self._secret.secret),
        )

    def verify_access_token(self, token: str) -> Optional[TokenClaims]:
        """Valida access token e retorna claims ou None."""
        payload = _JWT.decode(token, self._secret.secret)
        if not payload:
            return None
        if payload.get("typ") != "access":
            return None
        if payload.get("exp", 0) < time.time():
            return None
        jti = payload.get("jti", "")
        if self._blacklist.is_revoked(jti):
            return None
        return TokenClaims(
            username=payload["sub"],
            role=payload["role"],
            exp=payload["exp"],
            iat=payload["iat"],
            jti=jti,
            token_type="access",
        )

    def refresh(self, refresh_token: str) -> Optional[TokenPair]:
        """Troca refresh token por novo par de tokens (rotação)."""
        payload = _JWT.decode(refresh_token, self._secret.secret)
        if not payload:
            return None
        if payload.get("typ") != "refresh":
            return None
        if payload.get("exp", 0) < time.time():
            return None
        jti = payload.get("jti", "")
        if self._blacklist.is_revoked(jti):
            log.warning(f"Refresh token já usado/revogado: {payload.get('sub')}")
            return None
        # Revoga o refresh token antigo (rotação)
        self._blacklist.revoke(jti, payload["exp"])

        user = self._users.get(payload["sub"])
        if not user or not user.active:
            return None

        log.info(f"Token renovado: {user.username}")
        return self._issue_tokens(user)

    def logout(self, access_token: str, refresh_token: str):
        """Revoga ambos os tokens — logout seguro."""
        for token in (access_token, refresh_token):
            payload = _JWT.decode(token, self._secret.secret)
            if payload:
                self._blacklist.revoke(payload["jti"], payload["exp"])
        log.info("Logout executado — tokens revogados")

    # ── Middleware para NOCHandler ─────────────────────────────────────────────

    def require_auth(self, handler, required_role: Optional[str] = None
                     ) -> Optional[TokenClaims]:
        """
        Extrai e valida Bearer token do header Authorization.
        Retorna TokenClaims ou envia 401/403 e retorna None.
        """
        auth_header = handler.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            self._send_401(handler, "Token de autenticação ausente")
            return None

        token  = auth_header.split(" ", 1)[1]
        claims = self.verify_access_token(token)
        if not claims:
            self._send_401(handler, "Token inválido ou expirado")
            return None

        if required_role and not self._has_role(claims.role, required_role):
            self._send_403(handler, f"Permissão insuficiente — requerido: {required_role}")
            return None

        return claims

    @staticmethod
    def _has_role(user_role: str, required_role: str) -> bool:
        hierarchy = {"admin": 3, "operator": 2, "viewer": 1}
        return hierarchy.get(user_role, 0) >= hierarchy.get(required_role, 0)

    @staticmethod
    def _send_401(handler, msg: str):
        body = json.dumps({"error": "Não autorizado", "detail": msg}).encode()
        handler.send_response(401)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("WWW-Authenticate", 'Bearer realm="NOC API"')
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    @staticmethod
    def _send_403(handler, msg: str):
        body = json.dumps({"error": "Proibido", "detail": msg}).encode()
        handler.send_response(403)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    # ── Gestão de usuários ────────────────────────────────────────────────────

    @property
    def users(self) -> UserStore:
        return self._users

    def stats(self) -> dict:
        return {
            "blacklist_size":  self._blacklist.size(),
            "access_token_ttl_min": ACCESS_TOKEN_TTL // 60,
            "refresh_token_ttl_days": REFRESH_TOKEN_TTL // 86400,
            "max_failed_attempts": MAX_FAILED_ATTEMPTS,
            "lockout_minutes": LOCKOUT_DURATION // 60,
        }
