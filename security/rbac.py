"""
security/rbac.py
================
Controle de Acesso Baseado em Papéis (RBAC) para a NOC API.

Papéis:
  - admin    → acesso total (leitura, escrita, gestão de usuários, configuração)
  - operator → leitura + ações operacionais (resolver alertas, forçar coleta)
  - viewer   → somente leitura (dashboards, métricas, relatórios)

Permissões por recurso:
  Recurso               admin   operator   viewer
  ─────────────────────────────────────────────────
  switches:read           ✓        ✓         ✓
  switches:export         ✓        ✓         ✗
  alerts:read             ✓        ✓         ✓
  alerts:resolve          ✓        ✓         ✗
  ai:read                 ✓        ✓         ✓
  ai:retrain              ✓        ✗         ✗
  users:read              ✓        ✗         ✗
  users:write             ✓        ✗         ✗
  config:read             ✓        ✓         ✗
  config:write            ✓        ✗         ✗
  audit:read              ✓        ✗         ✗
  system:restart          ✓        ✗         ✗

Suporte a permissões customizadas por usuário (override do papel).
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from configs.logger import get_logger
from configs.settings import BASE_DIR

log = get_logger("security.rbac")

SECURITY_DIR  = BASE_DIR / "security" / "data"
SECURITY_DIR.mkdir(parents=True, exist_ok=True)
CUSTOM_PERMS_FILE = SECURITY_DIR / "custom_permissions.json"


# ── Permissões disponíveis ────────────────────────────────────────────────────

class Permission:
    """Constantes de permissão — evita strings mágicas."""

    # Switches / Infraestrutura
    SWITCHES_READ    = "switches:read"
    SWITCHES_EXPORT  = "switches:export"
    SNMP_READ        = "snmp:read"
    PING_READ        = "ping:read"

    # Alertas
    ALERTS_READ      = "alerts:read"
    ALERTS_RESOLVE   = "alerts:resolve"
    ALERTS_MUTE      = "alerts:mute"

    # IA
    AI_READ          = "ai:read"
    AI_RETRAIN       = "ai:retrain"
    AI_SCORES_READ   = "ai:scores:read"

    # Usuários
    USERS_READ       = "users:read"
    USERS_WRITE      = "users:write"
    USERS_DELETE     = "users:delete"

    # Configuração
    CONFIG_READ      = "config:read"
    CONFIG_WRITE     = "config:write"
    THRESHOLDS_WRITE = "config:thresholds:write"

    # Auditoria
    AUDIT_READ       = "audit:read"
    AUDIT_EXPORT     = "audit:export"

    # Sistema
    SYSTEM_HEALTH    = "system:health"
    SYSTEM_STATS     = "system:stats"
    SYSTEM_RESTART   = "system:restart"
    SYSTEM_COLLECT   = "system:collect"     # forçar ciclo de coleta

    @classmethod
    def all(cls) -> set[str]:
        return {v for k, v in cls.__dict__.items()
                if isinstance(v, str) and ":" in v}


# ── Definição de papéis ───────────────────────────────────────────────────────

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": Permission.all(),   # admin tem TODAS as permissões

    "operator": {
        Permission.SWITCHES_READ,
        Permission.SWITCHES_EXPORT,
        Permission.SNMP_READ,
        Permission.PING_READ,
        Permission.ALERTS_READ,
        Permission.ALERTS_RESOLVE,
        Permission.ALERTS_MUTE,
        Permission.AI_READ,
        Permission.AI_SCORES_READ,
        Permission.CONFIG_READ,
        Permission.SYSTEM_HEALTH,
        Permission.SYSTEM_STATS,
        Permission.SYSTEM_COLLECT,
    },

    "viewer": {
        Permission.SWITCHES_READ,
        Permission.SNMP_READ,
        Permission.PING_READ,
        Permission.ALERTS_READ,
        Permission.AI_READ,
        Permission.AI_SCORES_READ,
        Permission.SYSTEM_HEALTH,
        Permission.SYSTEM_STATS,
    },
}

# Mapeamento endpoint → permissão requerida
ENDPOINT_PERMISSIONS: dict[str, str] = {
    # GET endpoints
    "GET:/api/health":              Permission.SYSTEM_HEALTH,
    "GET:/api/switches":            Permission.SWITCHES_READ,
    "GET:/api/switches/*":          Permission.SWITCHES_READ,
    "GET:/api/alerts":              Permission.ALERTS_READ,
    "GET:/api/ai/anomalies":        Permission.AI_READ,
    "GET:/api/ai/predictions":      Permission.AI_READ,
    "GET:/api/ping":                Permission.PING_READ,
    "GET:/api/stats":               Permission.SYSTEM_STATS,
    "GET:/api/users":               Permission.USERS_READ,
    "GET:/api/config":              Permission.CONFIG_READ,
    "GET:/api/audit":               Permission.AUDIT_READ,

    # POST / ação endpoints
    "POST:/api/resolve/*":          Permission.ALERTS_RESOLVE,
    "POST:/api/alerts/mute/*":      Permission.ALERTS_MUTE,
    "POST:/api/users":              Permission.USERS_WRITE,
    "POST:/api/users/*/password":   Permission.USERS_WRITE,
    "POST:/api/config":             Permission.CONFIG_WRITE,
    "POST:/api/ai/retrain":         Permission.AI_RETRAIN,
    "POST:/api/system/collect":     Permission.SYSTEM_COLLECT,
    "POST:/api/system/restart":     Permission.SYSTEM_RESTART,

    # DELETE
    "DELETE:/api/users/*":          Permission.USERS_DELETE,
}


# ── Modelos ───────────────────────────────────────────────────────────────────

@dataclass
class AccessDecision:
    allowed:    bool
    username:   str
    role:       str
    permission: str
    resource:   str
    reason:     str
    custom:     bool = False   # True se veio de permissão customizada


@dataclass
class RoleInfo:
    name:        str
    permissions: list[str]
    description: str
    user_count:  int = 0


# ── RBAC Engine ───────────────────────────────────────────────────────────────

class RBACEngine:
    """
    Motor de decisão de acesso RBAC.

    Uso:
        rbac = RBACEngine()

        decision = rbac.check(
            username='joao',
            role='operator',
            permission=Permission.ALERTS_RESOLVE
        )
        if not decision.allowed:
            return 403
    """

    def __init__(self):
        self._custom: dict[str, set[str]] = {}   # username → extra permissions
        self._denied: dict[str, set[str]] = {}   # username → denied permissions
        self._lock   = threading.Lock()
        self._load_custom()

    # ── Persistência ─────────────────────────────────────────────────────────

    def _load_custom(self):
        if CUSTOM_PERMS_FILE.exists():
            try:
                data = json.loads(CUSTOM_PERMS_FILE.read_text())
                self._custom = {k: set(v) for k, v in data.get("grant", {}).items()}
                self._denied = {k: set(v) for k, v in data.get("deny",  {}).items()}
                log.info(f"Permissões customizadas carregadas — "
                         f"{len(self._custom)} usuários com grants")
            except Exception as exc:
                log.warning(f"Erro ao carregar permissões customizadas: {exc}")

    def _save_custom(self):
        data = {
            "grant": {k: list(v) for k, v in self._custom.items()},
            "deny":  {k: list(v) for k, v in self._denied.items()},
        }
        CUSTOM_PERMS_FILE.write_text(json.dumps(data, indent=2))

    # ── Decisão de acesso ─────────────────────────────────────────────────────

    def check(self, username: str, role: str,
              permission: str) -> AccessDecision:
        """
        Verifica se username/role tem a permissão solicitada.
        Ordem de avaliação:
          1. Deny explícito (customizado) → bloqueia sempre
          2. Grant explícito (customizado) → permite
          3. Permissões do papel → decide
        """
        base = f"user={username} role={role} perm={permission}"

        with self._lock:
            # 1. Deny explícito tem prioridade máxima
            if permission in self._denied.get(username, set()):
                log.warning(f"RBAC DENY (explícito): {base}")
                return AccessDecision(
                    allowed=False, username=username, role=role,
                    permission=permission, resource=permission,
                    reason="Permissão explicitamente negada para este usuário",
                    custom=True,
                )

            # 2. Grant explícito
            if permission in self._custom.get(username, set()):
                log.debug(f"RBAC ALLOW (customizado): {base}")
                return AccessDecision(
                    allowed=True, username=username, role=role,
                    permission=permission, resource=permission,
                    reason=f"Permissão concedida individualmente",
                    custom=True,
                )

            # 3. Papel base
            role_perms = ROLE_PERMISSIONS.get(role, set())
            if permission in role_perms:
                log.debug(f"RBAC ALLOW (papel): {base}")
                return AccessDecision(
                    allowed=True, username=username, role=role,
                    permission=permission, resource=permission,
                    reason=f"Permitido pelo papel '{role}'",
                )

            log.warning(f"RBAC DENY (papel): {base}")
            return AccessDecision(
                allowed=False, username=username, role=role,
                permission=permission, resource=permission,
                reason=f"Papel '{role}' não tem permissão '{permission}'",
            )

    def check_endpoint(self, username: str, role: str,
                       method: str, path: str) -> AccessDecision:
        """
        Verifica acesso a um endpoint HTTP.
        Suporta wildcards no mapeamento (ex: /api/switches/*).
        """
        perm = self._resolve_endpoint_permission(method, path)
        if perm is None:
            # Endpoint sem mapeamento → nega por padrão (fail-safe)
            return AccessDecision(
                allowed=False, username=username, role=role,
                permission="unknown", resource=f"{method}:{path}",
                reason="Endpoint sem mapeamento de permissão (negado por padrão)",
            )
        return self.check(username, role, perm)

    @staticmethod
    def _resolve_endpoint_permission(method: str, path: str) -> Optional[str]:
        """Resolve permissão para método+path com suporte a wildcards."""
        key_exact = f"{method}:{path}"
        if key_exact in ENDPOINT_PERMISSIONS:
            return ENDPOINT_PERMISSIONS[key_exact]

        # Tenta match com wildcard (*)
        for pattern, perm in ENDPOINT_PERMISSIONS.items():
            if "*" not in pattern:
                continue
            pat_method, pat_path = pattern.split(":", 1)
            if pat_method != method:
                continue
            prefix = pat_path.split("*")[0]
            suffix = pat_path.split("*")[1] if len(pat_path.split("*")) > 1 else ""
            if path.startswith(prefix) and path.endswith(suffix):
                return perm

        return None

    # ── Gestão de permissões customizadas ─────────────────────────────────────

    def grant(self, username: str, permission: str):
        """Concede permissão extra a um usuário específico."""
        if permission not in Permission.all():
            raise ValueError(f"Permissão desconhecida: {permission}")
        with self._lock:
            self._custom.setdefault(username, set()).add(permission)
            self._denied.get(username, set()).discard(permission)
            self._save_custom()
        log.info(f"RBAC grant: {username} ← {permission}")

    def revoke_custom(self, username: str, permission: str):
        """Remove permissão customizada de um usuário."""
        with self._lock:
            self._custom.get(username, set()).discard(permission)
            self._save_custom()
        log.info(f"RBAC revoke custom: {username} ✗ {permission}")

    def deny(self, username: str, permission: str):
        """Nega explicitamente permissão (override do papel)."""
        with self._lock:
            self._denied.setdefault(username, set()).add(permission)
            self._custom.get(username, set()).discard(permission)
            self._save_custom()
        log.info(f"RBAC deny: {username} ✗ {permission}")

    # ── Consultas ─────────────────────────────────────────────────────────────

    def effective_permissions(self, username: str, role: str) -> set[str]:
        """Retorna conjunto de permissões efetivas para o usuário."""
        base   = set(ROLE_PERMISSIONS.get(role, set()))
        custom = self._custom.get(username, set())
        denied = self._denied.get(username, set())
        return (base | custom) - denied

    def roles_info(self) -> list[RoleInfo]:
        return [
            RoleInfo(
                name=role,
                permissions=sorted(perms),
                description={
                    "admin":    "Acesso total — gestão de usuários e configuração",
                    "operator": "Operação — monitoramento e resolução de alertas",
                    "viewer":   "Leitura — visualização de dashboards e métricas",
                }.get(role, ""),
            )
            for role, perms in ROLE_PERMISSIONS.items()
        ]

    def diff_roles(self, role_a: str, role_b: str) -> dict:
        """Mostra diferença de permissões entre dois papéis."""
        a = ROLE_PERMISSIONS.get(role_a, set())
        b = ROLE_PERMISSIONS.get(role_b, set())
        return {
            f"only_in_{role_a}": sorted(a - b),
            f"only_in_{role_b}": sorted(b - a),
            "shared":            sorted(a & b),
        }
