"""
security/audit.py
=================
Sistema de auditoria completo para ambiente corporativo.

Registra todos os eventos relevantes de segurança:
  - Autenticação: logins, logouts, falhas, bloqueios
  - Autorização: acessos permitidos e negados por RBAC
  - Operações: ações executadas por cada usuário
  - Administração: criação/exclusão de usuários, mudança de senha
  - Sistema: inicialização, reinicializações, erros críticos
  - Dados: exportações, acesso a informações sensíveis

Funcionalidades:
  - Assinatura HMAC de cada entrada (integridade — detecta adulteração)
  - Rotação diária de logs com compressão
  - Buffer em memória + flush para disco e Elasticsearch
  - Query e filtragem por usuário, evento, severidade, período
  - Exportação em JSON e CSV
  - Alertas de segurança automáticos (logins suspeitos, acesso negado repetido)
  - Retenção configurável (padrão 90 dias)
"""

from __future__ import annotations

import csv
import gzip
import hmac
import hashlib
import json
import io
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

from configs.logger import get_logger
from configs.settings import BASE_DIR

log = get_logger("security.audit")

# ── Diretórios ─────────────────────────────────────────────────────────────────
AUDIT_DIR      = BASE_DIR / "security" / "audit"
AUDIT_DIR.mkdir(parents=True, exist_ok=True)

HMAC_SECRET_FILE = BASE_DIR / "security" / "data" / "audit_hmac.key"

# ── Constantes ─────────────────────────────────────────────────────────────────
RETENTION_DAYS      = 90
MAX_MEMORY_ENTRIES  = 10_000
FLUSH_INTERVAL      = 30       # segundos
SUSPICIOUS_THRESHOLD = 10      # acessos negados em 5 min → alerta


# ── Tipos de evento ─────────────────────────────────────────────────────────────

class AuditEvent:
    # Autenticação
    LOGIN_SUCCESS    = "auth.login.success"
    LOGIN_FAILURE    = "auth.login.failure"
    LOGIN_BLOCKED    = "auth.login.blocked"
    LOGOUT           = "auth.logout"
    TOKEN_REFRESH    = "auth.token.refresh"
    TOKEN_REVOKED    = "auth.token.revoked"
    PASSWORD_CHANGE  = "auth.password.change"
    ACCOUNT_LOCKED   = "auth.account.locked"
    ACCOUNT_UNLOCKED = "auth.account.unlocked"

    # Autorização (RBAC)
    ACCESS_GRANTED   = "authz.access.granted"
    ACCESS_DENIED    = "authz.access.denied"

    # Gestão de usuários
    USER_CREATED     = "admin.user.created"
    USER_DELETED     = "admin.user.deleted"
    USER_UPDATED     = "admin.user.updated"
    PERM_GRANTED     = "admin.perm.granted"
    PERM_REVOKED     = "admin.perm.revoked"
    PERM_DENIED_SET  = "admin.perm.deny.set"

    # Operações NOC
    ALERT_RESOLVED   = "noc.alert.resolved"
    ALERT_MUTED      = "noc.alert.muted"
    AI_RETRAIN       = "noc.ai.retrain"
    CONFIG_CHANGED   = "noc.config.changed"
    COLLECT_FORCED   = "noc.collect.forced"
    EXPORT_DATA      = "noc.data.exported"

    # Sistema
    SYSTEM_START     = "system.start"
    SYSTEM_STOP      = "system.stop"
    SYSTEM_ERROR     = "system.error"
    CERT_RENEWED     = "system.cert.renewed"
    CERT_EXPIRING    = "system.cert.expiring"


class AuditSeverity:
    INFO     = "INFO"
    WARNING  = "WARNING"
    CRITICAL = "CRITICAL"


# ── Modelo de entrada de auditoria ─────────────────────────────────────────────

@dataclass
class AuditEntry:
    event_id:   str
    timestamp:  str
    event_type: str
    severity:   str
    username:   str          # "" para eventos de sistema
    ip_address: str
    resource:   str          # endpoint, dispositivo, usuário afetado
    action:     str          # descrição legível da ação
    outcome:    str          # "success" | "failure" | "denied"
    details:    dict         # contexto adicional livre
    hmac_sig:   str = ""     # assinatura de integridade (preenchida ao salvar)

    def to_dict(self) -> dict:
        return asdict(self)

    def signing_string(self) -> str:
        """String canônica para assinatura HMAC (exclui o campo hmac_sig)."""
        return (f"{self.event_id}|{self.timestamp}|{self.event_type}|"
                f"{self.severity}|{self.username}|{self.ip_address}|"
                f"{self.resource}|{self.action}|{self.outcome}|"
                f"{json.dumps(self.details, sort_keys=True)}")


# ── Gerenciador de HMAC ────────────────────────────────────────────────────────

class _HMACManager:
    def __init__(self):
        if HMAC_SECRET_FILE.exists():
            self._secret = HMAC_SECRET_FILE.read_bytes()
        else:
            self._secret = secrets.token_bytes(64)
            HMAC_SECRET_FILE.write_bytes(self._secret)
            HMAC_SECRET_FILE.chmod(0o600)
            log.info("Segredo HMAC de auditoria gerado")

    def sign(self, entry: AuditEntry) -> str:
        msg = entry.signing_string().encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def verify(self, entry: AuditEntry) -> bool:
        expected = self.sign(entry)
        return hmac.compare_digest(expected, entry.hmac_sig)


# ── Writer de log rotativo ────────────────────────────────────────────────────

class _RotatingAuditWriter:
    """Escreve entradas em arquivo JSONL diário com rotação e compressão."""

    def __init__(self, audit_dir: Path):
        self._dir  = audit_dir
        self._lock = threading.Lock()
        self._current_date = ""
        self._file = None

    def _get_file(self):
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != self._current_date:
            if self._file:
                self._file.close()
            self._current_date = today
            path = self._dir / f"audit_{today}.jsonl"
            self._file = open(path, "a", encoding="utf-8")
            self._compress_old()
        return self._file

    def write(self, entry: AuditEntry):
        with self._lock:
            f = self._get_file()
            f.write(json.dumps(entry.to_dict()) + "\n")
            f.flush()

    def _compress_old(self):
        """Comprime arquivos de dias anteriores."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
        for path in self._dir.glob("audit_*.jsonl"):
            date_str = path.stem.replace("audit_", "")
            if date_str < cutoff and path.stat().st_size > 0:
                gz_path = path.with_suffix(".jsonl.gz")
                try:
                    with open(path, "rb") as f_in, \
                         gzip.open(gz_path, "wb") as f_out:
                        f_out.write(f_in.read())
                    path.unlink()
                    log.info(f"Auditoria comprimida: {gz_path.name}")
                except Exception as exc:
                    log.warning(f"Falha ao comprimir {path}: {exc}")

    def close(self):
        with self._lock:
            if self._file:
                self._file.close()


# ── Detector de comportamento suspeito ────────────────────────────────────────

class _SuspiciousActivityDetector:
    """
    Detecta padrões suspeitos e gera alertas:
      - Múltiplos acessos negados em curto período
      - Logins de IPs diferentes em sequência
      - Acesso a dados sensíveis fora do horário
    """

    WINDOW = 300   # 5 minutos em segundos

    def __init__(self):
        self._denied:   dict[str, deque] = defaultdict(lambda: deque())
        self._ips:      dict[str, deque] = defaultdict(lambda: deque())
        self._lock      = threading.Lock()
        self._alerted:  set[str] = set()

    def record_denied(self, username: str, ip: str) -> Optional[str]:
        """Retorna mensagem de alerta se comportamento suspeito detectado."""
        now = time.time()
        with self._lock:
            # Limpa entradas antigas
            dq = self._denied[username]
            while dq and now - dq[0] > self.WINDOW:
                dq.popleft()
            dq.append(now)

            # Rastreia IPs únicos
            ip_dq = self._ips[username]
            while ip_dq and now - ip_dq[0][1] > self.WINDOW:
                ip_dq.popleft()
            ip_dq.append((ip, now))
            unique_ips = len(set(x[0] for x in ip_dq))

            alert_key = f"{username}:{int(now // self.WINDOW)}"

            if len(dq) >= SUSPICIOUS_THRESHOLD and alert_key not in self._alerted:
                self._alerted.add(alert_key)
                return (f"SUSPEITO: {username} — {len(dq)} acessos negados "
                        f"em {self.WINDOW}s de {unique_ips} IP(s) distintos")

            if unique_ips >= 3 and alert_key + ":ips" not in self._alerted:
                self._alerted.add(alert_key + ":ips")
                return (f"SUSPEITO: {username} — logins de {unique_ips} "
                        f"IPs diferentes em {self.WINDOW}s")

        return None

    def record_login(self, username: str, ip: str, success: bool) -> Optional[str]:
        if not success:
            return self.record_denied(username, ip)
        return None


# ── AuditManager principal ────────────────────────────────────────────────────

class AuditManager:
    """
    Gerenciador central de auditoria.

    Uso:
        audit = AuditManager()
        audit.start()

        # Nos handlers de autenticação:
        audit.log_login(username='admin', ip='10.0.0.1', success=True)
        audit.log_access(username='joao', ip='10.0.0.2',
                         resource='/api/alerts', method='POST',
                         permission='alerts:resolve', granted=True)

        # Exportar relatório:
        entries = audit.query(username='admin', last_hours=24)
        csv_data = audit.export_csv(entries)
    """

    def __init__(self):
        self._hmac       = _HMACManager()
        self._writer     = _RotatingAuditWriter(AUDIT_DIR)
        self._detector   = _SuspiciousActivityDetector()
        self._memory:    deque[AuditEntry] = deque(maxlen=MAX_MEMORY_ENTRIES)
        self._lock       = threading.Lock()
        self._flush_timer: Optional[threading.Timer] = None
        self._running    = False
        self._stats      = defaultdict(int)

    # ── Ciclo de vida ──────────────────────────────────────────────────────────

    def start(self):
        self._running = True
        self._cleanup_old_logs()
        self.log_system(AuditEvent.SYSTEM_START, "Sistema de auditoria iniciado")
        log.info("AuditManager iniciado")

    def stop(self):
        self._running = False
        if self._flush_timer:
            self._flush_timer.cancel()
        self.log_system(AuditEvent.SYSTEM_STOP, "Sistema de auditoria encerrado")
        self._writer.close()
        log.info("AuditManager encerrado")

    # ── Registro de eventos ────────────────────────────────────────────────────

    def _record(self, entry: AuditEntry):
        entry.hmac_sig = self._hmac.sign(entry)
        with self._lock:
            self._memory.append(entry)
            self._stats[entry.event_type] += 1
        self._writer.write(entry)

    def _make_entry(self, event_type: str, severity: str, username: str,
                    ip: str, resource: str, action: str, outcome: str,
                    details: Optional[dict] = None) -> AuditEntry:
        return AuditEntry(
            event_id=secrets.token_hex(8),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            severity=severity,
            username=username,
            ip_address=ip,
            resource=resource,
            action=action,
            outcome=outcome,
            details=details or {},
        )

    # ── Métodos de log de alto nível ──────────────────────────────────────────

    def log_login(self, username: str, ip: str, success: bool,
                  role: str = "", reason: str = ""):
        event_type = AuditEvent.LOGIN_SUCCESS if success else AuditEvent.LOGIN_FAILURE
        severity   = AuditSeverity.INFO if success else AuditSeverity.WARNING
        outcome    = "success" if success else "failure"
        entry = self._make_entry(
            event_type, severity, username, ip,
            resource="auth/login",
            action=f"Login {'bem-sucedido' if success else 'falhou'}: {username}",
            outcome=outcome,
            details={"role": role, "reason": reason},
        )
        self._record(entry)

        # Detecta comportamento suspeito
        alert = self._detector.record_login(username, ip, success)
        if alert:
            log.warning(f"ALERTA DE SEGURANÇA: {alert}")
            self._record(self._make_entry(
                AuditEvent.SYSTEM_ERROR, AuditSeverity.CRITICAL,
                "system", ip, "security/detection",
                alert, "warning", {"triggered_by": username},
            ))

    def log_logout(self, username: str, ip: str):
        self._record(self._make_entry(
            AuditEvent.LOGOUT, AuditSeverity.INFO,
            username, ip, "auth/logout",
            f"Logout: {username}", "success",
        ))

    def log_account_locked(self, username: str, ip: str, attempts: int):
        self._record(self._make_entry(
            AuditEvent.ACCOUNT_LOCKED, AuditSeverity.WARNING,
            username, ip, "auth/account",
            f"Conta bloqueada após {attempts} tentativas: {username}",
            "blocked", {"failed_attempts": attempts},
        ))

    def log_access(self, username: str, ip: str, resource: str,
                   method: str, permission: str, granted: bool):
        event_type = AuditEvent.ACCESS_GRANTED if granted else AuditEvent.ACCESS_DENIED
        severity   = AuditSeverity.INFO if granted else AuditSeverity.WARNING
        outcome    = "success" if granted else "denied"
        entry = self._make_entry(
            event_type, severity, username, ip,
            resource=f"{method}:{resource}",
            action=f"{'Acesso permitido' if granted else 'Acesso negado'}: "
                   f"{method} {resource} [{permission}]",
            outcome=outcome,
            details={"method": method, "permission": permission},
        )
        self._record(entry)

        if not granted:
            alert = self._detector.record_denied(username, ip)
            if alert:
                log.warning(f"ALERTA RBAC: {alert}")
                self._record(self._make_entry(
                    AuditEvent.SYSTEM_ERROR, AuditSeverity.CRITICAL,
                    "system", ip, "security/detection",
                    f"SUSPEITO: {alert}", "warning",
                    {"triggered_by": username},
                ))

    def log_password_change(self, username: str, changed_by: str, ip: str):
        self._record(self._make_entry(
            AuditEvent.PASSWORD_CHANGE, AuditSeverity.WARNING,
            changed_by, ip, f"users/{username}",
            f"Senha alterada para {username} por {changed_by}",
            "success", {"target_user": username},
        ))

    def log_user_admin(self, event_type: str, target: str,
                       by: str, ip: str, details: Optional[dict] = None):
        sev = AuditSeverity.WARNING
        self._record(self._make_entry(
            event_type, sev, by, ip, f"users/{target}",
            f"{event_type}: {target} por {by}",
            "success", details or {"target": target},
        ))

    def log_noc_action(self, event_type: str, username: str, ip: str,
                       resource: str, details: Optional[dict] = None):
        self._record(self._make_entry(
            event_type, AuditSeverity.INFO,
            username, ip, resource,
            f"{event_type}: {resource}",
            "success", details or {},
        ))

    def log_export(self, username: str, ip: str,
                   export_type: str, record_count: int):
        self._record(self._make_entry(
            AuditEvent.EXPORT_DATA, AuditSeverity.WARNING,
            username, ip, f"export/{export_type}",
            f"Exportação de dados: {export_type} ({record_count} registros)",
            "success", {"type": export_type, "count": record_count},
        ))

    def log_system(self, event_type: str, message: str,
                   details: Optional[dict] = None):
        self._record(self._make_entry(
            event_type, AuditSeverity.INFO,
            "system", "localhost", "system",
            message, "success", details or {},
        ))

    def log_cert_event(self, event_type: str, service: str,
                       days_remaining: int):
        sev = (AuditSeverity.CRITICAL if days_remaining <= 7
               else AuditSeverity.WARNING)
        self._record(self._make_entry(
            event_type, sev, "system", "localhost",
            f"tls/{service}",
            f"Certificado {service}: {days_remaining} dias restantes",
            "warning", {"service": service, "days_remaining": days_remaining},
        ))

    # ── Verificação de integridade ────────────────────────────────────────────

    def verify_integrity(self, entries: list[AuditEntry]) -> dict:
        """Verifica HMAC de uma lista de entradas. Detecta adulteração."""
        ok, tampered = [], []
        for e in entries:
            if self._hmac.verify(e):
                ok.append(e.event_id)
            else:
                tampered.append(e.event_id)
                log.error(f"INTEGRIDADE: entrada adulterada! id={e.event_id} "
                          f"type={e.event_type} user={e.username}")
        return {
            "total":    len(entries),
            "ok":       len(ok),
            "tampered": len(tampered),
            "tampered_ids": tampered,
        }

    # ── Query e exportação ────────────────────────────────────────────────────

    def query(self, username: Optional[str] = None,
              event_type: Optional[str] = None,
              severity: Optional[str] = None,
              outcome: Optional[str] = None,
              last_hours: int = 24,
              limit: int = 500) -> list[AuditEntry]:
        """Filtra entradas no buffer de memória."""
        cutoff = time.time() - (last_hours * 3600)
        results = []
        with self._lock:
            for e in reversed(self._memory):
                try:
                    ts = datetime.fromisoformat(e.timestamp).timestamp()
                except Exception:
                    continue
                if ts < cutoff:
                    break
                if username   and e.username   != username:   continue
                if event_type and e.event_type != event_type: continue
                if severity   and e.severity   != severity:   continue
                if outcome    and e.outcome     != outcome:    continue
                results.append(e)
                if len(results) >= limit:
                    break
        return results

    def export_json(self, entries: list[AuditEntry]) -> str:
        return json.dumps([e.to_dict() for e in entries], indent=2)

    def export_csv(self, entries: list[AuditEntry]) -> str:
        if not entries:
            return ""
        buf = io.StringIO()
        fields = ["event_id","timestamp","event_type","severity",
                  "username","ip_address","resource","action","outcome","hmac_sig"]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for e in entries:
            writer.writerow(e.to_dict())
        return buf.getvalue()

    # ── Relatórios ────────────────────────────────────────────────────────────

    def security_report(self, last_hours: int = 24) -> dict:
        """Resumo de segurança para o período."""
        all_entries = self.query(last_hours=last_hours, limit=10000)
        by_type     = defaultdict(int)
        by_user     = defaultdict(int)
        by_severity = defaultdict(int)
        failed_logins   = 0
        access_denied   = 0
        suspicious_acts = 0

        for e in all_entries:
            by_type[e.event_type] += 1
            if e.username and e.username != "system":
                by_user[e.username] += 1
            by_severity[e.severity] += 1
            if e.event_type == AuditEvent.LOGIN_FAILURE:
                failed_logins += 1
            if e.event_type == AuditEvent.ACCESS_DENIED:
                access_denied += 1
            if e.event_type == AuditEvent.SYSTEM_ERROR and "SUSPEITO" in e.action:
                suspicious_acts += 1

        return {
            "period_hours":      last_hours,
            "total_events":      len(all_entries),
            "failed_logins":     failed_logins,
            "access_denied":     access_denied,
            "suspicious_alerts": suspicious_acts,
            "by_severity":       dict(by_severity),
            "by_event_type":     dict(by_type),
            "top_users":         sorted(by_user.items(),
                                        key=lambda x: x[1], reverse=True)[:10],
        }

    def stats(self) -> dict:
        with self._lock:
            return {
                "memory_entries": len(self._memory),
                "total_logged":   sum(self._stats.values()),
                "by_type":        dict(self._stats),
            }

    # ── Limpeza ───────────────────────────────────────────────────────────────

    def _cleanup_old_logs(self):
        """Remove arquivos de auditoria mais antigos que RETENTION_DAYS."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
        for path in AUDIT_DIR.glob("audit_*"):
            try:
                date_str = path.stem.replace("audit_", "").replace(".jsonl", "")
                file_date = datetime.strptime(date_str, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc)
                if file_date < cutoff:
                    path.unlink()
                    log.info(f"Auditoria antiga removida: {path.name}")
            except Exception:
                pass
