"""
alerts/telegram_alert.py
========================
Sistema completo de alertas inteligentes com suporte a múltiplos canais.

Canais implementados:
  - Telegram (Bot API via HTTP puro)
  - Email (SMTP via smtplib stdlib)

Funcionalidades:
  - Classificação de severidade: INFO / WARNING / CRITICAL
  - Cooldown por dispositivo+tipo (evita flood)
  - Escalonamento automático: Warning → Critical após N minutos sem resolução
  - Deduplicação: mesmo alerta não reenviado dentro da janela
  - Fila thread-safe com worker assíncrono
  - Histórico de alertas enviados (últimos 500)
  - Modo dry-run para testes sem envio real
  - Formatação rica com emojis e seções estruturadas
"""

from __future__ import annotations

import smtplib
import ssl
import json
import time
import queue
import threading
import urllib.request
import urllib.parse
import urllib.error
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from collections import deque
from typing import Optional

from configs.logger import get_logger
from configs.settings import (
    TELEGRAM_TOKEN, TELEGRAM_CHAT_ID,
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, ALERT_EMAIL_TO,
    load_thresholds,
)

log = get_logger("alerts.telegram")

# ── Constantes ────────────────────────────────────────────────────────────────
SEVERITY_EMOJI = {
    "INFO":     "ℹ️",
    "WARNING":  "⚠️",
    "CRITICAL": "🔴",
    "RESOLVED": "✅",
}

SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "CRITICAL": 2, "RESOLVED": -1}

DEFAULT_COOLDOWN = {
    "INFO":     1800,   # 30 min
    "WARNING":  600,    # 10 min
    "CRITICAL": 300,    # 5 min
}

ESCALATION_MINUTES = 15     # escalona para CRITICAL se WARNING não resolvido
MAX_HISTORY        = 500
QUEUE_TIMEOUT      = 2.0    # segundos de espera no worker


# ── Modelos de dados ──────────────────────────────────────────────────────────

@dataclass
class Alert:
    id: str                         # device:alert_type
    device: str
    alert_type: str                 # "temperature" | "cpu" | "failure_risk" | etc.
    severity: str                   # "INFO" | "WARNING" | "CRITICAL" | "RESOLVED"
    title: str
    message: str
    value: Optional[float] = None
    threshold: Optional[float] = None
    recommendation: str = ""
    risk_pct: Optional[float] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    sent_channels: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def alert_key(self) -> str:
        return f"{self.device}:{self.alert_type}:{self.severity}"


@dataclass
class AlertRecord:
    """Registro no histórico de alertas enviados."""
    alert_key: str
    severity: str
    sent_at: float          # timestamp unix
    channels: list[str]
    escalated: bool = False


# ── Formatador de mensagens ───────────────────────────────────────────────────

class AlertFormatter:

    @staticmethod
    def telegram(alert: Alert) -> str:
        emoji = SEVERITY_EMOJI.get(alert.severity, "❓")
        lines = [
            f"{emoji} *{alert.severity} — {alert.title}*",
            f"",
            f"📍 *Dispositivo:* `{alert.device}`",
            f"🕐 *Hora:* `{alert.timestamp[:19].replace('T', ' ')} UTC`",
        ]

        if alert.value is not None and alert.threshold is not None:
            lines.append(f"📊 *Valor:* `{alert.value}` / Limite: `{alert.threshold}`")
        elif alert.value is not None:
            lines.append(f"📊 *Valor atual:* `{alert.value}`")

        if alert.risk_pct is not None:
            bar = AlertFormatter._risk_bar(alert.risk_pct)
            lines.append(f"🤖 *Risco IA:* {bar} `{alert.risk_pct:.1f}%`")

        lines.append(f"")
        lines.append(f"📝 {alert.message}")

        if alert.recommendation:
            lines.append(f"")
            lines.append(f"💡 *Recomendação:*")
            lines.append(f"_{alert.recommendation}_")

        return "\n".join(lines)

    @staticmethod
    def email_html(alert: Alert) -> str:
        color_map = {
            "CRITICAL": "#E24B4A",
            "WARNING":  "#BA7517",
            "INFO":     "#378ADD",
            "RESOLVED": "#1D9E75",
        }
        color = color_map.get(alert.severity, "#888")
        emoji = SEVERITY_EMOJI.get(alert.severity, "")

        risk_html = ""
        if alert.risk_pct is not None:
            risk_html = f"""
            <tr>
              <td style='padding:4px 0;color:#555;font-weight:bold'>Risco IA:</td>
              <td style='padding:4px 8px'>{alert.risk_pct:.1f}%</td>
            </tr>"""

        val_html = ""
        if alert.value is not None:
            val_html = f"""
            <tr>
              <td style='padding:4px 0;color:#555;font-weight:bold'>Valor:</td>
              <td style='padding:4px 8px'>{alert.value}
                {f' / Limite: {alert.threshold}' if alert.threshold else ''}
              </td>
            </tr>"""

        rec_html = ""
        if alert.recommendation:
            rec_html = f"""
            <div style='margin-top:16px;padding:12px;background:#f8f9fa;
                        border-left:4px solid {color};border-radius:4px'>
              <strong>💡 Recomendação:</strong><br>
              {alert.recommendation}
            </div>"""

        return f"""
        <div style='font-family:Arial,sans-serif;max-width:600px;margin:0 auto'>
          <div style='background:{color};color:white;padding:16px 20px;border-radius:8px 8px 0 0'>
            <h2 style='margin:0'>{emoji} {alert.severity} — {alert.title}</h2>
          </div>
          <div style='background:#fff;border:1px solid #ddd;padding:20px;border-radius:0 0 8px 8px'>
            <table style='width:100%;border-collapse:collapse'>
              <tr>
                <td style='padding:4px 0;color:#555;font-weight:bold'>Dispositivo:</td>
                <td style='padding:4px 8px;font-family:monospace'>{alert.device}</td>
              </tr>
              <tr>
                <td style='padding:4px 0;color:#555;font-weight:bold'>Horário:</td>
                <td style='padding:4px 8px'>{alert.timestamp[:19].replace('T',' ')} UTC</td>
              </tr>
              {val_html}
              {risk_html}
            </table>
            <div style='margin-top:16px'>{alert.message}</div>
            {rec_html}
          </div>
          <div style='text-align:center;margin-top:8px;font-size:11px;color:#aaa'>
            Sistema Inteligente de Monitoramento de Infraestrutura
          </div>
        </div>"""

    @staticmethod
    def _risk_bar(pct: float, width: int = 10) -> str:
        filled = round(pct / 100 * width)
        return "█" * filled + "░" * (width - filled)

    @staticmethod
    def subject(alert: Alert) -> str:
        return f"[{alert.severity}] {alert.title} — {alert.device}"


# ── Canal Telegram ────────────────────────────────────────────────────────────

class TelegramChannel:

    BASE_URL = "https://api.telegram.org/bot"

    def __init__(self, token: str, chat_id: str, dry_run: bool = False):
        self._token   = token
        self._chat_id = chat_id
        self._dry_run = dry_run
        self._enabled = bool(token and chat_id and token != "")

    def send(self, alert: Alert) -> bool:
        text = AlertFormatter.telegram(alert)

        if self._dry_run:
            log.info(f"[DRY-RUN Telegram] {alert.severity} → {alert.device}")
            log.info(f"  Mensagem: {text[:120]}...")
            return True

        if not self._enabled:
            log.debug("Telegram não configurado — pulando")
            return False

        url = f"{self.BASE_URL}{self._token}/sendMessage"
        payload = json.dumps({
            "chat_id":    self._chat_id,
            "text":       text,
            "parse_mode": "Markdown",
        }).encode("utf-8")

        try:
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    log.info(f"Telegram enviado: [{alert.severity}] {alert.device}")
                    return True
                log.warning(f"Telegram HTTP {resp.status}")
                return False
        except urllib.error.URLError as exc:
            log.warning(f"Telegram URLError: {exc.reason}")
            return False
        except Exception as exc:
            log.error(f"Telegram erro: {exc}")
            return False


# ── Canal Email ───────────────────────────────────────────────────────────────

class EmailChannel:

    def __init__(self, host: str, port: int, user: str,
                 password: str, to_addr: str, dry_run: bool = False):
        self._host     = host
        self._port     = port
        self._user     = user
        self._password = password
        self._to       = to_addr
        self._dry_run  = dry_run
        self._enabled  = bool(host and user and to_addr and host != "localhost")

    def send(self, alert: Alert) -> bool:
        subject  = AlertFormatter.subject(alert)
        body_html = AlertFormatter.email_html(alert)

        if self._dry_run:
            log.info(f"[DRY-RUN Email] {subject} → {self._to}")
            return True

        if not self._enabled:
            log.debug("Email não configurado — pulando")
            return False

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"]    = self._user
            msg["To"]      = self._to
            msg.attach(MIMEText(body_html, "html", "utf-8"))

            ctx = ssl.create_default_context()
            with smtplib.SMTP(self._host, self._port, timeout=10) as server:
                server.ehlo()
                server.starttls(context=ctx)
                server.login(self._user, self._password)
                server.sendmail(self._user, [self._to], msg.as_string())

            log.info(f"Email enviado: {subject}")
            return True
        except Exception as exc:
            log.error(f"Email erro: {exc}")
            return False


# ── Gerenciador de cooldown e deduplicação ────────────────────────────────────

class CooldownManager:

    def __init__(self):
        self._last_sent: dict[str, float] = {}  # alert_key → timestamp
        self._open:  dict[str, AlertRecord] = {} # id (device:type) → record
        self._lock   = threading.Lock()

    def should_send(self, alert: Alert) -> bool:
        """Verifica se o alerta deve ser enviado (respeita cooldown)."""
        cooldown = load_thresholds()["alerts"]["cooldown_seconds"]
        cd = DEFAULT_COOLDOWN.get(alert.severity, cooldown)

        with self._lock:
            last = self._last_sent.get(alert.alert_key, 0)
            return (time.time() - last) >= cd

    def record_sent(self, alert: Alert, channels: list[str]):
        with self._lock:
            self._last_sent[alert.alert_key] = time.time()
            key = f"{alert.device}:{alert.alert_type}"
            self._open[key] = AlertRecord(
                alert_key=alert.alert_key,
                severity=alert.severity,
                sent_at=time.time(),
                channels=channels,
            )

    def check_escalations(self) -> list[tuple[str, str]]:
        """
        Retorna lista de (device, alert_type) que devem ser escalados
        (WARNING aberto há mais de ESCALATION_MINUTES sem resolução).
        """
        now     = time.time()
        escalate = []
        with self._lock:
            for key, rec in list(self._open.items()):
                if (rec.severity == "WARNING" and not rec.escalated and
                        now - rec.sent_at > ESCALATION_MINUTES * 60):
                    device, atype = key.split(":", 1)
                    escalate.append((device, atype))
                    rec.escalated = True
        return escalate

    def resolve(self, device: str, alert_type: str):
        with self._lock:
            key = f"{device}:{alert_type}"
            self._open.pop(key, None)

    def open_alerts(self) -> dict:
        with self._lock:
            return dict(self._open)


# ── Alert Manager principal ───────────────────────────────────────────────────

class AlertManager:
    """
    Gerenciador central de alertas com fila, cooldown e escalonamento.

    Uso:
        mgr = AlertManager(dry_run=True)
        mgr.start()

        mgr.send_alert(Alert(
            id='SW-CORE-01:temperature',
            device='SW-CORE-01',
            alert_type='temperature',
            severity='CRITICAL',
            title='Temperatura crítica',
            message='Temperatura acima do limite operacional.',
            value=82.0, threshold=75.0,
            recommendation='Verificar ventilação.',
        ))

        mgr.stop()
    """

    def __init__(self, dry_run: bool = False):
        self._dry_run  = dry_run
        self._queue: queue.Queue[Alert] = queue.Queue(maxsize=1000)
        self._history: deque[dict]      = deque(maxlen=MAX_HISTORY)
        self._cooldown = CooldownManager()
        self._running  = False
        self._worker_thread: Optional[threading.Thread] = None
        self._escalation_thread: Optional[threading.Thread] = None

        thresh = load_thresholds()

        # Canais
        self._telegram = TelegramChannel(
            TELEGRAM_TOKEN, TELEGRAM_CHAT_ID, dry_run=dry_run
        )
        self._email = EmailChannel(
            SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS,
            ALERT_EMAIL_TO, dry_run=dry_run
        )

        log.info(f"AlertManager inicializado — dry_run={dry_run}")

    # ── Ciclo de vida ─────────────────────────────────────────────────────────

    def start(self):
        self._running = True

        self._worker_thread = threading.Thread(
            target=self._worker, name="alert-worker", daemon=True
        )
        self._worker_thread.start()

        self._escalation_thread = threading.Thread(
            target=self._escalation_loop, name="alert-escalation", daemon=True
        )
        self._escalation_thread.start()

        log.info("AlertManager iniciado")

    def stop(self):
        self._running = False
        # Poison pill para encerrar o worker
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._worker_thread:
            self._worker_thread.join(timeout=5)
        log.info("AlertManager encerrado")

    # ── Envio ─────────────────────────────────────────────────────────────────

    def send_alert(self, alert: Alert):
        """Enfileira alerta para envio assíncrono."""
        if not self._cooldown.should_send(alert):
            log.debug(f"Cooldown ativo — ignorando {alert.alert_key}")
            return
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            log.warning("Fila de alertas cheia — descartando alerta")

    def send_immediate(self, alert: Alert) -> list[str]:
        """Envio síncrono (ignora cooldown). Para escalonamento crítico."""
        return self._dispatch(alert)

    def resolve(self, device: str, alert_type: str):
        """Registra resolução — cancela escalonamento pendente."""
        self._cooldown.resolve(device, alert_type)
        log.info(f"Alerta resolvido: {device}:{alert_type}")

    # ── Worker assíncrono ─────────────────────────────────────────────────────

    def _worker(self):
        while self._running:
            try:
                alert = self._queue.get(timeout=QUEUE_TIMEOUT)
                if alert is None:
                    break
                self._dispatch(alert)
                self._queue.task_done()
            except queue.Empty:
                continue
            except Exception as exc:
                log.error(f"Worker erro: {exc}")

    def _dispatch(self, alert: Alert) -> list[str]:
        """Envia alerta por todos os canais configurados."""
        sent = []

        if self._telegram.send(alert):
            sent.append("telegram")
        if self._email.send(alert):
            sent.append("email")

        if sent:
            self._cooldown.record_sent(alert, sent)
            record = alert.to_dict()
            record["sent_channels"] = sent
            self._history.append(record)
            log.info(f"Alerta [{alert.severity}] '{alert.title}' → "
                     f"{alert.device} enviado via {sent}")
        else:
            log.debug(f"Alerta {alert.alert_key} não enviado (canais indisponíveis)")

        return sent

    # ── Escalonamento automático ──────────────────────────────────────────────

    def _escalation_loop(self):
        while self._running:
            time.sleep(60)   # verifica a cada minuto
            try:
                for device, atype in self._cooldown.check_escalations():
                    log.warning(f"Escalonando alerta: {device}:{atype} → CRITICAL")
                    escalated = Alert(
                        id=f"{device}:{atype}:escalated",
                        device=device,
                        alert_type=atype,
                        severity="CRITICAL",
                        title=f"ESCALONADO: {atype.replace('_', ' ').title()}",
                        message=(f"Alerta de WARNING não resolvido após "
                                 f"{ESCALATION_MINUTES} minutos. "
                                 f"Ação imediata necessária."),
                        recommendation="Verificar dispositivo imediatamente.",
                    )
                    self.send_immediate(escalated)
            except Exception as exc:
                log.error(f"Escalation loop erro: {exc}")

    # ── Factory methods para alertas padronizados ─────────────────────────────

    @staticmethod
    def make_temperature_alert(device: str, temp: float,
                                threshold: float) -> Alert:
        severity = "CRITICAL" if temp >= threshold else "WARNING"
        return Alert(
            id=f"{device}:temperature",
            device=device,
            alert_type="temperature",
            severity=severity,
            title="Temperatura elevada",
            message=f"Switch {device} com temperatura {temp:.1f}°C.",
            value=temp,
            threshold=threshold,
            recommendation="Verificar ventilação, fluxo de ar e carga PoE.",
        )

    @staticmethod
    def make_failure_risk_alert(device: str, risk_1h: float,
                                 risk_6h: float, rec: str) -> Alert:
        severity = "CRITICAL" if risk_1h >= 70 else "WARNING"
        return Alert(
            id=f"{device}:failure_risk",
            device=device,
            alert_type="failure_risk",
            severity=severity,
            title="Risco de falha detectado pela IA",
            message=(f"Modelo preditivo identificou risco elevado em {device}. "
                     f"Probabilidade de falha: {risk_1h:.1f}% (1h) / "
                     f"{risk_6h:.1f}% (6h)."),
            risk_pct=risk_1h,
            recommendation=rec,
        )

    @staticmethod
    def make_crc_alert(device: str, port: str, crc_rate: float) -> Alert:
        thresh = load_thresholds()
        t_crit = thresh["crc_errors_per_min"]["critical"]
        severity = "CRITICAL" if crc_rate >= t_crit else "WARNING"
        return Alert(
            id=f"{device}:crc:{port}",
            device=device,
            alert_type="crc_errors",
            severity=severity,
            title=f"Erros CRC na porta {port}",
            message=f"Taxa de erros CRC: {crc_rate:.1f}/min na porta {port}.",
            value=crc_rate,
            threshold=thresh["crc_errors_per_min"]["warning"],
            recommendation="Inspecionar cabo, SFP e conexões físicas.",
        )

    @staticmethod
    def make_ping_alert(name: str, host: str, avg_ms: float,
                         loss_pct: float) -> Alert:
        thresh    = load_thresholds()
        t_lat_c   = thresh["latency_ms"]["critical"]
        t_loss_c  = thresh["packet_loss_pct"]["critical"]
        severity  = ("CRITICAL" if avg_ms >= t_lat_c or loss_pct >= t_loss_c
                     else "WARNING")
        return Alert(
            id=f"ping:{host}",
            device=name,
            alert_type="latency",
            severity=severity,
            title=f"Degradação de conectividade: {name}",
            message=(f"Host {host} com latência {avg_ms:.1f}ms "
                     f"e {loss_pct:.1f}% de packet loss."),
            value=avg_ms,
            threshold=thresh["latency_ms"]["warning"],
            recommendation="Verificar rota, uplink e equipamentos intermediários.",
        )

    # ── Status ────────────────────────────────────────────────────────────────

    def history(self, n: int = 50) -> list[dict]:
        return list(self._history)[-n:]

    def open_alerts(self) -> dict:
        return self._cooldown.open_alerts()

    def stats(self) -> dict:
        return {
            "queue_size":    self._queue.qsize(),
            "history_count": len(self._history),
            "open_alerts":   len(self._cooldown.open_alerts()),
            "running":       self._running,
            "dry_run":       self._dry_run,
        }
