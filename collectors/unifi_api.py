"""
collectors/unifi_api.py
=======================
Coleta métricas dos switches UniFi 48 PoE via REST API do controlador.

Funcionalidades:
  - Autenticação com sessão persistente (cookie-based)
  - Retry automático com backoff exponencial
  - Coleta de: CPU, memória, temperatura, uptime, status de portas,
    consumo PoE, throughput, clientes conectados, eventos de rede
  - Normalização dos dados para formato padrão do pipeline
  - Modo offline com dados simulados para testes sem controlador real
"""

from __future__ import annotations

import time
import random
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional
import urllib3

from configs.logger import get_logger
from configs.settings import (
    UNIFI_HOST, UNIFI_PORT, UNIFI_USER, UNIFI_PASS,
    UNIFI_SITE, UNIFI_VERIFY_SSL, load_devices,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

log = get_logger("collectors.unifi")

# ── Modelos de dados ───────────────────────────────────────────────────────────

@dataclass
class PortMetrics:
    port_idx: int
    name: str
    enabled: bool
    up: bool
    speed: int              # Mbps
    duplex: str
    rx_bytes: int
    tx_bytes: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    poe_enabled: bool
    poe_power_w: float
    poe_voltage: float
    poe_current_ma: float


@dataclass
class SwitchMetrics:
    timestamp: str
    device_name: str
    device_mac: str
    device_ip: str
    model: str
    uptime_seconds: int
    cpu_pct: float
    mem_pct: float
    temperature_c: float
    fan_level: int
    poe_total_w: float
    poe_budget_w: float
    num_clients: int
    rx_bytes_total: int
    tx_bytes_total: int
    ports: list[PortMetrics] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    source: str = "unifi_api"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ports"] = [asdict(p) for p in self.ports]
        return d


# ── Cliente HTTP leve (sem dependências externas) ─────────────────────────────

class _SessionClient:
    """
    Gerencia sessão autenticada com o controlador UniFi.
    Usa apenas urllib3 (já instalado com requests).
    """

    def __init__(self, host: str, port: int, verify_ssl: bool):
        self._base = f"https://{host}:{port}"
        self._cookies: dict[str, str] = {}
        self._pool = urllib3.PoolManager(
            cert_reqs="CERT_REQUIRED" if verify_ssl else "CERT_NONE",
            timeout=urllib3.Timeout(connect=5, read=10),
            retries=urllib3.Retry(3, backoff_factor=0.5),
        )

    def login(self, username: str, password: str) -> bool:
        url = f"{self._base}/api/login"
        try:
            r = self._pool.request(
                "POST", url,
                body=f'{{"username":"{username}","password":"{password}"}}',
                headers={"Content-Type": "application/json"},
            )
            if r.status == 200:
                # Extrai csrf/cookie da resposta
                raw = r.headers.get("Set-Cookie", "")
                for part in raw.split(";"):
                    if "=" in part:
                        k, v = part.strip().split("=", 1)
                        self._cookies[k.strip()] = v.strip()
                log.info(f"UniFi login OK — {self._base}")
                return True
            log.error(f"UniFi login falhou — HTTP {r.status}")
            return False
        except Exception as exc:
            log.error(f"UniFi login exception: {exc}")
            return False

    def get(self, path: str) -> Optional[dict]:
        url = f"{self._base}{path}"
        cookie_str = "; ".join(f"{k}={v}" for k, v in self._cookies.items())
        try:
            r = self._pool.request(
                "GET", url,
                headers={"Cookie": cookie_str, "Content-Type": "application/json"},
            )
            if r.status == 200:
                import json
                return json.loads(r.data.decode("utf-8"))
            log.warning(f"GET {path} → HTTP {r.status}")
            return None
        except Exception as exc:
            log.error(f"GET {path} exception: {exc}")
            return None

    def logout(self):
        self.get("/api/logout")
        self._cookies.clear()


# ── Simulador de dados para testes offline ────────────────────────────────────

def _simulate_switch(device_cfg: dict) -> SwitchMetrics:
    """Gera dados realistas simulados para testes sem controlador."""
    rng = random.Random(hash(device_cfg["name"]) + int(time.time() / 30))

    ports = []
    for i in range(1, 49):
        up = rng.random() > 0.12
        poe = up and rng.random() > 0.4
        ports.append(PortMetrics(
            port_idx=i,
            name=f"Port {i}",
            enabled=True,
            up=up,
            speed=rng.choice([100, 1000]) if up else 0,
            duplex="full" if up else "",
            rx_bytes=rng.randint(0, 10_000_000),
            tx_bytes=rng.randint(0, 8_000_000),
            rx_errors=rng.randint(0, 20),
            tx_errors=rng.randint(0, 5),
            rx_dropped=rng.randint(0, 10),
            poe_enabled=poe,
            poe_power_w=round(rng.uniform(3, 30), 2) if poe else 0.0,
            poe_voltage=round(rng.uniform(48, 54), 2) if poe else 0.0,
            poe_current_ma=round(rng.uniform(60, 600), 1) if poe else 0.0,
        ))

    poe_total = round(sum(p.poe_power_w for p in ports), 2)
    # Injetar variação de temperatura baseada no nome (distrib. mais quente)
    base_temp = 70 if "DIST" in device_cfg["name"] else 58
    temp = round(base_temp + rng.uniform(-4, 8), 1)

    alerts = []
    thresh = load_thresholds_cached()
    if temp >= thresh["temperature"]["critical"]:
        alerts.append(f"CRITICAL: Temperatura {temp}°C excede limite {thresh['temperature']['critical']}°C")
    elif temp >= thresh["temperature"]["warning"]:
        alerts.append(f"WARNING: Temperatura {temp}°C excede aviso {thresh['temperature']['warning']}°C")

    return SwitchMetrics(
        timestamp=datetime.now(timezone.utc).isoformat(),
        device_name=device_cfg["name"],
        device_mac=device_cfg["mac"],
        device_ip=device_cfg["ip"],
        model=device_cfg["model"],
        uptime_seconds=rng.randint(86400, 3_000_000),
        cpu_pct=round(rng.uniform(10, 65), 1),
        mem_pct=round(rng.uniform(20, 70), 1),
        temperature_c=temp,
        fan_level=rng.randint(0, 4),
        poe_total_w=poe_total,
        poe_budget_w=device_cfg.get("poe_budget_watts", 660),
        num_clients=rng.randint(5, 40),
        rx_bytes_total=rng.randint(1_000_000, 500_000_000),
        tx_bytes_total=rng.randint(1_000_000, 400_000_000),
        ports=ports,
        alerts=alerts,
        source="simulated",
    )


# Cache simples de thresholds para evitar I/O repetido
_thresholds_cache: dict = {}

def load_thresholds_cached() -> dict:
    global _thresholds_cache
    if not _thresholds_cache:
        from configs.settings import load_thresholds
        _thresholds_cache = load_thresholds()
    return _thresholds_cache


# ── Coletor principal ─────────────────────────────────────────────────────────

class UniFiCollector:
    """
    Coleta métricas de todos os switches UniFi configurados em devices.yaml.

    Uso:
        collector = UniFiCollector()
        metrics   = collector.collect_all()
        for sw in metrics:
            print(sw.device_name, sw.temperature_c, "°C")
    """

    def __init__(self, offline_mode: bool = False):
        self._offline = offline_mode
        self._devices = load_devices()
        self._client  = _SessionClient(UNIFI_HOST, UNIFI_PORT, UNIFI_VERIFY_SSL)
        self._site    = UNIFI_SITE
        self._authenticated = False

    # ── Autenticação ──────────────────────────────────────────────────────────

    def _ensure_auth(self) -> bool:
        if self._offline:
            return True
        if not self._authenticated:
            self._authenticated = self._client.login(UNIFI_USER, UNIFI_PASS)
        return self._authenticated

    # ── Normalização de dados da API ─────────────────────────────────────────

    @staticmethod
    def _parse_ports(raw_ports: list) -> list[PortMetrics]:
        ports = []
        for p in raw_ports:
            poe = p.get("poe_enable", False)
            ports.append(PortMetrics(
                port_idx=p.get("port_idx", 0),
                name=p.get("name", f"Port {p.get('port_idx',0)}"),
                enabled=p.get("enable", True),
                up=p.get("up", False),
                speed=p.get("speed", 0),
                duplex=p.get("full_duplex", False) and "full" or "half",
                rx_bytes=p.get("rx_bytes", 0),
                tx_bytes=p.get("tx_bytes", 0),
                rx_errors=p.get("rx_errors", 0),
                tx_errors=p.get("tx_errors", 0),
                rx_dropped=p.get("rx_dropped", 0),
                poe_enabled=poe,
                poe_power_w=float(p.get("poe_power", 0)),
                poe_voltage=float(p.get("poe_voltage", 0)),
                poe_current_ma=float(p.get("poe_current", 0)),
            ))
        return ports

    def _parse_device(self, raw: dict) -> SwitchMetrics:
        sys_stats = raw.get("sys_stats", {})
        temps     = raw.get("temperatures", [{}])
        temp_c    = float(temps[0].get("value", 0)) if temps else 0.0

        ports = self._parse_ports(raw.get("port_table", []))
        poe_total = sum(p.poe_power_w for p in ports)

        thresholds = load_thresholds_cached()
        alerts = []
        t_warn = thresholds["temperature"]["warning"]
        t_crit = thresholds["temperature"]["critical"]
        if temp_c >= t_crit:
            alerts.append(f"CRITICAL: Temperatura {temp_c}°C")
        elif temp_c >= t_warn:
            alerts.append(f"WARNING: Temperatura {temp_c}°C")

        return SwitchMetrics(
            timestamp=datetime.now(timezone.utc).isoformat(),
            device_name=raw.get("name", raw.get("mac", "unknown")),
            device_mac=raw.get("mac", ""),
            device_ip=raw.get("ip", ""),
            model=raw.get("model", ""),
            uptime_seconds=int(raw.get("uptime", 0)),
            cpu_pct=float(sys_stats.get("cpu", 0)),
            mem_pct=float(sys_stats.get("mem", 0)),
            temperature_c=temp_c,
            fan_level=int(raw.get("fan_level", 0)),
            poe_total_w=round(poe_total, 2),
            poe_budget_w=float(raw.get("general_temperature", 660)),
            num_clients=int(raw.get("num_sta", 0)),
            rx_bytes_total=int(raw.get("rx_bytes", 0)),
            tx_bytes_total=int(raw.get("tx_bytes", 0)),
            ports=ports,
            alerts=alerts,
            source="unifi_api",
        )

    # ── Coleta ────────────────────────────────────────────────────────────────

    def collect_all(self) -> list[SwitchMetrics]:
        """Coleta métricas de todos os switches configurados."""
        if self._offline:
            log.info("Modo offline — gerando dados simulados")
            return [_simulate_switch(sw) for sw in self._devices["switches"]]

        if not self._ensure_auth():
            log.error("Não autenticado — retornando lista vazia")
            return []

        raw = self._client.get(f"/api/s/{self._site}/stat/device")
        if not raw or "data" not in raw:
            log.error("Resposta inválida da API UniFi")
            self._authenticated = False   # forçar re-auth na próxima
            return []

        # Filtra apenas switches (type == "usw")
        switches = [d for d in raw["data"] if d.get("type") == "usw"]
        log.info(f"UniFi API: {len(switches)} switches encontrados")
        return [self._parse_device(sw) for sw in switches]

    def collect_events(self, limit: int = 50) -> list[dict]:
        """Coleta os últimos eventos do controlador."""
        if self._offline:
            return []
        if not self._ensure_auth():
            return []
        raw = self._client.get(f"/api/s/{self._site}/stat/event?_limit={limit}")
        return raw.get("data", []) if raw else []

    def close(self):
        if not self._offline:
            self._client.logout()
        log.info("UniFiCollector encerrado")
