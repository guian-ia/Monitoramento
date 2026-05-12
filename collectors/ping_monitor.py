"""
collectors/ping_monitor.py
==========================
Monitor de latência e packet loss via ICMP (ping).

Funcionalidades:
  - Ping com ICMP raw socket (root) ou subprocess fallback (sem root)
  - Medição de RTT mínimo, médio, máximo e jitter
  - Cálculo de packet loss (%)
  - Detecção de degradação progressiva de latência
  - Histórico por host (janela deslizante de 60 amostras)
  - Modo offline com simulação de latência realista

Não requer dependências externas além da stdlib.
"""

from __future__ import annotations

import os
import time
import struct
import socket
import select
import random
import subprocess
import statistics
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

from configs.logger import get_logger
from configs.settings import load_devices, load_thresholds

log = get_logger("collectors.ping")

HISTORY_SIZE = 60   # amostras por host na janela deslizante


# ── Modelos de dados ───────────────────────────────────────────────────────────

@dataclass
class PingResult:
    host: str
    name: str
    timestamp: str
    rtt_ms: Optional[float]   # None = timeout
    success: bool


@dataclass
class PingMetrics:
    host: str
    name: str
    timestamp: str
    probes_sent: int
    probes_recv: int
    packet_loss_pct: float
    rtt_min_ms: float
    rtt_avg_ms: float
    rtt_max_ms: float
    jitter_ms: float
    status: str             # "ok" | "degraded" | "warning" | "critical" | "down"
    latency_trend: str      # "stable" | "increasing" | "decreasing"
    alerts: list[str]
    source: str = "ping"

    def to_dict(self) -> dict:
        return asdict(self)


# ── Ping via subprocess (sem privilégio root) ─────────────────────────────────

def _ping_subprocess(host: str, count: int = 4, timeout: int = 2) -> list[Optional[float]]:
    """
    Usa comando ping do SO para medir RTT.
    Funciona em Linux e macOS sem root.
    Retorna lista de RTTs em ms (None = timeout).
    """
    results: list[Optional[float]] = []
    for _ in range(count):
        try:
            cmd = ["ping", "-c", "1", "-W", str(timeout), host]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 1,
            )
            if proc.returncode == 0:
                # Extrai RTT da saída: "time=X.X ms"
                for line in proc.stdout.splitlines():
                    if "time=" in line:
                        rtt_str = line.split("time=")[1].split()[0]
                        results.append(float(rtt_str))
                        break
                else:
                    results.append(None)
            else:
                results.append(None)
        except (subprocess.TimeoutExpired, Exception):
            results.append(None)
        time.sleep(0.1)
    return results


# ── Ping via ICMP raw socket (precisa de root ou CAP_NET_RAW) ────────────────

def _checksum(data: bytes) -> int:
    s = 0
    n = len(data) % 2
    for i in range(0, len(data) - n, 2):
        s += (data[i]) + ((data[i+1]) << 8)
    if n:
        s += data[-1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ping_icmp(host: str, seq: int = 1, timeout: float = 2.0) -> Optional[float]:
    """
    Envia ICMP Echo Request e aguarda Reply.
    Retorna RTT em ms ou None se timeout.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
    except PermissionError:
        return None   # sem privilégio, usa subprocess

    try:
        pid  = os.getpid() & 0xFFFF
        # ICMP Echo: type=8, code=0
        header = struct.pack("bbHHh", 8, 0, 0, pid, seq)
        data   = b"monitoramento-infra"
        chk    = _checksum(header + data)
        header = struct.pack("bbHHh", 8, 0, chk, pid, seq)
        packet = header + data

        dest   = socket.gethostbyname(host)
        t_send = time.perf_counter()
        sock.sendto(packet, (dest, 1))

        ready  = select.select([sock], [], [], timeout)
        if ready[0]:
            recv_packet, _ = sock.recvfrom(1024)
            t_recv = time.perf_counter()
            # Ignora cabeçalho IP (20 bytes) + verifica ICMP Echo Reply (type=0)
            icmp_type = recv_packet[20]
            if icmp_type == 0:
                return (t_recv - t_send) * 1000
        return None
    except Exception:
        return None
    finally:
        sock.close()


# ── Simulador de latência offline ─────────────────────────────────────────────

class _LatencySimulator:
    """Simula padrões realistas de latência para testes offline."""

    def __init__(self, host: str, name: str):
        self.host = host
        self.name = name
        self._rng  = random.Random(hash(host))
        # Perfis de comportamento
        if "8.8.8.8" in host or "1.1.1.1" in host:
            self._base_ms, self._jitter, self._loss_pct = 12.0, 3.0, 0.5
        elif "Gateway" in name or "192.168" in host:
            self._base_ms, self._jitter, self._loss_pct = 0.8, 0.3, 0.0
        else:
            self._base_ms, self._jitter, self._loss_pct = 5.0, 1.5, 1.0
        self._drift = 0.0

    def ping_once(self) -> Optional[float]:
        if self._rng.random() < self._loss_pct / 100:
            return None
        rtt = self._base_ms + self._drift + self._rng.gauss(0, self._jitter)
        return max(0.1, rtt)

    def inject_degradation(self, extra_ms: float = 0.0):
        """Permite injetar degradação para testes de detecção."""
        self._drift = extra_ms


# ── Monitor principal ─────────────────────────────────────────────────────────

class PingMonitor:
    """
    Monitora latência e packet loss de todos os alvos configurados.

    Uso:
        monitor = PingMonitor(offline_mode=True)
        metrics = monitor.collect_all(probes=5)
    """

    def __init__(self, offline_mode: bool = False):
        self._offline   = offline_mode
        self._devices   = load_devices()
        self._thresholds = load_thresholds()
        self._history: dict[str, deque] = {}   # host → deque de RTTs
        self._sims: dict[str, _LatencySimulator] = {}

        for target in self._devices["ping_targets"]:
            h = target["host"]
            self._history[h] = deque(maxlen=HISTORY_SIZE)
            if offline_mode:
                self._sims[h] = _LatencySimulator(h, target["name"])

    # ── Probe de um único host ────────────────────────────────────────────────

    def _probe(self, host: str, count: int) -> list[Optional[float]]:
        if self._offline:
            return [self._sims[host].ping_once() for _ in range(count)]

        # Tenta ICMP raw socket primeiro; fallback para subprocess
        results = []
        for i in range(count):
            rtt = _ping_icmp(host, seq=i + 1)
            if rtt is None:
                # ICMP falhou (sem root?) — usa subprocess
                sp = _ping_subprocess(host, count=1)
                rtt = sp[0] if sp else None
            results.append(rtt)
            time.sleep(0.2)
        return results

    # ── Análise de tendência ──────────────────────────────────────────────────

    @staticmethod
    def _trend(history: deque) -> str:
        valid = [v for v in history if v is not None]
        if len(valid) < 10:
            return "stable"
        first_half = statistics.mean(valid[:len(valid)//2])
        second_half = statistics.mean(valid[len(valid)//2:])
        delta = second_half - first_half
        if delta > 5:
            return "increasing"
        if delta < -5:
            return "decreasing"
        return "stable"

    # ── Avaliação de status ───────────────────────────────────────────────────

    def _evaluate(self, rtts: list[Optional[float]], host: str) -> PingMetrics:
        target = next(t for t in self._devices["ping_targets"] if t["host"] == host)
        thresh = self._thresholds

        valid  = [r for r in rtts if r is not None]
        lost   = len(rtts) - len(valid)
        loss   = round(lost / len(rtts) * 100, 1) if rtts else 100.0

        # Atualiza histórico
        self._history[host].extend(valid)

        if not valid:
            return PingMetrics(
                host=host, name=target["name"],
                timestamp=datetime.now(timezone.utc).isoformat(),
                probes_sent=len(rtts), probes_recv=0,
                packet_loss_pct=100.0,
                rtt_min_ms=0, rtt_avg_ms=0, rtt_max_ms=0, jitter_ms=0,
                status="down",
                latency_trend="stable",
                alerts=[f"CRITICAL: {target['name']} ({host}) sem resposta"],
            )

        avg     = statistics.mean(valid)
        jitter  = statistics.stdev(valid) if len(valid) > 1 else 0.0
        trend   = self._trend(self._history[host])

        # Status
        t_crit  = thresh["latency_ms"]["critical"]
        t_warn  = thresh["latency_ms"]["warning"]
        lc_crit = thresh["packet_loss_pct"]["critical"]
        lc_warn = thresh["packet_loss_pct"]["warning"]

        alerts = []
        if avg >= t_crit or loss >= lc_crit:
            status = "critical"
            alerts.append(f"CRITICAL: {target['name']} latência={avg:.1f}ms  loss={loss}%")
        elif avg >= t_warn or loss >= lc_warn:
            status = "warning"
            alerts.append(f"WARNING: {target['name']} latência={avg:.1f}ms  loss={loss}%")
        elif trend == "increasing" and avg > t_warn * 0.7:
            status = "degraded"
            alerts.append(f"INFO: {target['name']} latência crescente — {avg:.1f}ms")
        else:
            status = "ok"

        return PingMetrics(
            host=host,
            name=target["name"],
            timestamp=datetime.now(timezone.utc).isoformat(),
            probes_sent=len(rtts),
            probes_recv=len(valid),
            packet_loss_pct=loss,
            rtt_min_ms=round(min(valid), 3),
            rtt_avg_ms=round(avg, 3),
            rtt_max_ms=round(max(valid), 3),
            jitter_ms=round(jitter, 3),
            status=status,
            latency_trend=trend,
            alerts=alerts,
        )

    # ── Coleta completa ───────────────────────────────────────────────────────

    def collect_all(self, probes: int = 5) -> list[PingMetrics]:
        results = []
        for target in self._devices["ping_targets"]:
            host = target["host"]
            try:
                rtts    = self._probe(host, probes)
                metrics = self._evaluate(rtts, host)
                results.append(metrics)
                log.info(
                    f"Ping {target['name']:<20} avg={metrics.rtt_avg_ms:6.2f}ms  "
                    f"loss={metrics.packet_loss_pct:4.1f}%  [{metrics.status}]"
                )
            except Exception as exc:
                log.error(f"Erro ping {host}: {exc}")
        return results

    def inject_degradation(self, host: str, extra_ms: float):
        """Injetar degradação num alvo específico (para testes)."""
        if host in self._sims:
            self._sims[host].inject_degradation(extra_ms)
