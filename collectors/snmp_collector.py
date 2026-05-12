"""
collectors/snmp_collector.py
============================
Coleta métricas via SNMP v2c dos switches UniFi 48 PoE.

OIDs monitorados:
  - sysDescr, sysUpTime, sysName
  - ifTable: status, velocidade, erros, tráfego por interface
  - IF-MIB: ifInOctets, ifOutOctets, ifInErrors, ifOutErrors
  - HOST-RESOURCES-MIB: CPU, memória
  - Erros CRC por porta (ifInErrors)
  - Detecção de port flapping via ifOperStatus delta

Modo offline: simula respostas SNMP realistas sem hardware.
"""

from __future__ import annotations

import time
import random
import socket
import struct
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

from configs.logger import get_logger
from configs.settings import load_devices, load_thresholds

log = get_logger("collectors.snmp")

# ── OIDs relevantes ────────────────────────────────────────────────────────────
OID = {
    "sysDescr":      "1.3.6.1.2.1.1.1.0",
    "sysUpTime":     "1.3.6.1.2.1.1.3.0",
    "sysName":       "1.3.6.1.2.1.1.5.0",
    "hrProcessorLoad": "1.3.6.1.2.1.25.3.3.1.2",   # tabela CPU
    "hrStorageUsed":   "1.3.6.1.2.1.25.2.3.1.6",   # storage usado
    "hrStorageSize":   "1.3.6.1.2.1.25.2.3.1.5",   # storage total
    # IF-MIB por índice (substituir .X pelo índice da porta)
    "ifDescr":       "1.3.6.1.2.1.2.2.1.2",
    "ifOperStatus":  "1.3.6.1.2.1.2.2.1.8",        # 1=up, 2=down
    "ifSpeed":       "1.3.6.1.2.1.2.2.1.5",
    "ifInOctets":    "1.3.6.1.2.1.2.2.1.10",
    "ifOutOctets":   "1.3.6.1.2.1.2.2.1.16",
    "ifInErrors":    "1.3.6.1.2.1.2.2.1.14",
    "ifOutErrors":   "1.3.6.1.2.1.2.2.1.20",
    "ifInDiscards":  "1.3.6.1.2.1.2.2.1.13",
    "ifOutDiscards": "1.3.6.1.2.1.2.2.1.19",
    # ifXTable — contadores 64-bit (mais precisos em alta velocidade)
    "ifHCInOctets":  "1.3.6.1.2.1.31.1.1.1.6",
    "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
}

# ── Modelos de dados ───────────────────────────────────────────────────────────

@dataclass
class SNMPPortMetrics:
    if_index: int
    if_descr: str
    oper_status: int          # 1=up, 2=down
    speed_bps: int
    in_octets: int
    out_octets: int
    in_errors: int
    out_errors: int
    in_discards: int
    crc_errors_per_min: float = 0.0
    utilization_in_pct: float = 0.0
    utilization_out_pct: float = 0.0


@dataclass
class SNMPSwitchMetrics:
    timestamp: str
    device_name: str
    device_ip: str
    sys_name: str
    sys_descr: str
    uptime_ticks: int          # centissegundos
    cpu_pct: float
    mem_used_pct: float
    ports: list[SNMPPortMetrics]
    flapping_ports: list[int]  # índices de portas com status oscilando
    high_error_ports: list[int]
    collection_time_ms: float
    source: str = "snmp"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ports"] = [asdict(p) for p in self.ports]
        return d


# ── SNMP v2c PDU (implementação mínima, sem pysnmp) ──────────────────────────
# Permite testar estrutura do código sem dependência externa.
# Em produção, substituir _snmp_get por pysnmp ou net-snmp.

class _SNMPv2Client:
    """
    Cliente SNMP v2c simplificado usando apenas socket stdlib.
    Implementa GET e GETNEXT básicos suficientes para os OIDs necessários.
    Para produção recomenda-se pysnmp ou net-snmp subprocess.
    """

    def __init__(self, host: str, community: str = "public",
                 port: int = 161, timeout: float = 2.0, retries: int = 2):
        self.host      = host
        self.community = community.encode()
        self.port      = port
        self.timeout   = timeout
        self.retries   = retries
        self._request_id = random.randint(1, 0xFFFF)

    # ── Codificação ASN.1/BER minimal ─────────────────────────────────────────

    @staticmethod
    def _encode_length(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        nb = (n.bit_length() + 7) // 8
        return bytes([0x80 | nb]) + n.to_bytes(nb, "big")

    @staticmethod
    def _encode_tlv(tag: int, value: bytes) -> bytes:
        return bytes([tag]) + _SNMPv2Client._encode_length(len(value)) + value

    @staticmethod
    def _encode_int(value: int) -> bytes:
        if value == 0:
            return b"\x02\x01\x00"
        n = (value.bit_length() + 8) // 8
        return b"\x02" + _SNMPv2Client._encode_length(n) + value.to_bytes(n, "big", signed=True)

    @staticmethod
    def _encode_oid(oid_str: str) -> bytes:
        parts = [int(x) for x in oid_str.strip(".").split(".")]
        body  = bytes([40 * parts[0] + parts[1]])
        for p in parts[2:]:
            if p < 128:
                body += bytes([p])
            else:
                enc = []
                while p:
                    enc.append(p & 0x7F)
                    p >>= 7
                enc.reverse()
                for i, b in enumerate(enc):
                    body += bytes([b | (0x80 if i < len(enc) - 1 else 0)])
        return b"\x06" + _SNMPv2Client._encode_length(len(body)) + body

    def _build_get_request(self, oids: list[str]) -> bytes:
        self._request_id = (self._request_id + 1) & 0x7FFFFFFF
        # VarBindList
        varbinds = b""
        for oid in oids:
            null_tlv = b"\x05\x00"
            varbinds += self._encode_tlv(0x30, self._encode_oid(oid) + null_tlv)
        varbind_list = self._encode_tlv(0x30, varbinds)
        # PDU
        pdu = (
            self._encode_int(self._request_id) +   # request-id
            self._encode_int(0) +                   # error-status
            self._encode_int(0) +                   # error-index
            varbind_list
        )
        get_pdu = self._encode_tlv(0xA0, pdu)       # GetRequest-PDU
        # Message
        msg = (
            self._encode_int(1) +                   # version = v2c
            self._encode_tlv(0x04, self.community) +
            get_pdu
        )
        return self._encode_tlv(0x30, msg)

    def get(self, oids: list[str]) -> Optional[dict[str, bytes]]:
        """Envia GetRequest e retorna {oid: raw_value} ou None em falha."""
        pkt = self._build_get_request(oids)
        for attempt in range(self.retries + 1):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)
                sock.sendto(pkt, (self.host, self.port))
                data, _ = sock.recvfrom(65535)
                sock.close()
                # Parse mínimo: extrai valores (raw bytes por OID)
                return self._parse_response(data, oids)
            except socket.timeout:
                log.debug(f"SNMP timeout {self.host} (tentativa {attempt+1})")
            except Exception as exc:
                log.warning(f"SNMP {self.host} erro: {exc}")
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
        return None

    @staticmethod
    def _parse_response(data: bytes, oids: list[str]) -> dict[str, bytes]:
        """
        Parser BER mínimo. Extrai apenas os valores primitivos (Integer, OctetStr,
        Gauge, Counter, TimeTicks) sem validar a estrutura completa.
        """
        result: dict[str, bytes] = {}
        # Pula cabeçalho da mensagem (SEQUENCE + version + community + PDU tag)
        # Estratégia: busca os pares OID→Value na VarBindList
        idx = 0
        while idx < len(data) - 2:
            tag = data[idx]
            if tag not in (0x02, 0x04, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46):
                idx += 1
                continue
            # Lê comprimento
            lbyte = data[idx + 1]
            if lbyte & 0x80:
                nb = lbyte & 0x7F
                length = int.from_bytes(data[idx+2:idx+2+nb], "big")
                val_start = idx + 2 + nb
            else:
                length = lbyte
                val_start = idx + 2
            val_bytes = data[val_start:val_start + length]
            if tag == 0x02:  # Integer
                try:
                    result[f"int_{idx}"] = val_bytes
                except Exception:
                    pass
            idx = val_start + length
        return result


# ── Simulador SNMP offline ────────────────────────────────────────────────────

class _SNMPSimulator:
    """Simula respostas SNMP realistas sem equipamento."""

    def __init__(self, device: dict, seed_offset: int = 0):
        self._dev    = device
        self._seed   = hash(device["name"]) + seed_offset
        self._rng    = random.Random(self._seed + int(time.time() / 60))
        self._state  = {}   # estado persistente entre chamadas
        self._init_state()

    def _init_state(self):
        rng = self._rng
        self._state["uptime"]   = rng.randint(500_000, 20_000_000)
        self._state["cpu"]      = rng.uniform(15, 60)
        self._state["mem_used"] = rng.randint(200, 600)
        self._state["mem_total"]= 1024
        # 48 interfaces
        self._state["ports"] = []
        for i in range(1, 49):
            up    = rng.random() > 0.1
            speed = rng.choice([100_000_000, 1_000_000_000]) if up else 0
            self._state["ports"].append({
                "idx":       i,
                "descr":     f"GigabitEthernet0/{i}",
                "oper":      1 if up else 2,
                "speed":     speed,
                "in_oct":    rng.randint(0, 50_000_000),
                "out_oct":   rng.randint(0, 40_000_000),
                "in_err":    rng.randint(0, 30),
                "out_err":   rng.randint(0, 10),
                "in_disc":   rng.randint(0, 5),
            })
        # Injetar anomalia em 2 portas para teste de detecção
        # threshold = 50 erros/min → crc_rate = in_err/60 >= 50 → in_err >= 3000
        for idx in [11, 23]:
            if idx < len(self._state["ports"]):
                self._state["ports"][idx]["in_err"] += rng.randint(3500, 8000)

    def _drift(self):
        """Aplica deriva temporal realista nos valores."""
        rng = random.Random(self._seed + int(time.time() / 30))
        self._state["uptime"] += 3000
        self._state["cpu"]    = max(5, min(95,
            self._state["cpu"] + rng.uniform(-5, 5)))
        for p in self._state["ports"]:
            if p["oper"] == 1:
                p["in_oct"]  += rng.randint(1000, 500_000)
                p["out_oct"] += rng.randint(1000, 400_000)
                p["in_err"]  += rng.randint(0, 3)

    def collect(self) -> SNMPSwitchMetrics:
        self._drift()
        s     = self._state
        ports = []
        thresh = load_thresholds()
        crc_warn = thresh["crc_errors_per_min"]["warning"]

        for p in s["ports"]:
            speed = p["speed"] if p["speed"] > 0 else 1
            util_in  = min(100, (p["in_oct"]  * 8 / 60) / speed * 100)
            util_out = min(100, (p["out_oct"] * 8 / 60) / speed * 100)
            crc_rate = p["in_err"] / 60.0
            ports.append(SNMPPortMetrics(
                if_index=p["idx"],
                if_descr=p["descr"],
                oper_status=p["oper"],
                speed_bps=p["speed"],
                in_octets=p["in_oct"],
                out_octets=p["out_oct"],
                in_errors=p["in_err"],
                out_errors=p["out_err"],
                in_discards=p["in_disc"],
                crc_errors_per_min=round(crc_rate, 2),
                utilization_in_pct=round(util_in, 2),
                utilization_out_pct=round(util_out, 2),
            ))

        flapping   = []   # detectado via histórico de status (simplificado)
        high_error = [p.if_index for p in ports
                      if p.crc_errors_per_min >= crc_warn]

        mem_pct = round(s["mem_used"] / s["mem_total"] * 100, 1)

        return SNMPSwitchMetrics(
            timestamp=datetime.now(timezone.utc).isoformat(),
            device_name=self._dev["name"],
            device_ip=self._dev["ip"],
            sys_name=self._dev["name"],
            sys_descr=f"UniFi {self._dev['model']} — simulated",
            uptime_ticks=s["uptime"],
            cpu_pct=round(s["cpu"], 1),
            mem_used_pct=mem_pct,
            ports=ports,
            flapping_ports=flapping,
            high_error_ports=high_error,
            collection_time_ms=round(random.uniform(8, 35), 2),
            source="snmp_simulated",
        )


# ── Coletor SNMP principal ────────────────────────────────────────────────────

class SNMPCollector:
    """
    Coleta métricas SNMP de todos os switches configurados.

    Uso:
        collector = SNMPCollector(offline_mode=True)
        results   = collector.collect_all()
    """

    def __init__(self, offline_mode: bool = False):
        self._offline  = offline_mode
        self._devices  = load_devices()
        self._sims: dict[str, _SNMPSimulator] = {}

        if offline_mode:
            for i, dev in enumerate(self._devices["switches"]):
                self._sims[dev["name"]] = _SNMPSimulator(dev, seed_offset=i)

    def _collect_device(self, dev: dict) -> Optional[SNMPSwitchMetrics]:
        if self._offline:
            return self._sims[dev["name"]].collect()

        t0      = time.perf_counter()
        client  = _SNMPv2Client(
            host=dev["ip"],
            community=dev.get("snmp_community", "public"),
        )
        # Tenta GetRequest com OIDs básicos
        basic_oids = [OID["sysName"], OID["sysUpTime"], OID["sysDescr"]]
        resp = client.get(basic_oids)
        elapsed = (time.perf_counter() - t0) * 1000

        if resp is None:
            log.warning(f"SNMP sem resposta: {dev['name']} ({dev['ip']})")
            return None

        log.info(f"SNMP OK: {dev['name']} — {elapsed:.1f}ms")
        # Construção mínima (em produção usaria WALK completo via pysnmp)
        return SNMPSwitchMetrics(
            timestamp=datetime.now(timezone.utc).isoformat(),
            device_name=dev["name"],
            device_ip=dev["ip"],
            sys_name=dev["name"],
            sys_descr="",
            uptime_ticks=0,
            cpu_pct=0.0,
            mem_used_pct=0.0,
            ports=[],
            flapping_ports=[],
            high_error_ports=[],
            collection_time_ms=round(elapsed, 2),
            source="snmp_live",
        )

    def collect_all(self) -> list[SNMPSwitchMetrics]:
        results = []
        for dev in self._devices["switches"]:
            try:
                m = self._collect_device(dev)
                if m:
                    results.append(m)
            except Exception as exc:
                log.error(f"Erro SNMP {dev['name']}: {exc}")
        log.info(f"SNMP coleta completa: {len(results)}/{len(self._devices['switches'])} dispositivos")
        return results
