"""
ai/failure_prediction.py
========================
Previsão de falhas em switches com horizonte de até 12 horas.

Pipeline:
  1. Séries temporais por switch (temperatura, CPU, CRC, PoE, latência)
  2. Engenharia de features temporais:
       - Médias móveis (5, 15, 30 amostras)
       - Tendência linear (slope via regressão)
       - Volatilidade (std em janela)
       - Taxa de variação (delta relativo)
       - Crossing de thresholds (contador)
  3. Random Forest → probabilidade de falha (0–100%)
  4. Gradient Boosting → confirmação e importância de features
  5. Ensemble: média ponderada RF 55% + GB 45%
  6. Horizonte de previsão: 1h / 6h / 12h
  7. Explicação: quais indicadores estão conduzindo ao risco

Treinamento com dados históricos sintéticos + dados reais acumulados.
Persistência do modelo em disco.
"""

from __future__ import annotations

import pickle
import threading
import warnings
import numpy as np
import pandas as pd
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

warnings.filterwarnings("ignore", category=UserWarning)

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import cross_val_score

from configs.logger import get_logger
from configs.settings import load_thresholds, BASE_DIR

log = get_logger("ai.prediction")

MODEL_DIR = BASE_DIR / "ai" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# ── Features temporais ────────────────────────────────────────────────────────
RAW_METRICS = [
    "temperature_c",
    "cpu_pct",
    "mem_pct",
    "poe_utilization_pct",
    "crc_error_rate",
    "port_error_rate",
    "latency_avg_ms",
    "packet_loss_pct",
]

# Para cada métrica raw, estas features derivadas são geradas:
TEMPORAL_SUFFIXES = [
    "_ma5",          # média móvel 5 amostras
    "_ma15",         # média móvel 15 amostras
    "_ma30",         # média móvel 30 amostras
    "_slope",        # inclinação (regressão linear)
    "_volatility",   # desvio padrão na janela
    "_delta",        # variação relativa (última - primeira) / primeira
    "_threshold_crossings",  # quantas vezes cruzou o threshold de warning
]

ALL_FEATURES = [f"{m}{s}" for m in RAW_METRICS for s in TEMPORAL_SUFFIXES]

# ── Modelos de dados ───────────────────────────────────────────────────────────

@dataclass
class FailurePrediction:
    timestamp: str
    device_name: str
    risk_1h_pct: float       # 0–100
    risk_6h_pct: float
    risk_12h_pct: float
    risk_level: str          # "baixo" | "médio" | "alto" | "crítico"
    confidence: float        # 0–1
    leading_indicators: list[dict]   # features mais relevantes
    recommendation: str
    alerts: list[str]
    model_version: str
    data_points_used: int

    def to_dict(self) -> dict:
        return asdict(self)


# ── Buffer de séries temporais por dispositivo ────────────────────────────────

class TimeSeriesBuffer:
    """
    Mantém janela deslizante de métricas brutas por dispositivo.
    Necessário para calcular features temporais.
    """

    WINDOW = 60   # amostras (ex: 60 × 30s = 30 min de histórico)

    def __init__(self):
        self._data:  dict[str, list[dict]] = {}
        self._lock   = threading.Lock()

    def push(self, device: str, snapshot: dict):
        """Adiciona snapshot de métricas para um dispositivo."""
        with self._lock:
            if device not in self._data:
                self._data[device] = []
            self._data[device].append({**snapshot,
                                       "ts": datetime.now(timezone.utc).isoformat()})
            if len(self._data[device]) > self.WINDOW:
                self._data[device].pop(0)

    def get(self, device: str) -> list[dict]:
        with self._lock:
            return list(self._data.get(device, []))

    def devices(self) -> list[str]:
        with self._lock:
            return list(self._data.keys())

    def __len__(self):
        with self._lock:
            return sum(len(v) for v in self._data.values())


# ── Engenharia de features temporais ─────────────────────────────────────────

class TemporalFeatureEngineer:
    """Transforma janela de snapshots em vetor de features para o modelo."""

    def __init__(self):
        self._thresholds = load_thresholds()

    def _slope(self, series: np.ndarray) -> float:
        """Inclinação via regressão linear simples."""
        if len(series) < 2:
            return 0.0
        x = np.arange(len(series), dtype=float)
        # slope = cov(x,y) / var(x)
        xm = x.mean()
        ym = series.mean()
        num = ((x - xm) * (series - ym)).sum()
        den = ((x - xm) ** 2).sum()
        return float(num / den) if den != 0 else 0.0

    def _threshold_crossings(self, series: np.ndarray, metric: str) -> int:
        """Conta quantas vezes o valor cruzou o threshold de warning."""
        thresh_map = {
            "temperature_c":      self._thresholds["temperature"]["warning"],
            "cpu_pct":            self._thresholds["cpu"]["warning"],
            "mem_pct":            self._thresholds["memory"]["warning"],
            "poe_utilization_pct":self._thresholds["poe"]["warning_pct"],
            "latency_avg_ms":     self._thresholds["latency_ms"]["warning"],
            "packet_loss_pct":    self._thresholds["packet_loss_pct"]["warning"],
            "crc_error_rate":     self._thresholds["crc_errors_per_min"]["warning"] / 60,
            "port_error_rate":    self._thresholds["crc_errors_per_min"]["warning"] / 60,
        }
        limit = thresh_map.get(metric, float("inf"))
        crossings = 0
        above = False
        for v in series:
            now_above = v >= limit
            if now_above != above:
                crossings += 1
            above = now_above
        return crossings

    def extract(self, snapshots: list[dict]) -> Optional[np.ndarray]:
        """
        snapshots: lista de dicts com chaves = RAW_METRICS
        Retorna vetor numpy com ALL_FEATURES ou None se dados insuficientes.
        """
        if len(snapshots) < 5:
            return None

        df = pd.DataFrame(snapshots)[
            [m for m in RAW_METRICS if m in pd.DataFrame(snapshots).columns]
        ].fillna(0)

        # Garante que todas as colunas existam
        for m in RAW_METRICS:
            if m not in df.columns:
                df[m] = 0.0

        features = []
        for m in RAW_METRICS:
            series = df[m].values.astype(float)
            n = len(series)

            ma5  = float(np.mean(series[-5:]))  if n >= 5  else float(np.mean(series))
            ma15 = float(np.mean(series[-15:])) if n >= 15 else float(np.mean(series))
            ma30 = float(np.mean(series[-30:])) if n >= 30 else float(np.mean(series))

            slope      = self._slope(series)
            volatility = float(np.std(series)) if n > 1 else 0.0

            first = series[0] if series[0] != 0 else 1e-9
            delta = float((series[-1] - series[0]) / abs(first))

            crossings = self._threshold_crossings(series, m)

            features.extend([ma5, ma15, ma30, slope, volatility, delta, crossings])

        return np.array(features, dtype=np.float64)


# ── Gerador de dados sintéticos para treinamento ──────────────────────────────

class SyntheticDataGenerator:
    """
    Gera séries temporais sintéticas de operação normal e pré-falha
    para bootstrapping do modelo antes de ter dados reais suficientes.
    """

    def __init__(self, seed: int = 42):
        self._rng = np.random.RandomState(seed)
        self._eng = TemporalFeatureEngineer()

    def _normal_series(self, n: int = 60) -> list[dict]:
        """Série de operação normal."""
        rng = self._rng
        return [{
            "temperature_c":       rng.normal(55, 4),
            "cpu_pct":             rng.normal(30, 8),
            "mem_pct":             rng.normal(45, 6),
            "poe_utilization_pct": rng.normal(55, 8),
            "crc_error_rate":      max(0, rng.normal(0.5, 0.3)),
            "port_error_rate":     max(0, rng.normal(0.2, 0.1)),
            "latency_avg_ms":      max(0.1, rng.normal(8, 2)),
            "packet_loss_pct":     max(0, rng.normal(0.1, 0.1)),
        } for _ in range(n)]

    def _prefailure_temp_series(self, n: int = 60) -> list[dict]:
        """Temperatura crescendo progressivamente → falha iminente."""
        rng = self._rng
        t0  = rng.uniform(58, 65)
        series = []
        for i in range(n):
            temp = t0 + (i / n) * rng.uniform(20, 35) + rng.normal(0, 1.5)
            series.append({
                "temperature_c":       min(temp, 110),
                "cpu_pct":             rng.normal(35 + i * 0.3, 6),
                "mem_pct":             rng.normal(50 + i * 0.1, 5),
                "poe_utilization_pct": rng.normal(60, 8),
                "crc_error_rate":      max(0, rng.normal(0.5 + i * 0.05, 0.3)),
                "port_error_rate":     max(0, rng.normal(0.3 + i * 0.02, 0.1)),
                "latency_avg_ms":      max(0.1, rng.normal(8 + i * 0.1, 2)),
                "packet_loss_pct":     max(0, rng.normal(0.1 + i * 0.01, 0.1)),
            })
        return series

    def _prefailure_crc_series(self, n: int = 60) -> list[dict]:
        """Erros CRC crescendo → degradação de link."""
        rng = self._rng
        return [{
            "temperature_c":       rng.normal(58, 3),
            "cpu_pct":             rng.normal(32, 7),
            "mem_pct":             rng.normal(44, 5),
            "poe_utilization_pct": rng.normal(55, 7),
            "crc_error_rate":      max(0, rng.normal(0.5 * (1 + i/10), 0.4)),
            "port_error_rate":     max(0, rng.normal(0.2 * (1 + i/8), 0.2)),
            "latency_avg_ms":      max(0.1, rng.normal(8 + i * 0.3, 3)),
            "packet_loss_pct":     max(0, rng.normal(0.05 * i, 0.2)),
        } for i in range(n)]

    def _prefailure_poe_series(self, n: int = 60) -> list[dict]:
        """Oscilação e sobrecarga PoE."""
        rng = self._rng
        return [{
            "temperature_c":       rng.normal(60 + i * 0.1, 3),
            "cpu_pct":             rng.normal(28, 6),
            "mem_pct":             rng.normal(42, 5),
            "poe_utilization_pct": min(100, rng.normal(70 + i * 0.5, 10)),
            "crc_error_rate":      max(0, rng.normal(0.4, 0.3)),
            "port_error_rate":     max(0, rng.normal(0.2, 0.15)),
            "latency_avg_ms":      max(0.1, rng.normal(9, 2.5)),
            "packet_loss_pct":     max(0, rng.normal(0.08 + i * 0.005, 0.1)),
        } for i in range(n)]

    def generate(self, n_samples_per_class: int = 300) -> tuple[np.ndarray, np.ndarray]:
        """
        Retorna (X, y) onde y=0 → normal, y=1 → pré-falha.
        """
        X_list, y_list = [], []
        generators = {
            0: self._normal_series,
            1: [self._prefailure_temp_series,
                self._prefailure_crc_series,
                self._prefailure_poe_series],
        }

        for _ in range(n_samples_per_class):
            series  = self._normal_series()
            vec     = self._eng.extract(series)
            if vec is not None:
                X_list.append(vec)
                y_list.append(0)

        n_each = n_samples_per_class // 3
        for gen_fn in generators[1]:
            for _ in range(n_each):
                series = gen_fn()
                vec    = self._eng.extract(series)
                if vec is not None:
                    X_list.append(vec)
                    y_list.append(1)

        return np.array(X_list), np.array(y_list)


# ── Preditor principal ────────────────────────────────────────────────────────

class FailurePredictor:
    """
    Preditor de falhas com horizonte de 1h / 6h / 12h.

    Uso:
        predictor = FailurePredictor()
        predictor.train()
        predictor.push_metrics('SW-CORE-01', snapshot_dict)
        result = predictor.predict('SW-CORE-01')
    """

    MODEL_VERSION = "1.0.0"

    # Horizonte → fator de decaimento (falhas mais distantes = menor probabilidade)
    HORIZONS = {
        "1h":  1.00,
        "6h":  0.75,
        "12h": 0.55,
    }

    def __init__(self):
        self._buffer  = TimeSeriesBuffer()
        self._eng     = TemporalFeatureEngineer()
        self._scaler  = StandardScaler()
        self._rf: Optional[RandomForestClassifier]      = None
        self._gb: Optional[GradientBoostingClassifier]  = None
        self._trained = False
        self._lock    = threading.Lock()
        self._cv_score = 0.0

        self._load_model()
        if not self._trained:
            log.info("Modelo não encontrado — treinando com dados sintéticos...")
            self.train()

    # ── Persistência ─────────────────────────────────────────────────────────

    def _model_path(self) -> Path:
        return MODEL_DIR / "failure_predictor.pkl"

    def _save_model(self):
        try:
            payload = {
                "scaler":    self._scaler,
                "rf":        self._rf,
                "gb":        self._gb,
                "cv_score":  self._cv_score,
                "version":   self.MODEL_VERSION,
            }
            with open(self._model_path(), "wb") as f:
                pickle.dump(payload, f)
            log.info(f"Preditor salvo — {self._model_path()} (CV={self._cv_score:.3f})")
        except Exception as exc:
            log.warning(f"Não foi possível salvar preditor: {exc}")

    def _load_model(self):
        path = self._model_path()
        if not path.exists():
            return
        try:
            with open(path, "rb") as f:
                p = pickle.load(f)
            self._scaler   = p["scaler"]
            self._rf       = p["rf"]
            self._gb       = p["gb"]
            self._cv_score = p.get("cv_score", 0.0)
            self._trained  = True
            log.info(f"Preditor carregado — v{p.get('version')} CV={self._cv_score:.3f}")
        except Exception as exc:
            log.warning(f"Não foi possível carregar preditor: {exc}")

    # ── Treinamento ───────────────────────────────────────────────────────────

    def train(self, extra_X: Optional[np.ndarray] = None,
              extra_y: Optional[np.ndarray] = None) -> bool:
        """
        Treina com dados sintéticos + dados reais opcionais.
        extra_X / extra_y: amostras reais rotuladas para fine-tuning.
        """
        log.info("Gerando dataset sintético para treinamento...")
        gen   = SyntheticDataGenerator(seed=42)
        X, y  = gen.generate(n_samples_per_class=300)

        if extra_X is not None and len(extra_X) > 0:
            X = np.vstack([X, extra_X])
            y = np.concatenate([y, extra_y])

        log.info(f"Dataset: {len(X)} amostras  "
                 f"(normal={sum(y==0)}  pré-falha={sum(y==1)})")

        with self._lock:
            try:
                X_scaled = self._scaler.fit_transform(X)

                # Random Forest
                self._rf = RandomForestClassifier(
                    n_estimators=150,
                    max_depth=12,
                    min_samples_leaf=5,
                    class_weight="balanced",
                    random_state=42,
                    n_jobs=-1,
                )
                self._rf.fit(X_scaled, y)

                # Gradient Boosting (substituto do XGBoost)
                self._gb = GradientBoostingClassifier(
                    n_estimators=100,
                    max_depth=5,
                    learning_rate=0.1,
                    subsample=0.8,
                    random_state=42,
                )
                self._gb.fit(X_scaled, y)

                # Cross-validation (3-fold para rapidez)
                cv = cross_val_score(self._rf, X_scaled, y, cv=3,
                                     scoring="f1", n_jobs=-1)
                self._cv_score = float(np.mean(cv))

                self._trained = True
                log.info(f"Treinamento concluído — RF F1={self._cv_score:.3f}")
                self._save_model()
                return True

            except Exception as exc:
                log.error(f"Erro no treinamento do preditor: {exc}")
                return False

    # ── Ingestão de métricas ──────────────────────────────────────────────────

    def push_metrics(self, device: str, snapshot: dict):
        """
        Adiciona snapshot de métricas ao buffer temporal do dispositivo.
        snapshot deve conter as chaves de RAW_METRICS (valores parciais OK).
        """
        self._buffer.push(device, snapshot)

    def push_from_collectors(self, sw, snmp=None, ping=None):
        """Helper: converte objetos dos coletores em snapshot e faz push."""
        snap: dict = {
            "temperature_c":       sw.temperature_c,
            "cpu_pct":             sw.cpu_pct,
            "mem_pct":             sw.mem_pct,
            "poe_utilization_pct": round(sw.poe_total_w /
                                        max(sw.poe_budget_w, 1) * 100, 2),
            "crc_error_rate":      0.0,
            "port_error_rate":     0.0,
            "latency_avg_ms":      0.0,
            "packet_loss_pct":     0.0,
        }
        if snmp:
            crc_total = sum(p.crc_errors_per_min for p in snmp.ports)
            snap["crc_error_rate"]  = crc_total / max(len(snmp.ports), 1)
            port_errs = sum(p.in_errors + p.out_errors for p in snmp.ports)
            snap["port_error_rate"] = port_errs / max(len(snmp.ports), 1)
        if ping:
            snap["latency_avg_ms"]  = ping.rtt_avg_ms
            snap["packet_loss_pct"] = ping.packet_loss_pct

        self._buffer.push(sw.device_name, snap)

    # ── Predição ──────────────────────────────────────────────────────────────

    def _feature_importance_top(self, vec: np.ndarray) -> list[dict]:
        """Retorna as features mais relevantes para a predição."""
        if self._rf is None:
            return []
        importances = self._rf.feature_importances_
        # Combina importância do modelo com magnitude do valor
        scaled_vec  = self._scaler.transform(vec.reshape(1, -1))[0]
        score       = importances * np.abs(scaled_vec)
        top_idx     = np.argsort(score)[::-1][:5]
        return [
            {
                "feature":    ALL_FEATURES[i] if i < len(ALL_FEATURES) else f"f{i}",
                "importance": round(float(importances[i]), 4),
                "value":      round(float(vec[i]), 3),
            }
            for i in top_idx
        ]

    def predict(self, device: str) -> Optional[FailurePrediction]:
        """
        Gera previsão de falha para o dispositivo informado.
        Retorna None se não houver dados suficientes.
        """
        snapshots = self._buffer.get(device)
        if len(snapshots) < 5:
            log.warning(f"Dados insuficientes para {device}: "
                        f"{len(snapshots)} amostras (mínimo 5)")
            return None

        vec = self._eng.extract(snapshots)
        if vec is None:
            return None

        if not self._trained:
            log.warning("Modelo não treinado — retornando None")
            return None

        with self._lock:
            try:
                X_scaled = self._scaler.transform(vec.reshape(1, -1))

                # Probabilidade de falha (classe 1)
                prob_rf = float(self._rf.predict_proba(X_scaled)[0][1])
                prob_gb = float(self._gb.predict_proba(X_scaled)[0][1])
                prob    = 0.55 * prob_rf + 0.45 * prob_gb
                base_risk = prob * 100

                # Ajuste por horizonte temporal
                risk_1h  = round(min(100, base_risk * self.HORIZONS["1h"]), 1)
                risk_6h  = round(min(100, base_risk * self.HORIZONS["6h"]), 1)
                risk_12h = round(min(100, base_risk * self.HORIZONS["12h"]), 1)

                # Nível de risco
                thresh = load_thresholds()
                t_crit = thresh["ai"]["failure_risk_critical"]
                t_warn = thresh["ai"]["failure_risk_warning"]
                if risk_1h >= t_crit:
                    level = "crítico"
                elif risk_1h >= t_warn:
                    level = "alto"
                elif risk_1h >= t_warn * 0.5:
                    level = "médio"
                else:
                    level = "baixo"

                # Confiança baseada no CV score e tamanho do buffer
                data_confidence = min(1.0, len(snapshots) / 30)
                confidence = round(self._cv_score * data_confidence, 3)

                # Principais indicadores
                indicators = self._feature_importance_top(vec)

                # Recomendação automática
                rec = self._recommendation(level, indicators, snapshots)

                # Alertas
                alerts = []
                if level in ("alto", "crítico"):
                    alerts.append(
                        f"[{level.upper()}] Risco de falha em {device}: "
                        f"{risk_1h}% (1h) / {risk_6h}% (6h) / {risk_12h}% (12h)"
                    )

                return FailurePrediction(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    device_name=device,
                    risk_1h_pct=risk_1h,
                    risk_6h_pct=risk_6h,
                    risk_12h_pct=risk_12h,
                    risk_level=level,
                    confidence=confidence,
                    leading_indicators=indicators,
                    recommendation=rec,
                    alerts=alerts,
                    model_version=self.MODEL_VERSION,
                    data_points_used=len(snapshots),
                )

            except Exception as exc:
                log.error(f"Erro na predição {device}: {exc}")
                return None

    @staticmethod
    def _recommendation(level: str, indicators: list[dict],
                         snapshots: list[dict]) -> str:
        """Gera recomendação operacional baseada nos indicadores."""
        if not snapshots:
            return "Monitorar normalmente."

        last = snapshots[-1]
        parts = []

        if last.get("temperature_c", 0) >= 68:
            parts.append("Verificar ventilação e limpeza do equipamento")
        if last.get("poe_utilization_pct", 0) >= 80:
            parts.append("Redistribuir carga PoE entre switches")
        if last.get("crc_error_rate", 0) >= 1.0:
            parts.append("Inspecionar cabos e SFPs com erros CRC")
        if last.get("cpu_pct", 0) >= 70:
            parts.append("Verificar broadcast storms e loops de rede")
        if last.get("latency_avg_ms", 0) >= 50:
            parts.append("Investigar saturação de uplink")

        if not parts:
            if level == "médio":
                parts = ["Monitorar tendência nas próximas horas"]
            else:
                parts = ["Sistema operando normalmente"]

        return ". ".join(parts) + "."

    # ── Status ────────────────────────────────────────────────────────────────

    @property
    def is_trained(self) -> bool:
        return self._trained

    def stats(self) -> dict:
        return {
            "trained":          self._trained,
            "cv_f1_score":      self._cv_score,
            "model_version":    self.MODEL_VERSION,
            "buffer_snapshots": len(self._buffer),
            "devices_tracked":  self._buffer.devices(),
            "n_features":       len(ALL_FEATURES),
        }
