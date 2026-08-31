"""
NetMonitor Synthetic IP SLA Prober & VoIP MOS Score Estimator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Calculates ITU-T G.107 E-Model transmission rating factor (R-factor) and
Mean Opinion Score (MOS: 1.0 to 4.5) based on one-way delay, packet loss %, and inter-packet jitter.
"""

from __future__ import annotations
from typing import Dict, Any, List
import math


class IPSLAProbeResult:
    def __init__(
        self,
        target_host: str,
        round_trip_time_ms: float,
        jitter_ms: float,
        packet_loss_pct: float,
        mos_score: float,
        r_factor: float,
        sla_compliant: bool,
    ):
        self.target_host = target_host
        self.rtt_ms = round_trip_time_ms
        self.jitter_ms = jitter_ms
        self.packet_loss_pct = packet_loss_pct
        self.mos_score = mos_score
        self.r_factor = r_factor
        self.sla_compliant = sla_compliant

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target_host,
            "rtt_ms": round(self.rtt_ms, 2),
            "jitter_ms": round(self.jitter_ms, 2),
            "loss_pct": round(self.packet_loss_pct, 2),
            "mos_score": round(self.mos_score, 2),
            "r_factor": round(self.r_factor, 1),
            "compliant": self.sla_compliant,
        }


class SyntheticSLAEngine:
    @staticmethod
    def calculate_voip_mos(rtt_ms: float, jitter_ms: float, loss_pct: float) -> float:
        """
        Calculates ITU-T G.107 E-Model MOS (1.0 - 4.5).
        Effective Latency d = RTT/2 + 2*Jitter + 10ms codec buffering.
        """
        d = (rtt_ms / 2.0) + (jitter_ms * 2.0) + 10.0
        if d > 160.0:
            id_delay = 0.024 * d + 0.11 * (d - 160.0)
        else:
            id_delay = 0.024 * d

        # Equipment impairment for G.711 codec with packet loss
        ie_loss = 30.0 * (loss_pct / (loss_pct + 15.0)) if loss_pct > 0 else 0.0

        r_val = 94.0 - id_delay - ie_loss
        r_val = max(0.0, min(100.0, r_val))

        if r_val < 0:
            return 1.0
        elif r_val > 100:
            return 4.5
        else:
            mos = 1.0 + 0.035 * r_val + (r_val * (r_val - 60.0) * (100.0 - r_val) * 7.0e-6)
            return max(1.0, min(4.5, mos))

    @classmethod
    def evaluate_probe(
        cls,
        target_host: str,
        rtt_samples: List[float],
        packet_loss_pct: float,
        sla_max_rtt: float = 100.0,
        sla_max_loss: float = 1.0,
        sla_min_mos: float = 4.0,
    ) -> IPSLAProbeResult:
        if not rtt_samples:
            return IPSLAProbeResult(target_host, 0.0, 0.0, 100.0, 1.0, 0.0, False)

        avg_rtt = sum(rtt_samples) / len(rtt_samples)
        # Compute inter-packet jitter RFC 3550
        jitters = [abs(rtt_samples[i] - rtt_samples[i - 1]) for i in range(1, len(rtt_samples))]
        avg_jitter = sum(jitters) / len(jitters) if jitters else 0.0

        mos = cls.calculate_voip_mos(avg_rtt, avg_jitter, packet_loss_pct)
        r_factor = 94.0 - (0.024 * (avg_rtt / 2.0 + avg_jitter * 2.0)) - (30.0 * packet_loss_pct / (packet_loss_pct + 15.0))

        compliant = (
            avg_rtt <= sla_max_rtt
            and packet_loss_pct <= sla_max_loss
            and mos >= sla_min_mos
        )

        return IPSLAProbeResult(
            target_host=target_host,
            round_trip_time_ms=avg_rtt,
            jitter_ms=avg_jitter,
            packet_loss_pct=packet_loss_pct,
            mos_score=mos,
            r_factor=r_factor,
            sla_compliant=compliant,
        )
