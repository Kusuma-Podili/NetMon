"""
NetMonitor Digital Optical Monitoring (DOM / DDM) & SFP+/QSFP Telemetry
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Monitors transceiver optical power levels, TX/RX optical power (dBm),
laser bias current (mA), supply voltage, and internal operating temperature (SFF-8472 / SFF-8636).
"""

from __future__ import annotations
import math
from typing import Dict, Any, List


class OpticalTransceiverTelemetry:
    TX_POWER_WARNING_THRESHOLD_DBM = -10.0
    RX_POWER_WARNING_THRESHOLD_DBM = -18.0

    @staticmethod
    def mw_to_dbm(mw: float) -> float:
        if mw <= 0.0001:
            return -40.0
        return 10.0 * math.log10(mw)

    @staticmethod
    def evaluate_optic_health(
        port_name: str,
        tx_power_dbm: float,
        rx_power_dbm: float,
        temp_celsius: float,
        bias_ma: float,
    ) -> Dict[str, Any]:
        alarms = []
        if rx_power_dbm < -20.0:
            alarms.append("RX_LOW_OPTICAL_POWER_ALARM")
        elif rx_power_dbm > -1.0:
            alarms.append("RX_HIGH_OPTICAL_POWER_ALARM")

        if temp_celsius > 70.0:
            alarms.append("HIGH_TEMPERATURE_ALARM")

        return {
            "port": port_name,
            "tx_power_dbm": round(tx_power_dbm, 2),
            "rx_power_dbm": round(rx_power_dbm, 2),
            "temperature_c": round(temp_celsius, 1),
            "bias_current_ma": round(bias_ma, 2),
            "status": "CRITICAL" if alarms else "HEALTHY",
            "alarms": alarms,
        }
