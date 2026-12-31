"""Deterministic PCB Impedance (Hammerstad-Jensen 1980 / IPC-2141A) & IPC-2152 Current Solver."""

from __future__ import annotations

import math
from typing import Any, Dict, Optional

ETA0 = 376.730313461  # Free-space wave impedance (Ohms)
C0 = 299792458.0  # Speed of light (m/s)


def _solve_microstrip(w: float, s: float, h: float, t: float, er: float) -> Dict[str, float]:
    u = w / h
    th = t / h
    coth_sq = (1.0 / math.tanh(math.sqrt(6.517 * u))) ** 2
    du1 = (th / math.pi) * math.log(1.0 + (4.0 * math.e) / (th * coth_sq))
    dur = 0.5 * (1.0 + 1.0 / math.cosh(math.sqrt(er - 1.0))) * du1
    ur = u + dur

    a = (
        1.0
        + (1.0 / 49.0) * math.log((ur**4 + (ur / 52.0) ** 2) / (ur**4 + 0.432))
        + (1.0 / 18.7) * math.log(1.0 + (ur / 18.1) ** 3)
    )
    b = 0.564 * (((er - 0.9) / (er + 3.0)) ** 0.053)
    e_eff = (er + 1.0) / 2.0 + ((er - 1.0) / 2.0) * ((1.0 + 10.0 / ur) ** (-a * b))

    fu = 6.0 + (2.0 * math.pi - 6.0) * math.exp(-((30.666 / ur) ** 0.7528))
    z01 = (ETA0 / (2.0 * math.pi)) * math.log(fu / ur + math.sqrt(1.0 + (2.0 / ur) ** 2))
    z0 = z01 / math.sqrt(e_eff)

    coupling = 0.48 * math.exp(-0.96 * (s / h))
    z_diff = 2.0 * z0 * (1.0 - coupling)
    z_odd = z_diff / 2.0
    z_even = (z0 * z0) / z_odd
    tpd_ps_per_mm = (math.sqrt(e_eff) / C0) * 1e9

    return {
        "model": "Surface Microstrip (Hammerstad-Jensen 1980)",
        "z0_ohm": round(z0, 3),
        "zdiff_ohm": round(z_diff, 3),
        "zodd_ohm": round(z_odd, 3),
        "zeven_ohm": round(z_even, 3),
        "effective_er": round(e_eff, 4),
        "propagation_delay_ps_per_mm": round(tpd_ps_per_mm, 3),
    }


def _solve_stripline(w: float, s: float, h: float, t: float, er: float) -> Dict[str, float]:
    b_total = 2.0 * h + t
    denom = 0.8 * w + t
    ratio = (1.9 * b_total) / denom
    z0 = (60.0 / math.sqrt(er)) * math.log(max(1.05, ratio))

    coupling = 0.347 * math.exp(-2.9 * (s / b_total))
    z_diff = 2.0 * z0 * (1.0 - coupling)
    z_odd = z_diff / 2.0
    z_even = (z0 * z0) / z_odd
    e_eff = er
    tpd_ps_per_mm = (math.sqrt(e_eff) / C0) * 1e9

    return {
        "model": "Centered Stripline (IPC-2141A)",
        "z0_ohm": round(z0, 3),
        "zdiff_ohm": round(z_diff, 3),
        "zodd_ohm": round(z_odd, 3),
        "zeven_ohm": round(z_even, 3),
        "effective_er": round(e_eff, 4),
        "propagation_delay_ps_per_mm": round(tpd_ps_per_mm, 3),
    }


def calc_pcb_impedance_ipc2152(
    topology: str = "microstrip",
    unit: str = "mil",
    trace_width: float = 7.0,
    pair_spacing: float = 6.0,
    dielectric_height: float = 4.0,
    copper_thickness: float = 1.38,
    er: float = 4.2,
    current_a: float = 3.0,
    temp_rise_c: float = 10.0,
    copper_oz: float = 1.0,
    layer: str = "external",
    plane_factor: float = 0.72,
    trace_length_mm: float = 100.0,
    ambient_temp_c: float = 25.0,
    mode: str = "both",
    given_width_mil: Optional[float] = None,
) -> Dict[str, Any]:
    """Compute Hammerstad-Jensen/IPC-2141A impedance and IPC-2152 trace width/temp rise/voltage drop."""
    topo = topology.lower().strip()
    if topo not in {"microstrip", "stripline"}:
        raise ValueError("topology must be 'microstrip' or 'stripline'.")
    unit_norm = unit.lower().strip()
    if unit_norm not in {"mil", "mm"}:
        raise ValueError("unit must be 'mil' or 'mm'.")
    layer_norm = layer.lower().strip()
    if layer_norm not in {"external", "internal"}:
        raise ValueError("layer must be 'external' or 'internal'.")
    mode_norm = mode.lower().strip()
    if mode_norm not in {"both", "impedance", "ipc2152"}:
        raise ValueError("mode must be 'both', 'impedance', or 'ipc2152'.")

    if er <= 1.0 or er > 30.0:
        raise ValueError("er (dielectric constant) must be in (1.0, 30.0].")
    for fname, val in (
        ("trace_width", trace_width),
        ("pair_spacing", pair_spacing),
        ("dielectric_height", dielectric_height),
        ("copper_thickness", copper_thickness),
        ("current_a", current_a),
        ("temp_rise_c", temp_rise_c),
        ("copper_oz", copper_oz),
        ("plane_factor", plane_factor),
        ("trace_length_mm", trace_length_mm),
    ):
        if not isinstance(val, (int, float)) or math.isnan(val) or math.isinf(val) or val <= 0:
            raise ValueError(f"{fname} must be a positive finite number.")

    out: Dict[str, Any] = {"mode": mode_norm, "topology": topo, "unit": unit_norm}

    if mode_norm in {"both", "impedance"}:
        imp = (
            _solve_microstrip(trace_width, pair_spacing, dielectric_height, copper_thickness, er)
            if topo == "microstrip"
            else _solve_stripline(trace_width, pair_spacing, dielectric_height, copper_thickness, er)
        )
        out["impedance"] = imp
        out["z0_ohm"] = imp["z0_ohm"]
        out["zdiff_ohm"] = imp["zdiff_ohm"]

    if mode_norm in {"both", "ipc2152"}:
        k = 0.048 if layer_norm == "external" else 0.024
        thickness_mil = copper_oz * 1.378

        if given_width_mil is not None:
            if given_width_mil <= 0:
                raise ValueError("given_width_mil must be > 0 when provided.")
            width_mil = float(given_width_mil)
            area_mil2 = width_mil * thickness_mil
            effective_base_area = area_mil2 / plane_factor
            # Invert I = k * (dT^0.44) * (A_base^0.725) => dT = (I / (k * A_base^0.725))^(1/0.44)
            dt_actual = (current_a / (k * (effective_base_area**0.725))) ** (1.0 / 0.44)
        else:
            dt_actual = float(temp_rise_c)
            base_area_mil2 = (current_a / (k * (dt_actual**0.44))) ** (1.0 / 0.725)
            area_mil2 = base_area_mil2 * plane_factor
            width_mil = area_mil2 / thickness_mil

        width_mm = width_mil * 0.0254
        area_mm2 = area_mil2 * 0.00064516
        t_op = ambient_temp_c + dt_actual
        rho_cu = 1.724e-8 * (1.0 + 0.00393 * (t_op - 20.0))
        area_m2 = area_mm2 * 1e-6
        resistance_ohm = (rho_cu * (trace_length_mm / 1000.0)) / area_m2
        v_drop_v = current_a * resistance_ohm
        power_w = (current_a**2) * resistance_ohm

        ipc = {
            "layer": layer_norm,
            "current_a": round(current_a, 4),
            "copper_oz": copper_oz,
            "plane_factor": plane_factor,
            "trace_width_mil": round(width_mil, 3),
            "trace_width_mm": round(width_mm, 4),
            "area_mil2": round(area_mil2, 3),
            "area_mm2": round(area_mm2, 5),
            "temp_rise_c": round(dt_actual, 3),
            "operating_temp_c": round(t_op, 2),
            "resistance_mohm": round(resistance_ohm * 1000.0, 3),
            "v_drop_mv": round(v_drop_v * 1000.0, 3),
            "power_loss_w": round(power_w, 4),
        }
        out["ipc2152"] = ipc
        out["trace_width_mil"] = ipc["trace_width_mil"]
        out["trace_width_mm"] = ipc["trace_width_mm"]
        out["temp_rise_c"] = ipc["temp_rise_c"]
        out["v_drop_mv"] = ipc["v_drop_mv"]

    return out
