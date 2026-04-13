# backend/mcp_engine.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# MCP Core Engine – Tool Registry + Execution Dispatcher

from loguru import logger
from typing import Any, Dict, Callable
import importlib


class MCPEngine:
    """
    Model Context Protocol execution engine.
    Centralized tool registry and dispatcher.
    """

    def __init__(self):
        self._registry: Dict[str, Callable] = {}
        self._register_core_tools()
        logger.info(f"MCP Engine initialized | tools registered: {list(self._registry.keys())}")

    def register(self, name: str, fn: Callable):
        if name in self._registry:
            logger.warning(f"Overwriting existing MCP tool: {name}")
        self._registry[name] = fn
        logger.debug(f"MCP tool registered: {name}")

    def execute(self, tool_name: str, args: Dict[str, Any]) -> Any:
        if tool_name not in self._registry:
            raise ValueError(f"Unknown MCP tool: '{tool_name}'. Available: {list(self._registry.keys())}")
        logger.info(f"Executing MCP tool: {tool_name} | args_keys={list(args.keys())}")
        try:
            result = self._registry[tool_name](**args)
            logger.info(f"MCP tool '{tool_name}' completed successfully")
            return result
        except TypeError as e:
            raise ValueError(f"Invalid arguments for tool '{tool_name}': {e}")
        except Exception as e:
            logger.error(f"MCP tool '{tool_name}' failed: {e}")
            raise

    def list_tools(self):
        return list(self._registry.keys())

    def _register_core_tools(self):
        """Register all built-in MCP tools."""
        # Anomaly Detection
        self.register("anomaly_detection", self._tool_anomaly_detection)
        # YARA Scanning
        self.register("yara_scan", self._tool_yara_scan)
        # Threat Intelligence
        self.register("threat_intel", self._tool_threat_intel)
        # SOC Triage
        self.register("soc_triage", self._tool_soc_triage)
        # Pentest
        self.register("pentest", self._tool_pentest)

    # ─── Tool Implementations ──────────────────────────────────────────────────

    def _tool_anomaly_detection(self, logs: list) -> dict:
        """ML-based anomaly detection on log data."""
        import numpy as np
        from sklearn.ensemble import IsolationForest

        if not logs:
            return {"anomalies": [], "total_logs": 0, "anomaly_count": 0}

        # Feature: log length as simple numeric feature (extend with NLP features in v3)
        data = np.array([len(log) for log in logs]).reshape(-1, 1)
        contamination = min(0.1, max(0.01, 1.0 / len(logs)))
        model = IsolationForest(contamination=contamination, random_state=42)
        preds = model.fit_predict(data)

        anomaly_indices = [i for i, p in enumerate(preds) if p == -1]
        anomaly_logs = [logs[i] for i in anomaly_indices]

        return {
            "total_logs": len(logs),
            "anomaly_count": len(anomaly_indices),
            "anomaly_indices": anomaly_indices,
            "anomaly_samples": anomaly_logs[:10],  # cap output
        }

    def _tool_yara_scan(self, file_path: str, rules_path: str = "rules/default.yar") -> dict:
        """YARA rule-based file scanning."""
        import os
        try:
            import yara
        except ImportError:
            return {"error": "yara-python not installed", "matches": []}

        if not os.path.isfile(file_path):
            return {"error": f"File not found: {file_path}", "matches": []}

        if not os.path.isfile(rules_path):
            return {"error": f"YARA rules not found: {rules_path}", "matches": []}

        try:
            rules = yara.compile(rules_path)
            matches = rules.match(file_path)
            return {
                "file": file_path,
                "match_count": len(matches),
                "matches": [{"rule": m.rule, "tags": m.tags, "strings": [str(s) for s in m.strings]} for m in matches],
            }
        except yara.Error as e:
            return {"error": f"YARA error: {str(e)}", "matches": []}

    def _tool_threat_intel(self, indicator: str, type: str = "ip") -> dict:
        """Threat intelligence lookup (local heuristic + extensible to OTX/VirusTotal)."""
        import re
        result = {
            "indicator": indicator,
            "type": type,
            "risk_score": 0,
            "tags": [],
            "verdict": "clean",
        }

        # Private IP ranges → flag as internal
        private_ranges = [r"^10\.", r"^172\.(1[6-9]|2[0-9]|3[01])\.", r"^192\.168\."]
        if type == "ip":
            for pattern in private_ranges:
                if re.match(pattern, indicator):
                    result["tags"].append("private_ip")
                    result["verdict"] = "internal"
                    return result

        # Suspicious TLD heuristic
        suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"]
        if type in ("domain", "url"):
            for tld in suspicious_tlds:
                if indicator.lower().endswith(tld):
                    result["risk_score"] = 65
                    result["tags"].append("suspicious_tld")
                    result["verdict"] = "suspicious"

        # Hash length check
        if type == "hash":
            if len(indicator) in (32, 40, 64):
                result["tags"].append("valid_hash_length")

        return result

    def _tool_soc_triage(self, target: str, context: str = "") -> dict:
        """SOC triage analysis."""
        return {
            "target": target,
            "triage_status": "completed",
            "priority": "medium",
            "recommended_actions": [
                "Isolate affected host if lateral movement suspected",
                "Collect memory dump and forward to malware analysis",
                "Review authentication logs for past 24h",
                "Check EDR telemetry for process tree",
            ],
            "context_provided": bool(context),
        }

    def _tool_pentest(self, target: str, scope: str = "recon") -> dict:
        """Pentest task dispatcher."""
        return {
            "target": target,
            "scope": scope,
            "status": "queued",
            "note": "Full pentest execution requires authorized engagement. Review scope before proceeding.",
            "next_steps": ["OSINT gathering", "Port enumeration", "Service fingerprinting"],
        }
