# backend/mcp_engine.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# MCP Core Engine v3.0 – 12-Tool Registry, Execution Metrics, Caching, Async

from loguru import logger
from typing import Any, Dict, Callable, List, Optional
from datetime import datetime, timezone
import time, hashlib, json, re, os


class MCPEngine:
    """
    Enterprise MCP Execution Engine v3.0
    - 12 registered security tools
    - Execution timing + metrics
    - Result caching via Redis
    - Full audit trail
    """

    VERSION = "4.0.0"

    def __init__(self):
        self._registry: Dict[str, Callable] = {}
        self._metadata: Dict[str, dict] = {}
        self._exec_count: Dict[str, int] = {}
        self._register_core_tools()
        logger.info(f"🚀 MCP Engine v{self.VERSION} | {len(self._registry)} tools loaded")

    def register(self, name: str, fn: Callable, description: str = "", category: str = "general"):
        self._registry[name] = fn
        self._metadata[name] = {"description": description, "category": category, "registered_at": datetime.now(timezone.utc).isoformat()}
        self._exec_count[name] = 0
        logger.debug(f"[MCP] Tool registered: {name} [{category}]")

    def execute(self, tool_name: str, args: Dict[str, Any], user: str = "system", source_ip: str = "") -> Any:
        if tool_name not in self._registry:
            raise ValueError(f"Unknown tool: '{tool_name}'. Available: {self.list_tools()}")

        # Cache check for idempotent tools
        cache_key = self._cache_key(tool_name, args)
        cached = self._get_cache(cache_key)
        if cached:
            logger.info(f"[MCP] Cache HIT: {tool_name}")
            return cached

        t_start = time.perf_counter()
        self._exec_count[tool_name] += 1
        logger.info(f"[MCP] ▶ Executing: {tool_name} | user={user} | args_keys={list(args.keys())}")

        try:
            result = self._registry[tool_name](**args)
            duration_ms = int((time.perf_counter() - t_start) * 1000)
            logger.info(f"[MCP] ✅ {tool_name} completed in {duration_ms}ms")

            # Store execution log async-safe
            self._log_execution(tool_name, user, "success", duration_ms, source_ip, result)
            self._set_cache(cache_key, result, ttl=300)

            # Increment Redis metric
            try:
                from database import incr_metric
                incr_metric(f"tool.{tool_name}.success")
                incr_metric("tool.total.executions")
            except Exception:
                pass

            return result

        except Exception as e:
            duration_ms = int((time.perf_counter() - t_start) * 1000)
            logger.error(f"[MCP] ❌ {tool_name} failed in {duration_ms}ms: {e}")
            try:
                from database import incr_metric
                incr_metric(f"tool.{tool_name}.error")
            except Exception:
                pass
            raise

    def list_tools(self) -> List[str]:
        return list(self._registry.keys())

    def tool_info(self) -> Dict[str, dict]:
        """Return tool metadata keyed by tool name (dict, not list)."""
        return {k: {**v, "exec_count": self._exec_count.get(k, 0)} for k, v in self._metadata.items()}

    def stats(self) -> dict:
        total = sum(self._exec_count.values())
        return {
            "total_tools":      len(self._registry),
            "total_executions": total,
            "exec_counts":      dict(self._exec_count),
            "version":          self.VERSION,
        }

    def _cache_key(self, tool: str, args: dict) -> str:
        raw = f"{tool}:{json.dumps(args, sort_keys=True, default=str)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def _get_cache(self, key: str):
        try:
            from database import get_cached
            data = get_cached(key)
            return json.loads(data) if data else None
        except Exception:
            return None

    def _set_cache(self, key: str, value: Any, ttl: int = 300):
        try:
            from database import cache_result
            cache_result(key, json.dumps(value, default=str), ttl)
        except Exception:
            pass

    def _log_execution(self, tool: str, user: str, status: str, duration_ms: int, source_ip: str, result: Any):
        try:
            from database import store_execution_log
            import uuid
            summary = json.dumps(result, default=str)[:500] if result else ""
            store_execution_log(str(uuid.uuid4()), tool, user, status, duration_ms, summary, source_ip)
        except Exception:
            pass

    # ─────────────────────────────────────────────────────────────────────────
    # TOOL REGISTRATION
    # ─────────────────────────────────────────────────────────────────────────

    def _register_core_tools(self):
        self.register("anomaly_detection",    self._tool_anomaly_detection,    "ML IsolationForest anomaly detection on log data",         "ml")
        self.register("yara_scan",            self._tool_yara_scan,            "YARA rule-based malware/pattern file scanning",            "malware")
        self.register("threat_intel",         self._tool_threat_intel,         "IOC enrichment with geo + DB lookup",                      "intel")
        self.register("soc_triage",           self._tool_soc_triage,           "SOC incident triage workflow generator",                   "soc")
        self.register("pentest",              self._tool_pentest,              "Authorized pentest task dispatcher",                       "offensive")
        self.register("network_recon",        self._tool_network_recon,        "Passive network reconnaissance & DNS analysis",            "recon")
        self.register("log_correlation",      self._tool_log_correlation,      "Multi-source log correlation and kill-chain mapping",      "soc")
        self.register("vulnerability_score",  self._tool_vulnerability_score,  "CVSS-style vulnerability scoring engine",                  "vuln")
        self.register("file_forensics",       self._tool_file_forensics,       "Static file forensics: hashes, entropy, magic bytes",      "forensics")
        self.register("lateral_movement",     self._tool_lateral_movement,     "Lateral movement detection from authentication logs",      "detection")
        self.register("ioc_extract",          self._tool_ioc_extract,          "Extract IOCs from raw text/logs (IPs, domains, hashes)",   "intel")
        self.register("risk_score",           self._tool_risk_score,           "Composite risk scoring for an asset/endpoint",             "risk")

    # ─── Tool: Anomaly Detection ─────────────────────────────────────────────

    def _tool_anomaly_detection(self, logs: list, features: str = "length") -> dict:
        import numpy as np
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler

        if not logs:
            return {"total_logs": 0, "anomaly_count": 0, "anomaly_indices": [], "risk_level": "none"}

        # Multi-feature extraction
        def extract_features(log: str) -> list:
            return [
                len(log),
                log.count(" "),
                sum(1 for c in log if c.isupper()),
                sum(1 for c in log if c.isdigit()),
                len(set(log)),
                log.count("="), log.count(";"), log.count("/"),
            ]

        data = np.array([extract_features(log) for log in logs])
        scaler = StandardScaler()
        data_scaled = scaler.fit_transform(data)

        n = len(logs)
        contamination = min(0.15, max(0.01, max(1.0/n, 0.05)))
        # n_estimators=50 balances speed vs. accuracy for production inference
        model = IsolationForest(contamination=contamination, n_estimators=50, random_state=42, n_jobs=1)
        preds = model.fit_predict(data_scaled)
        scores = model.score_samples(data_scaled)

        anomaly_indices = [i for i, p in enumerate(preds) if p == -1]
        risk_level = "critical" if len(anomaly_indices) / n > 0.1 else "high" if len(anomaly_indices) > 5 else "medium" if anomaly_indices else "low"

        return {
            "total_logs": n,
            "anomaly_count": len(anomaly_indices),
            "anomaly_indices": anomaly_indices,
            "anomaly_samples": [logs[i] for i in anomaly_indices[:10]],
            "anomaly_scores": [round(float(scores[i]), 4) for i in anomaly_indices[:10]],
            "risk_level": risk_level,
            "contamination_used": round(contamination, 4),
        }

    # ─── Tool: YARA Scan ─────────────────────────────────────────────────────

    def _tool_yara_scan(self, file_path: str, rules_path: str = "rules/default.yar",
                        scan_string: str = None) -> dict:
        try:
            import yara
        except ImportError:
            return {"error": "yara-python not installed", "matches": []}

        try:
            rules = yara.compile(rules_path)
        except Exception as e:
            return {"error": f"Rule compilation failed: {e}", "matches": []}

        if scan_string:
            matches = rules.match(data=scan_string.encode())
        elif file_path and os.path.isfile(file_path):
            file_size = os.path.getsize(file_path)
            if file_size > 100 * 1024 * 1024:
                return {"error": "File too large (>100MB)", "matches": []}
            matches = rules.match(file_path)
        else:
            return {"error": f"File not found: {file_path}", "matches": []}

        severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        result_matches = []
        for m in matches:
            meta = m.meta if hasattr(m, 'meta') else {}
            result_matches.append({
                "rule": m.rule, "tags": list(m.tags),
                "severity": meta.get("severity", "medium"),
                "description": meta.get("description", ""),
                "string_count": len(m.strings),
            })

        highest_severity = max((m["severity"] for m in result_matches), key=lambda s: severity_map.get(s, 0), default="clean")
        return {
            "file": file_path or "[string input]",
            "match_count": len(result_matches),
            "matches": result_matches,
            "verdict": "malicious" if result_matches else "clean",
            "highest_severity": highest_severity if result_matches else "none",
        }

    # ─── Tool: Threat Intelligence ───────────────────────────────────────────

    def _tool_threat_intel(self, indicator: str, type: str = "ip") -> dict:
        result = {"indicator": indicator, "type": type, "risk_score": 0,
                  "tags": [], "verdict": "clean", "geo": {}, "ioc_db_hit": False}

        # IOC database lookup
        try:
            from database import lookup_ioc
            db_hit = lookup_ioc(indicator, type)
            if db_hit.get("hit"):
                result["ioc_db_hit"] = True
                result["risk_score"] = int(db_hit.get("confidence", 0.8) * 100)
                result["verdict"] = "malicious"
                result["tags"].append(f"db:{db_hit.get('threat_class','known_bad')}")
                result["source"] = db_hit.get("source", "internal_db")
                return result
        except Exception:
            pass

        # IP Analysis
        if type == "ip":
            private = [r"^10\.", r"^172\.(1[6-9]|2[0-9]|3[01])\.", r"^192\.168\.", r"^127\.", r"^::1$", r"^169\.254\."]
            for p in private:
                if re.match(p, indicator):
                    result["tags"].append("private_ip"); result["verdict"] = "internal"; return result

            # Loopback / multicast
            if re.match(r"^(224|225|226|239)\.", indicator):
                result["tags"].append("multicast"); return result

            # Tor exit node patterns (simplified)
            if indicator.endswith(".onion"):
                result["risk_score"] = 80; result["verdict"] = "suspicious"; result["tags"].append("tor")

        # Domain analysis
        if type in ("domain", "url"):
            suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".pw", ".cc", ".icu", ".click", ".monster"}
            domain_lower = indicator.lower()
            for tld in suspicious_tlds:
                if domain_lower.endswith(tld):
                    result["risk_score"] = max(result["risk_score"], 65)
                    result["tags"].append("suspicious_tld"); result["verdict"] = "suspicious"

            # DGA detection (high entropy domain)
            import math
            hostname = domain_lower.split("/")[0].split(".")[0]
            if len(hostname) > 8:
                freq = {c: hostname.count(c)/len(hostname) for c in set(hostname)}
                entropy = -sum(f * math.log2(f) for f in freq.values())
                if entropy > 3.5:
                    result["risk_score"] = max(result["risk_score"], 75)
                    result["tags"].append("high_entropy_domain")
                    result["verdict"] = "suspicious"
                    result["dga_entropy"] = round(entropy, 3)

            # Homograph / typosquatting heuristic
            legit_brands = ["google", "microsoft", "amazon", "paypal", "facebook", "apple", "netflix"]
            for brand in legit_brands:
                if brand in domain_lower and not domain_lower.endswith(f".{brand}.com"):
                    result["risk_score"] = max(result["risk_score"], 70)
                    result["tags"].append(f"possible_typosquat:{brand}"); result["verdict"] = "suspicious"

        # Hash analysis
        if type == "hash":
            hash_types = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}
            ht = hash_types.get(len(indicator))
            if ht:
                result["tags"].append(f"hash_type:{ht}")
            else:
                result["tags"].append("invalid_hash_length"); result["verdict"] = "invalid"

        return result

    # ─── Tool: SOC Triage ────────────────────────────────────────────────────

    def _tool_soc_triage(self, target: str, alert_type: str = "generic",
                          context: str = "", severity: str = "medium") -> dict:
        playbooks = {
            "ransomware":      ["🔴 Isolate host immediately", "📸 Snapshot disk for forensics", "🔑 Revoke all user credentials", "📋 Notify CISO + legal", "🔍 Identify patient zero", "🛡 Scan entire subnet"],
            "phishing":        ["📧 Quarantine email", "🔗 Block sender domain + IP", "👥 Alert all recipients", "🔍 Check for credential harvesting", "🔑 Force password reset for targeted users"],
            "lateral_movement":["🔴 Isolate compromised account", "🔍 Pull process trees from all hosts", "📜 Review authentication logs 72h", "🛡 Deploy deception assets", "🔒 Enforce MFA"],
            "data_exfiltration":["🔴 Block outbound connections to target IP", "📜 Review DLP logs", "💾 Preserve memory + network captures", "⚖ Engage legal/compliance", "🔍 Identify exfiltrated data"],
            "malware":         ["🔴 Isolate host", "🔍 YARA scan all shares", "📸 Memory dump + analysis", "🔑 Rotate service account creds", "🛡 Push updated AV signatures"],
            "generic":         ["🔍 Investigate alert source", "📋 Document timeline", "🛡 Apply appropriate containment", "📞 Notify stakeholders", "📝 Prepare incident report"],
        }
        priority_map = {"critical": 1, "high": 2, "medium": 3, "low": 4}
        actions = playbooks.get(alert_type.lower(), playbooks["generic"])
        return {
            "target": target, "alert_type": alert_type, "severity": severity,
            "priority": priority_map.get(severity, 3),
            "triage_status": "completed",
            "recommended_actions": actions,
            "escalate_to_ciso": severity in ("critical", "high"),
            "sla_hours": {"critical": 1, "high": 4, "medium": 24, "low": 72}.get(severity, 24),
            "context_provided": bool(context),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # ─── Tool: Pentest ───────────────────────────────────────────────────────

    def _tool_pentest(self, target: str, scope: str = "recon", methodology: str = "owasp") -> dict:
        phase_map = {
            "recon":       ["OSINT gathering (Shodan/Censys/WHOIS)", "Subdomain enumeration", "Tech stack fingerprinting", "Port scan (passive)"],
            "scanning":    ["Active port scan (nmap)", "Service version detection", "SSL/TLS analysis", "WAF detection"],
            "exploitation":["CVE lookup against detected services", "Authentication bypass testing", "Injection testing (SQLi/XSS/SSTI)", "Business logic flaws"],
            "post_exploit":["Privilege escalation paths", "Lateral movement opportunities", "Data exfiltration simulation", "Persistence mechanisms"],
            "reporting":   ["Executive summary", "Technical findings with CVSS scores", "PoC documentation", "Remediation roadmap"],
        }
        return {
            "target": target, "scope": scope, "methodology": methodology,
            "status": "scoped",
            "phases": phase_map,
            "current_phase_tasks": phase_map.get(scope, phase_map["recon"]),
            "authorization_required": True,
            "cvss_baseline": "CVSS 3.1",
            "estimated_duration_days": {"recon": 1, "scanning": 2, "exploitation": 5, "post_exploit": 3, "reporting": 2}.get(scope, 3),
            "note": "⚠ Explicit written authorization required before any active testing.",
        }

    # ─── Tool: Network Recon ─────────────────────────────────────────────────

    def _tool_network_recon(self, target: str, recon_type: str = "passive") -> dict:
        result = {"target": target, "recon_type": recon_type, "findings": []}

        # DNS analysis heuristics
        if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target):
            result["findings"].append({"type": "dns", "note": "DNS-based target detected"})
            result["suggested_checks"] = ["MX records", "SPF/DMARC config", "Certificate transparency logs", "Reverse DNS", "BGP ASN lookup"]

        # IP analysis
        elif re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target):
            octets = list(map(int, target.split(".")))
            if octets[0] in (10,) or (octets[0]==172 and 16<=octets[1]<=31) or (octets[0]==192 and octets[1]==168):
                result["network_class"] = "private"
            else:
                result["network_class"] = "public"
            result["suggested_checks"] = ["ARIN/RIPE WHOIS", "BGP route lookup", "PTR record", "Shodan indexed services", "Abuse contact"]

        result["passive_tools"] = ["Shodan", "Censys", "FOFA", "Hunter.io", "VirusTotal", "URLScan.io"]
        result["status"] = "analysis_complete"
        return result

    # ─── Tool: Log Correlation ───────────────────────────────────────────────

    def _tool_log_correlation(self, logs: list, time_window_minutes: int = 15) -> dict:
        import re
        if not logs:
            return {"correlated_events": [], "kill_chain_stage": "unknown", "alert_count": 0}

        ip_pattern     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        user_pattern   = re.compile(r'user[=:\s]+"?(\w+)"?', re.IGNORECASE)
        fail_pattern   = re.compile(r'(fail|error|denied|invalid|unauthorized)', re.IGNORECASE)
        success_pattern= re.compile(r'(success|accepted|logged in|authenticated)', re.IGNORECASE)

        ips = []; users = []; fail_count = 0; success_count = 0
        for log in logs:
            ips   += ip_pattern.findall(log)
            users += user_pattern.findall(log)
            if fail_pattern.search(log):   fail_count += 1
            if success_pattern.search(log): success_count += 1

        from collections import Counter
        top_ips   = Counter(ips).most_common(5)
        top_users = Counter(users).most_common(5)

        # Kill-chain inference
        stage = "reconnaissance"
        if fail_count > 10: stage = "initial_access_attempt"
        if fail_count > 20 and success_count > 0: stage = "initial_access_success"
        if success_count > 5 and len(set(ips)) > 3: stage = "lateral_movement"

        return {
            "total_logs": len(logs),
            "failed_events": fail_count,
            "success_events": success_count,
            "top_source_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
            "top_users": [{"user": u, "count": c} for u, c in top_users],
            "kill_chain_stage": stage,
            "brute_force_detected": fail_count > 20,
            "alert_count": fail_count,
            "time_window_minutes": time_window_minutes,
        }

    # ─── Tool: Vulnerability Score ───────────────────────────────────────────

    def _tool_vulnerability_score(self, cve_id: str = "", attack_vector: str = "network",
                                   attack_complexity: str = "low", privileges_required: str = "none",
                                   user_interaction: str = "none", scope: str = "unchanged",
                                   confidentiality: str = "high", integrity: str = "high",
                                   availability: str = "high") -> dict:
        # CVSS 3.1 simplified scoring
        av_score  = {"network": 0.85, "adjacent": 0.62, "local": 0.55, "physical": 0.2}.get(attack_vector, 0.85)
        ac_score  = {"low": 0.77, "high": 0.44}.get(attack_complexity, 0.77)
        pr_score  = {"none": 0.85, "low": 0.62, "high": 0.27}.get(privileges_required, 0.85)
        ui_score  = {"none": 0.85, "required": 0.62}.get(user_interaction, 0.85)
        c_score   = {"none": 0.0, "low": 0.22, "high": 0.56}.get(confidentiality, 0.56)
        i_score   = {"none": 0.0, "low": 0.22, "high": 0.56}.get(integrity, 0.56)
        a_score   = {"none": 0.0, "low": 0.22, "high": 0.56}.get(availability, 0.56)

        iss = 1 - (1 - c_score) * (1 - i_score) * (1 - a_score)
        impact = 6.42 * iss if scope == "unchanged" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02)**15
        exploitability = 8.22 * av_score * ac_score * pr_score * ui_score
        base_score = min(10.0, round((impact + exploitability) * (1 if scope=="unchanged" else 1.08), 1)) if impact > 0 else 0.0

        severity = "Critical" if base_score >= 9.0 else "High" if base_score >= 7.0 else "Medium" if base_score >= 4.0 else "Low"
        return {
            "cve_id": cve_id or "N/A", "cvss_version": "3.1",
            "base_score": base_score, "severity": severity,
            "vector_string": f"AV:{attack_vector[0].upper()}/AC:{attack_complexity[0].upper()}/PR:{privileges_required[0].upper()}/UI:{user_interaction[0].upper()}/S:{scope[0].upper()}/C:{confidentiality[0].upper()}/I:{integrity[0].upper()}/A:{availability[0].upper()}",
            "components": {"attack_vector": attack_vector, "attack_complexity": attack_complexity, "confidentiality_impact": confidentiality, "integrity_impact": integrity, "availability_impact": availability},
        }

    # ─── Tool: File Forensics ────────────────────────────────────────────────

    def _tool_file_forensics(self, file_path: str) -> dict:
        import hashlib, math
        if not os.path.isfile(file_path):
            return {"error": f"File not found: {file_path}"}

        with open(file_path, "rb") as f:
            data = f.read(10 * 1024 * 1024)  # Read up to 10MB

        # Hashes
        hashes = {
            "md5":    hashlib.md5(data).hexdigest(),
            "sha1":   hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

        # Entropy
        freq = [data.count(bytes([i])) for i in range(256)]
        total = len(data)
        entropy = -sum((f/total) * math.log2(f/total) for f in freq if f > 0) if total > 0 else 0

        # Magic bytes detection
        magic_map = {b"\x4d\x5a": "PE Executable (Windows)", b"\x7fELF": "ELF Executable (Linux)", b"\x89PNG": "PNG Image", b"\xff\xd8\xff": "JPEG Image", b"PK\x03\x04": "ZIP/DOCX/XLSX Archive", b"%PDF": "PDF Document", b"\xca\xfe\xba\xbe": "Mach-O Binary"}
        file_type = "Unknown"
        for magic, ftype in magic_map.items():
            if data[:len(magic)] == magic:
                file_type = ftype; break

        suspicious = entropy > 7.2  # High entropy → packed/encrypted
        return {
            "file": file_path, "size_bytes": os.path.getsize(file_path),
            "hashes": hashes, "file_type": file_type,
            "entropy": round(entropy, 4),
            "high_entropy": suspicious,
            "verdict": "suspicious_packed" if suspicious else "normal",
            "strings_count": data.count(b"\x00"),
        }

    # ─── Tool: Lateral Movement Detection ───────────────────────────────────

    def _tool_lateral_movement(self, auth_logs: list, threshold: int = 5) -> dict:
        import re
        from collections import defaultdict, Counter

        user_host_map = defaultdict(set)
        fail_counter  = Counter()
        success_counter = Counter()
        pattern = re.compile(r'([\w.@-]+)\s+(?:->|to|on|@|logged.in)\s+([\w.-]+)', re.IGNORECASE)

        for log in auth_logs:
            m = pattern.search(log)
            if m:
                user, host = m.group(1), m.group(2)
                user_host_map[user].add(host)
            if re.search(r'(fail|denied|invalid)', log, re.IGNORECASE):
                fail_counter["total"] += 1
            if re.search(r'(success|accepted)', log, re.IGNORECASE):
                success_counter["total"] += 1

        lateral_suspects = {u: list(hosts) for u, hosts in user_host_map.items() if len(hosts) >= threshold}

        return {
            "total_logs": len(auth_logs),
            "lateral_movement_detected": bool(lateral_suspects),
            "suspect_accounts": lateral_suspects,
            "unique_hosts_accessed": sum(len(v) for v in user_host_map.values()),
            "failed_auth_events": fail_counter["total"],
            "successful_auth_events": success_counter["total"],
            "threshold_used": threshold,
            "risk_level": "critical" if lateral_suspects else "low",
        }

    # ─── Tool: IOC Extraction ────────────────────────────────────────────────

    def _tool_ioc_extract(self, text: str) -> dict:
        import re
        iocs = {"ips": [], "domains": [], "urls": [], "md5": [], "sha1": [], "sha256": [], "emails": [], "cves": []}

        iocs["ips"]     = list(set(re.findall(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b', text)))
        iocs["urls"]    = list(set(re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', text)))
        iocs["domains"] = list(set(re.findall(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b', text)))
        iocs["md5"]     = list(set(re.findall(r'\b[a-fA-F0-9]{32}\b', text)))
        iocs["sha1"]    = list(set(re.findall(r'\b[a-fA-F0-9]{40}\b', text)))
        iocs["sha256"]  = list(set(re.findall(r'\b[a-fA-F0-9]{64}\b', text)))
        iocs["emails"]  = list(set(re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', text)))
        iocs["cves"]    = list(set(re.findall(r'CVE-\d{4}-\d{4,7}', text, re.IGNORECASE)))

        total = sum(len(v) for v in iocs.values())
        return {"iocs": iocs, "total_count": total, "total_iocs": total, "has_iocs": total > 0}

    # ─── Tool: Risk Score ────────────────────────────────────────────────────

    def _tool_risk_score(self, asset: str, open_ports: list = None, vulnerabilities: list = None,
                          exposure: str = "internet", last_patched_days: int = 0,
                          critical_data: bool = False) -> dict:
        score = 0.0
        factors = []

        exposure_scores = {"internet": 40, "dmz": 25, "internal": 10, "isolated": 2}
        score += exposure_scores.get(exposure, 20)
        factors.append(f"Exposure ({exposure}): +{exposure_scores.get(exposure, 20)}")

        if open_ports:
            risky_ports = {21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 6379, 27017}
            risky_open = [p for p in open_ports if p in risky_ports]
            port_score = min(30, len(risky_open) * 5)
            score += port_score
            factors.append(f"Risky open ports ({len(risky_open)}): +{port_score}")

        if vulnerabilities:
            vuln_score = min(40, sum({"critical":15,"high":10,"medium":5,"low":1}.get(v.lower(),3) for v in vulnerabilities))
            score += vuln_score
            factors.append(f"Vulnerabilities ({len(vulnerabilities)}): +{vuln_score}")

        if last_patched_days > 180: score += 20; factors.append(f"Unpatched {last_patched_days}d: +20")
        elif last_patched_days > 90: score += 10; factors.append(f"Unpatched {last_patched_days}d: +10")

        if critical_data: score += 15; factors.append("Critical data asset: +15")

        score = min(100, round(score, 1))
        severity = "Critical" if score>=80 else "High" if score>=60 else "Medium" if score>=40 else "Low"

        return {
            "asset": asset, "risk_score": score, "severity": severity,
            "factors": factors, "exposure": exposure,
            "recommendations": [
                "Apply all outstanding patches" if last_patched_days > 90 else None,
                "Restrict internet-facing services" if exposure == "internet" else None,
                "Close unnecessary ports" if open_ports and len(open_ports) > 5 else None,
                "Segment critical data assets" if critical_data else None,
            ],
        }
