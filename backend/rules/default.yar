/*
 * CYBERDUDEBIVASH MCP Server – Default YARA Ruleset
 * © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
 * Production ruleset v1.0 – Covers common malware patterns
 */

/* ── Suspicious strings ─────────────────────────────────────────────────── */
rule Suspicious_PowerShell_Download {
    meta:
        description = "Detects PowerShell download cradle patterns"
        author = "CYBERDUDEBIVASH"
        severity = "high"
    strings:
        $ps1 = "IEX" nocase
        $ps2 = "Invoke-Expression" nocase
        $ps3 = "DownloadString" nocase
        $ps4 = "WebClient" nocase
    condition:
        2 of ($ps*)
}

rule Suspicious_Base64_Payload {
    meta:
        description = "Detects large base64 encoded payloads"
        author = "CYBERDUDEBIVASH"
        severity = "medium"
    strings:
        $b64 = /[A-Za-z0-9+\/]{200,}={0,2}/
    condition:
        $b64
}

rule Shellcode_Pattern {
    meta:
        description = "Common shellcode NOP sled and patterns"
        author = "CYBERDUDEBIVASH"
        severity = "critical"
    strings:
        $nop = { 90 90 90 90 90 90 90 90 }
        $shell = { 31 C0 50 68 }
    condition:
        any of them
}

rule Ransomware_Extension_Modification {
    meta:
        description = "Common ransomware file extension strings"
        author = "CYBERDUDEBIVASH"
        severity = "critical"
    strings:
        $ext1 = ".locked" nocase
        $ext2 = ".encrypted" nocase
        $ext3 = ".crypted" nocase
        $ext4 = "YOUR FILES ARE ENCRYPTED" nocase
        $ext5 = "HOW TO RECOVER" nocase
    condition:
        any of them
}

rule Webshell_PHP {
    meta:
        description = "PHP webshell patterns"
        author = "CYBERDUDEBIVASH"
        severity = "critical"
    strings:
        $eval  = "eval(base64_decode(" nocase
        $shell = "system($_" nocase
        $exec  = "passthru($_" nocase
        $cmd   = "shell_exec($_" nocase
    condition:
        any of them
}

rule Credential_Harvesting {
    meta:
        description = "Common credential harvesting patterns"
        author = "CYBERDUDEBIVASH"
        severity = "high"
    strings:
        $m1 = "password=" nocase
        $m2 = "passwd=" nocase
        $m3 = "credential" nocase
        $m4 = "mimikatz" nocase
        $m5 = "sekurlsa" nocase
    condition:
        2 of ($m*)
}
