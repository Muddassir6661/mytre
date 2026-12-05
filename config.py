"""
config.py — MyTRE Backend Configuration
All technique names, rule mappings, and env vars live here.
To rename a technique: change it here only, it propagates everywhere.
"""

import os
from dotenv import load_dotenv

load_dotenv()

# ── Alerts API ────────────────────────────────────────────────────────────────
ALERTS_API_BASE         = os.getenv("MYTRE_ALERTS_BASE",         "http://100.98.206.31:8090")
ALERTS_API_BASE_FALLBACK = os.getenv("MYTRE_ALERTS_BASE_FALLBACK", "http://192.168.0.115:8090")
ALERTS_API_KEY           = os.getenv("MYTRE_ALERTS_KEY", "")   # never hardcode

# ── Server ────────────────────────────────────────────────────────────────────
HOST = os.getenv("MYTRE_HOST", "0.0.0.0")
PORT = int(os.getenv("MYTRE_PORT", "8000"))

# ── Campaign engine ───────────────────────────────────────────────────────────
# Path to the mytre root (one level up from backend/)
MYTRE_ROOT = os.getenv("MYTRE_ROOT", str(__import__("pathlib").Path(__file__).parent.parent))
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# ── Alert polling ─────────────────────────────────────────────────────────────
ALERT_POLL_INITIAL_DELAY = 12    # seconds to wait after a stage before first poll
ALERT_POLL_INTERVAL      = 10    # seconds between polls
ALERT_POLL_MAX_WAIT      = 75    # seconds total to keep polling per stage
ALERT_LOOKBACK_MINUTES   = 5     # /alerts?minutes= window

# ── ATT&CK Phase colours (matches frontend design system) ────────────────────
PHASE_COLORS = {
    "reconnaissance":  "#4fb6f0",
    "initial_access":  "#f0a84f",
    "credential_access":"#f0a84f",
    "discovery":       "#b48af0",
    "lateral_movement":"#f06fa8",
    "persistence":     "#f06fa8",
    "exfiltration":    "#f0604f",
}

# ── Technique registry ────────────────────────────────────────────────────────
# Single source of truth.  Frontend constants.js should mirror this.
# expected_rules: Wazuh rule IDs that confirm detection of this technique.
TECHNIQUES = [
    {
        "id":             "port_scan",
        "name":           "Port Scan",
        "attck_id":       "T1046",
        "phase":          "reconnaissance",
        "module":         "reconnaissance.port_scan:PortScan",
        "expected_rules": [],          # recon doesn't fire a dedicated Wazuh rule
        "description":    "TCP connect scan to enumerate open ports",
    },
    {
        "id":             "service_fingerprint",
        "name":           "Service Fingerprint",
        "attck_id":       "T1592",
        "phase":          "reconnaissance",
        "module":         "reconnaissance.service_fingerprint:ServiceFingerprint",
        "expected_rules": [],
        "description":    "Banner grab per open port, OS and service version detection",
    },
    {
        "id":             "vuln_scan",
        "name":           "Vulnerability Scan",
        "attck_id":       "T1595.002",
        "phase":          "reconnaissance",
        "module":         "reconnaissance.vuln_scan:VulnScan",
        "expected_rules": [],
        "description":    "CVE signature match on discovered service banners",
    },
    {
        "id":             "http_default_creds",
        "name":           "HTTP Default Credentials",
        "attck_id":       "T1078",
        "phase":          "initial_access",
        "module":         "initial_access.http_default_creds:HTTPDefaultCreds",
        "expected_rules": [],
        "description":    "DVWA login with CSRF token handling, tries default creds",
    },
    {
        "id":             "command_injection",
        "name":           "Command Injection",
        "attck_id":       "T1190",
        "phase":          "initial_access",
        "module":         "initial_access.command_injection:CommandInjection",
        "expected_rules": ["100014"],
        "description":    "DVWA exec page OS command injection, RCE confirmed",
    },
    {
        "id":             "ssh_brute_force",
        "name":           "SSH Brute Force",
        "attck_id":       "T1110.001",
        "phase":          "credential_access",
        "module":         "credential_access.ssh_brute:SSHBruteForce",
        "expected_rules": ["40112"],
        "description":    "Wordlist attack against SSH, stops on first valid credential",
    },
    {
        "id":             "creds_in_files",
        "name":           "Credentials in Files",
        "attck_id":       "T1552",
        "phase":          "credential_access",
        "module":         "credential_access.creds_in_files:CredsInFiles",
        "expected_rules": [],
        "description":    "Post-access config file search for plaintext credentials",
    },
    {
        "id":             "account_discovery",
        "name":           "Account Discovery",
        "attck_id":       "T1087",
        "phase":          "discovery",
        "module":         "discovery.account_discovery:AccountDiscovery",
        "expected_rules": [],
        "description":    "/etc/passwd and sudo group enumeration",
    },
    {
        "id":             "process_discovery",
        "name":           "Process Discovery",
        "attck_id":       "T1057",
        "phase":          "discovery",
        "module":         "discovery.process_discovery:ProcessDiscovery",
        "expected_rules": [],
        "description":    "Running process listing via authenticated SSH",
    },
    {
        "id":             "network_config_discovery",
        "name":           "Network Config Discovery",
        "attck_id":       "T1016",
        "phase":          "discovery",
        "module":         "discovery.network_config_discovery:NetworkConfigDiscovery",
        "expected_rules": [],
        "description":    "Interfaces, routes, ARP table, DNS resolver discovery",
    },
    {
        "id":             "file_directory_discovery",
        "name":           "File & Directory Discovery",
        "attck_id":       "T1083",
        "phase":          "discovery",
        "module":         "discovery.file_directory_discovery:FileDirectoryDiscovery",
        "expected_rules": [],
        "description":    "Web roots, home dirs, config locations enumeration",
    },
    {
        "id":             "ssh_pivot",
        "name":           "SSH Pivot",
        "attck_id":       "T1021.004",
        "phase":          "lateral_movement",
        "module":         "lateral_movement.ssh_pivot:SSHPivot",
        "expected_rules": ["5715", "5501", "5502"],
        "description":    "Authenticated SSH pivot with probe command",
    },
    {
        "id":             "lateral_tool_transfer",
        "name":           "Lateral Tool Transfer",
        "attck_id":       "T1570",
        "phase":          "lateral_movement",
        "module":         "lateral_movement.lateral_tool_transfer:LateralToolTransfer",
        "expected_rules": ["100018"],
        "description":    "SFTP file transfer to target, size verified",
    },
    {
        "id":             "ssh_authorized_key",
        "name":           "SSH Authorized Key",
        "attck_id":       "T1098",
        "phase":          "persistence",
        "module":         "persistence.ssh_authorized_key:SSHAuthorizedKey",
        "expected_rules": ["100017"],
        "description":    "Attacker key appended to ~/.ssh/authorized_keys",
    },
    {
        "id":             "local_file_stage",
        "name":           "Local File Stage",
        "attck_id":       "T1074.001",
        "phase":          "exfiltration",
        "module":         "exfiltration.local_file_stage:LocalFileStage",
        "expected_rules": [],
        "description":    "Explicit path staging of target files for exfil",
    },
    {
        "id":             "http_exfil",
        "name":           "HTTP Exfiltration",
        "attck_id":       "T1041",
        "phase":          "exfiltration",
        "module":         "exfiltration.http_exfil:HTTPExfil",
        "expected_rules": ["100015", "100016"],
        "description":    "Zip archive POST to receiver, HTTP 200 confirms receipt",
    },
]

# ── Rule registry ─────────────────────────────────────────────────────────────
# Maps Wazuh rule_id → metadata for the Detections view
RULE_MAP = {
    "100014": {"technique": "T1190",    "phase": "initial_access",   "severity": "critical", "description": "OS command injection via DVWA /exec endpoint"},
    "100013": {"technique": "T1110.001","phase": "credential_access","severity": "critical", "description": "SSH brute force — 5+ failures from one IP in 60s"},
    "100019": {"technique": "T1110.001","phase": "credential_access","severity": "critical", "description": "Multiple auth failures from single source"},
    "40112":  {"technique": "T1110.001","phase": "credential_access","severity": "critical", "description": "Auth success after multiple failures (built-in)"},
    "100017": {"technique": "T1098",    "phase": "persistence",      "severity": "medium",   "description": "FIM alert — ~/.ssh/authorized_keys modified"},
    "100018": {"technique": "T1570",    "phase": "lateral_movement", "severity": "medium",   "description": "Suspicious file dropped in /tmp via SCP"},
    "100015": {"technique": "T1041",    "phase": "exfiltration",     "severity": "low",      "description": "Receiver activity on port 8081 (connection)"},
    "100016": {"technique": "T1041",    "phase": "exfiltration",     "severity": "medium",   "description": "Receiver activity on port 8081 (HTTP 200)"},
    "5715":   {"technique": "T1021.004","phase": "lateral_movement", "severity": "low",      "description": "SSH login accepted"},
    "5501":   {"technique": "T1021.004","phase": "lateral_movement", "severity": "low",      "description": "SSH session opened"},
    "5502":   {"technique": "T1021.004","phase": "lateral_movement", "severity": "low",      "description": "SSH session closed"},
    "5740":   {"technique": "T1110.001","phase": "credential_access","severity": "low",      "description": "SSH authentication failure"},
}

# Lookup helpers
TECHNIQUE_BY_ID   = {t["id"]: t for t in TECHNIQUES}
TECHNIQUE_BY_ATTCK = {t["attck_id"]: t for t in TECHNIQUES}
