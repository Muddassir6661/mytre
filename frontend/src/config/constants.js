// ============================================================
//  MyTRE — Central configuration
//  Replace "stage_1" … "stage_16" names with actual technique
//  names from your YAML before going to production.
// ============================================================

export const API_BASE = 'http://localhost:8000';

// ── Phases ──────────────────────────────────────────────────
export const PHASES = [
  { id: 'recon',    name: 'Reconnaissance',  color: '#4fb6f0' },
  { id: 'access',  name: 'Initial Access',   color: '#f0a84f' },
  { id: 'discover',name: 'Discovery',        color: '#b48af0' },
  { id: 'lateral', name: 'Lateral Movement', color: '#f06fa8' },
  { id: 'exfil',   name: 'Exfiltration',     color: '#f0604f' },
];

// ── Techniques ──────────────────────────────────────────────
// Replace the name field with actual technique names from your YAML

export const TECHNIQUES = [
  // stage_1 – stage_3 → Recon
  {
    id: 'T1046',
    stage_id: 'port_scan',
    name: 'Port Scan',
    phase: 'recon',
    expectedRules: ['100010'],
    description: 'Network service scanning to identify open ports',
  },
  {
    id: 'T1592',
    stage_id: 'service_fingerprint',
    name: 'Service Fingerprint',
    phase: 'recon',
    expectedRules: ['100011'],
    description: 'Gather host/service information via banner grab',
  },
  {
    id: 'T1595.002',
    stage_id: 'vulnerability_scan',
    name: 'Vulnerability Scan',
    phase: 'recon',
    expectedRules: [],
    description: 'Active scanning for known vulnerabilities',
  },

  // stage_4 – stage_6 → Initial Access
  {
    id: 'T1078',
    stage_id: 'default_credentials',
    name: 'Default Credentials',
    phase: 'access',
    expectedRules: [],
    description: 'Attempt default/common credentials',
  },
  {
    id: 'T1190',
    stage_id: 'command_injection',
    name: 'Command Injection',
    phase: 'access',
    expectedRules: ['100014'],
    description: 'Exploit public-facing application via OS command injection',
  },
  {
    id: 'T1110.001',
    stage_id: 'ssh_brute_force',
    name: 'SSH Brute Force',
    phase: 'access',
    expectedRules: ['100013', '100019'],
    description: 'Password guessing against SSH service',
  },

  // stage_7 – stage_11 → Discovery
  {
    id: 'T1552',
    stage_id: 'creds_in_files',
    name: 'Creds in Files',
    phase: 'discover',
    expectedRules: [],
    description: 'Search for credentials in config and history files',
  },
  {
    id: 'T1087',
    stage_id: 'account_discovery',
    name: 'Account Discovery',
    phase: 'discover',
    expectedRules: [],
    description: 'Enumerate local accounts via /etc/passwd',
  },
  {
    id: 'T1057',
    stage_id: 'process_discovery',
    name: 'Process Discovery',
    phase: 'discover',
    expectedRules: [],
    description: 'List running processes on target system',
  },
  {
    id: 'T1016',
    stage_id: 'network_discovery',
    name: 'Network Discovery',
    phase: 'discover',
    expectedRules: [],
    description: 'Discover network configuration and topology',
  },
  {
    id: 'T1083',
    stage_id: 'file_discovery',
    name: 'File Discovery',
    phase: 'discover',
    expectedRules: [],
    description: 'Enumerate sensitive files on target filesystem',
  },

  // stage_12 – stage_14 → Lateral
  {
    id: 'T1021.004',
    stage_id: 'ssh_pivot',
    name: 'SSH Pivot',
    phase: 'lateral',
    expectedRules: [],
    description: 'Use SSH to pivot to additional hosts',
  },
  {
    id: 'T1570',
    stage_id: 'lateral_tool_transfer',
    name: 'Lateral Tool Transfer',
    phase: 'lateral',
    expectedRules: ['100018'],
    description: 'Transfer tooling to additional hosts via SCP',
  },
  {
    id: 'T1098',
    stage_id: 'account_manipulation',
    name: 'Account Manipulation',
    phase: 'lateral',
    expectedRules: ['100017'],
    description: 'Modify SSH authorized_keys for persistence',
  },

  // stage_15 – stage_16 → Exfil
  {
    id: 'T1074.001',
    stage_id: 'local_data_staging',
    name: 'Local Data Staging',
    phase: 'exfil',
    expectedRules: [],
    description: 'Stage data locally prior to exfiltration',
  },
  {
    id: 'T1041',
    stage_id: 'http_exfiltration',
    name: 'HTTP Exfiltration',
    phase: 'exfil',
    expectedRules: ['100015', '100016'],
    description: 'Exfiltrate data over existing C2 HTTP channel',
  },
];


// ── Wazuh Rule Map ───────────────────────────────────────────
export const RULE_MAP = {
  '100010': {
    technique: 'T1046',
    description: 'Network port scan detected',
    severity: 'medium',
  },
  '100011': {
    technique: 'T1592',
    description: 'Service banner grab detected',
    severity: 'low',
  },
  '100013': {
    technique: 'T1110.001',
    description: 'SSH brute force — 5 failed authentications in 30 s',
    severity: 'critical',
  },
  '100014': {
    technique: 'T1190',
    description: 'OS command injection via DVWA /exec endpoint',
    severity: 'critical',
  },
  '100015': {
    technique: 'T1041',
    description: 'Suspicious outbound data transfer detected',
    severity: 'high',
  },
  '100016': {
    technique: 'T1041',
    description: 'Exfiltration over HTTP channel confirmed',
    severity: 'high',
  },
  '100017': {
    technique: 'T1098',
    description: 'FIM alert — ~/.ssh/authorized_keys modified',
    severity: 'medium',
  },
  '100018': {
    technique: 'T1570',
    description: 'Lateral tool transfer — suspicious file drop via SCP',
    severity: 'medium',
  },
  '100019': {
    technique: 'T1110.001',
    description: 'Multiple authentication failures from single source IP',
    severity: 'critical',
  },
};
