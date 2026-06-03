"""Auto ATT&CK technique tagging via keyword lookup — zero AI."""

import json
import os

# Built-in keyword-to-technique mapping
ATTACK_KEYWORDS = {
    "T1059.001": {
        "name": "PowerShell",
        "keywords": ["powershell", "powershell.exe", "invoke-expression", "iex", "invoke-command",
                      "new-object", "downloadstring", "invoke-webrequest", "encodedcommand", "-enc"],
    },
    "T1059.003": {
        "name": "Windows Command Shell",
        "keywords": ["cmd.exe", "cmd /c", "cmd /k", "command.com"],
    },
    "T1059.005": {
        "name": "Visual Basic",
        "keywords": ["wscript", "cscript", "vbscript", ".vbs", "wscript.shell"],
    },
    "T1059.007": {
        "name": "JavaScript",
        "keywords": ["jscript", ".js", "wscript.exe", "cscript.exe"],
    },
    "T1053.005": {
        "name": "Scheduled Task",
        "keywords": ["schtasks", "at.exe", "taskschd", "schedule"],
    },
    "T1547.001": {
        "name": "Registry Run Keys / Startup Folder",
        "keywords": ["currentversion\\run", "currentversion\\runonce", "startup", "hkcu\\software\\microsoft\\windows\\currentversion\\run"],
    },
    "T1055": {
        "name": "Process Injection",
        "keywords": ["virtualalloc", "writeprocessmemory", "createremotethread", "ntcreatethreadex",
                      "rtlcreateuserthread", "queueuserapc", "ntmapviewofsection"],
    },
    "T1003": {
        "name": "OS Credential Dumping",
        "keywords": ["mimikatz", "lsass", "sekurlsa", "procdump", "comsvcs.dll", "minidump"],
    },
    "T1003.001": {
        "name": "LSASS Memory",
        "keywords": ["lsass.exe", "lsass.dmp", "sekurlsa::logonpasswords"],
    },
    "T1070.004": {
        "name": "File Deletion",
        "keywords": ["del /f", "remove-item", "erase", "sdelete"],
    },
    "T1071.001": {
        "name": "Web Protocols",
        "keywords": ["http", "https", "user-agent", "wget", "curl", "invoke-webrequest"],
    },
    "T1071.004": {
        "name": "DNS",
        "keywords": ["dns", "nslookup", "dig", "dnscat", "iodine", "dns tunneling"],
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "keywords": ["certutil", "bitsadmin", "wget", "curl", "downloadfile", "invoke-webrequest",
                      "urldownloadtofile", "start-bitstransfer"],
    },
    "T1140": {
        "name": "Deobfuscate/Decode Files",
        "keywords": ["certutil -decode", "base64", "frombase64string", "certutil -urlcache"],
    },
    "T1218.005": {
        "name": "Mshta",
        "keywords": ["mshta", "mshta.exe", "hta"],
    },
    "T1218.010": {
        "name": "Regsvr32",
        "keywords": ["regsvr32", "regsvr32.exe", "scrobj.dll"],
    },
    "T1218.011": {
        "name": "Rundll32",
        "keywords": ["rundll32", "rundll32.exe"],
    },
    "T1036": {
        "name": "Masquerading",
        "keywords": ["rename", "masquerade", "svchost", "csrss", "lsass"],
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "keywords": ["base64", "xor", "encode", "obfuscate", "charcode", "fromcharcode"],
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "keywords": ["ransomware", "encrypt", "ransom", "vssadmin delete", "bcdedit", "wbadmin delete"],
    },
    "T1490": {
        "name": "Inhibit System Recovery",
        "keywords": ["vssadmin", "delete shadows", "bcdedit", "recoveryenabled no", "wbadmin delete catalog"],
    },
    "T1082": {
        "name": "System Information Discovery",
        "keywords": ["systeminfo", "hostname", "whoami", "ver", "ipconfig", "ifconfig"],
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "keywords": ["ipconfig", "ifconfig", "netstat", "route print", "arp -a"],
    },
    "T1049": {
        "name": "System Network Connections Discovery",
        "keywords": ["netstat", "net session", "net use"],
    },
    "T1057": {
        "name": "Process Discovery",
        "keywords": ["tasklist", "get-process", "ps aux", "wmic process"],
    },
    "T1018": {
        "name": "Remote System Discovery",
        "keywords": ["net view", "ping", "nbtstat", "nltest", "dsquery"],
    },
    "T1021.001": {
        "name": "Remote Desktop Protocol",
        "keywords": ["mstsc", "rdp", "3389", "remote desktop"],
    },
    "T1021.002": {
        "name": "SMB/Windows Admin Shares",
        "keywords": ["net use", "\\\\c$", "\\\\admin$", "\\\\ipc$", "psexec"],
    },
    "T1543.003": {
        "name": "Windows Service",
        "keywords": ["sc create", "sc config", "new-service", "sc.exe"],
    },
    "T1562.001": {
        "name": "Disable or Modify Tools",
        "keywords": ["tamper", "disable defender", "set-mppreference", "disablerealtimemonitoring"],
    },
    "T1048": {
        "name": "Exfiltration Over Alternative Protocol",
        "keywords": ["exfil", "ftp", "sftp", "scp", "dns exfil"],
    },
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "keywords": [".doc", ".docx", ".xls", ".xlsx", ".pdf", "macro", "vba", "ole"],
    },
    "T1204.002": {
        "name": "Malicious File",
        "keywords": [".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".lnk"],
    },
}


class AttackMapper:
    """Map rule content to MITRE ATT&CK technique IDs using keyword matching."""

    def __init__(self, custom_mappings_path: str = None):
        self.mappings = dict(ATTACK_KEYWORDS)
        if custom_mappings_path and os.path.exists(custom_mappings_path):
            with open(custom_mappings_path, "r") as f:
                custom = json.load(f)
                self.mappings.update(custom)

    def tag(self, text: str, threshold: int = 1) -> list[dict]:
        text_lower = text.lower()
        matches = []
        for tid, info in self.mappings.items():
            score = sum(1 for kw in info["keywords"] if kw.lower() in text_lower)
            if score >= threshold:
                matches.append({
                    "technique_id": tid,
                    "technique_name": info["name"],
                    "confidence": min(score / max(len(info["keywords"]), 1), 1.0),
                    "matched_keywords": score,
                })
        matches.sort(key=lambda x: x["confidence"], reverse=True)
        return matches

    def get_sigma_tags(self, text: str) -> list[str]:
        hits = self.tag(text)
        tags = []
        for hit in hits:
            tid = hit["technique_id"].lower().replace(".", "/")
            tags.append(f"attack.{tid}")
        return tags
