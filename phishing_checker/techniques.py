# MITRE ATT&CK techniques that the indicators match (ATT&CK v20, https://attack.mitre.org/techniques/).
TECHNIQUES = {
    "T1027": "Obfuscated Files or Information",
    "T1027.006": "HTML Smuggling",
    "T1027.017": "SVG Smuggling",
    "T1027.018": "Invisible Unicode",
    "T1036": "Masquerading",
    "T1036.002": "Right-to-Left Override",
    "T1036.007": "Double File Extension",
    "T1036.008": "Masquerade File Type",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1583.001": "Acquire Infrastructure: Domains",
    "T1598": "Phishing for Information",
    "T1684": "Social Engineering",
    "T1684.001": "Impersonation",
    "T1684.002": "Email Spoofing",
}


# "T1566.002 Spearphishing Link"; "No technique" for an indicator that matches none (an exceeded limit).
def technique_label(technique: str) -> str:
    return f"{technique} {TECHNIQUES[technique]}" if technique else "No technique"
