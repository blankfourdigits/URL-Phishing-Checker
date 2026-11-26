"""
analysis module (Owner: Lydia)

"""

def extract_stats(data):
    attributes = data.get("data", {}).get("attributes", {})

    stats = attributes.get("last_analysis_stats")
    if stats is None:
        stats = attributes.get("stats")
    if not isinstance(stats, dict) or not stats:
        raise ValueError("VirusTotal reply contains no engine counts.")

    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "timeout": stats.get("timeout", 0)
    }

def decide_verdict(stats):
    if stats["malicious"] >= 2:
        return "DANGEROUS"
    elif stats["malicious"] == 1 or stats["suspicious"] > 0:
        return "SUSPICIOUS"
    else:
        return "PROBABLY SAFE"
