import json
import os
from datetime import datetime
from threat_intel_tool import ThreatIntelEnricher

def process_alert(alert_file):
    if not os.path.exists(alert_file):
        print(f"Error: Alert file '{alert_file}' not found.")
        return

    with open(alert_file, "r") as f:
        alert = json.load(f)

    indicator = alert.get("indicator")
    enricher = ThreatIntelEnricher()
    results = enricher.enrich(indicator)

    abuse_score = results.get("AbuseIPDB", {}).get("confidence_score", 0)
    if isinstance(abuse_score, (int, float)):
        risk_score = min(100, int(abuse_score * 0.95))
    else:
        risk_score = 0

    severity = "CRITICAL" if risk_score >= 75 else ("HIGH" if risk_score >= 50 else "LOW")

    report = f"""===================================================
INCIDENT REPORT: INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}
Generated: {datetime.now().isoformat()}
===================================================
ALERT DETAILS:
 Type: {alert.get('alert_type', 'Unknown')}
 Indicator: {indicator}
 Severity: {alert.get('severity', 'Unknown')}
 Source: {alert.get('source', 'Unknown')}

ENRICHMENT RESULTS:
 [AbuseIPDB] Score: {abuse_score}/100 - Verdict: {results.get('AbuseIPDB', {}).get('verdict', 'N/A')}
 [VirusTotal] Ratio: {results.get('VirusTotal', {}).get('detection_ratio', 'N/A')} - Verdict: {results.get('VirusTotal', {}).get('verdict', 'N/A')}

RISK SCORE: {risk_score}/100 ({severity})
RECOMMENDED ACTIONS:
 1. IMMEDIATE: Block IP at firewall parameter
 2. INVESTIGATE: Search SIEM logs for internal systems contacting {indicator}
 3. ESCALATE: Transfer ticket to Tier 2 SOC Response Team
==================================================="""

    os.makedirs("output/incidents", exist_ok=True)
    out_path = f"output/incidents/inc_{indicator.replace('.', '_')}.txt"
    with open(out_path, "w") as f:
        f.write(report)

    print(report)

if __name__ == "__main__":
    process_alert("data/sample_alert.json")