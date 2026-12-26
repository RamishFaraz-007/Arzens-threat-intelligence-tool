import csv
import os
import time
from threat_intel_tool import ThreatIntelEnricher

def analyze_bulk(csv_file):
    if not os.path.exists(csv_file):
        print(f"Error: Bulk input file '{csv_file}' not found.")
        return

    enricher = ThreatIntelEnricher()
    results = []

    with open(csv_file, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ind = row["indicator"]
            print(f"Processing indicator: {ind}...")
            res = enricher.enrich(ind)
            
            abuse_v = res.get("AbuseIPDB", {}).get("verdict", "UNKNOWN")
            abuse_s = res.get("AbuseIPDB", {}).get("confidence_score", 0)
            
            results.append({
                "indicator": ind,
                "type": row.get("type", "ip"),
                "abuse_score": abuse_s,
                "verdict": abuse_v
            })
            time.sleep(1)

    os.makedirs("output", exist_ok=True)
    out_file = "output/bulk_summary.csv"
    with open(out_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["indicator", "type", "abuse_score", "verdict"])
        writer.writeheader()
        writer.writerows(results)

    print(f"\nBulk processing complete. Summary saved to {out_file}")

if __name__ == "__main__":
    analyze_bulk("data/sample_indicators_bulk.csv")