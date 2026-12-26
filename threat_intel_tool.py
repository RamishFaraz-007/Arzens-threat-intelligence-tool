import os
import json
import time
import argparse
import requests
import yaml
from dotenv import load_dotenv
from colorama import Fore, Style, init

# Initialize colorama for cross-platform color support
init(autoreset=True)
load_dotenv()

class ThreatIntelEnricher:
    def __init__(self, config_path="config.yaml"):
        self.config = self._load_config(config_path)
        self.cache_file = self.config.get("settings", {}).get("cache_file", "output/cache.json")
        self.timeout = self.config.get("settings", {}).get("request_timeout", 10)
        
        # Keys prioritized from .env, falling back to config.yaml
        self.vt_key = os.getenv("VIRUSTOTAL_API_KEY") or self.config.get("api_keys", {}).get("virustotal", "")
        self.abuse_key = os.getenv("ABUSEIPDB_API_KEY") or self.config.get("api_keys", {}).get("abuseipdb", "")
        self.otx_key = os.getenv("ALIENVAULT_API_KEY") or self.config.get("api_keys", {}).get("alienvault", "")
        
        self.cache = self._load_cache()

    def _load_config(self, path):
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    return yaml.safe_load(f) or {}
            except Exception:
                return {}
        return {}

    def _load_cache(self):
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_cache(self):
        os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)
        with open(self.cache_file, "w") as f:
            json.dump(self.cache, f, indent=4)

    def query_abuseipdb(self, ip):
        if ip in self.cache and "abuseipdb" in self.cache[ip]:
            return self.cache[ip]["abuseipdb"]

        if not self.abuse_key or "your_" in self.abuse_key.lower():
            return {"error": "API Key Missing or Unconfigured"}

        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": self.abuse_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": "90"}

        for attempt in range(3):
            try:
                res = requests.get(url, headers=headers, params=params, timeout=self.timeout)
                if res.status_code == 200:
                    data = res.json().get("data", {})
                    score = data.get("abuseConfidenceScore", 0)
                    result = {
                        "confidence_score": score,
                        "total_reports": data.get("totalReports", 0),
                        "last_reported": data.get("lastReportedAt", "N/A"),
                        "verdict": "MALICIOUS" if score > 50 else ("SUSPICIOUS" if score > 20 else "CLEAN")
                    }
                    self.cache.setdefault(ip, {})["abuseipdb"] = result
                    self._save_cache()
                    return result
                elif res.status_code == 429:
                    time.sleep(2 ** attempt)
            except Exception as e:
                return {"error": str(e)}
        return {"error": "Request Failed"}

    def query_virustotal(self, indicator):
        if indicator in self.cache and "virustotal" in self.cache[indicator]:
            return self.cache[indicator]["virustotal"]

        if not self.vt_key or "your_" in self.vt_key.lower():
            return {"error": "API Key Missing or Unconfigured"}

        url = "https://www.virustotal.com/vtapi/v2/ip-address/report"
        params = {"apikey": self.vt_key, "ip": indicator}

        try:
            res = requests.get(url, params=params, timeout=self.timeout)
            if res.status_code == 200:
                data = res.json()
                positives = data.get("positives", 0)
                total = data.get("total", 0)
                ratio = f"{positives}/{total}" if total > 0 else "0/0"
                result = {
                    "detection_ratio": ratio,
                    "verdict": "MALICIOUS" if positives > 3 else ("SUSPICIOUS" if positives > 0 else "CLEAN")
                }
                self.cache.setdefault(indicator, {})["virustotal"] = result
                self._save_cache()
                return result
        except Exception as e:
            return {"error": str(e)}
        return {"error": "Request Failed"}

    def enrich(self, indicator):
        return {
            "AbuseIPDB": self.query_abuseipdb(indicator),
            "VirusTotal": self.query_virustotal(indicator)
        }

    def print_console(self, indicator, results):
        print(f"\n{Fore.CYAN}===================================================")
        print(f"{Fore.CYAN}  THREAT INTELLIGENCE ENRICHMENT REPORT")
        print(f"{Fore.CYAN}===================================================")
        print(f"Indicator: {Style.BRIGHT}{indicator}")
        
        for provider, res in results.items():
            print(f"\n{Fore.YELLOW}[{provider}]")
            for k, v in res.items():
                val_str = str(v)
                if v == "MALICIOUS":
                    val_str = f"{Fore.RED}{v}{Style.RESET_ALL}"
                elif v == "SUSPICIOUS":
                    val_str = f"{Fore.YELLOW}{v}{Style.RESET_ALL}"
                elif v == "CLEAN":
                    val_str = f"{Fore.GREEN}{v}{Style.RESET_ALL}"
                print(f"  {k}: {val_str}")
        print(f"{Fore.CYAN}===================================================\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Threat Intel Enrichment Tool")
    parser.add_argument("--ip", help="Single IP address to enrich")
    parser.add_argument("--input-file", help="Path to text file with indicators")
    args = parser.parse_args()

    tool = ThreatIntelEnricher()

    if args.ip:
        res = tool.enrich(args.ip)
        tool.print_console(args.ip, res)
    elif args.input_file and os.path.exists(args.input_file):
        with open(args.input_file, "r") as f:
            for line in f:
                ind = line.strip()
                if ind:
                    res = tool.enrich(ind)
                    tool.print_console(ind, res)
    else:
        print("Usage: python threat_intel_tool.py --ip <IP_ADDRESS> or --input-file <PATH_TO_FILE>")