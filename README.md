# Threat Intelligence Enrichment & Automation Tool

A Python-based threat intelligence enrichment tool developed as part of **THE ARZENS — AI, Automation & Security Engineering Internship Program, Assignment 4**.

The project automates the analysis of security indicators such as IP addresses, domains, URLs, and file hashes by integrating threat intelligence APIs and generating structured enrichment results and security reports.

## 🚀 Features

* Threat intelligence enrichment for security indicators
* Integration with multiple threat intelligence platforms

  * VirusTotal
  * AbuseIPDB
  * AlienVault Open Threat Exchange (OTX)
* Command-line indicator analysis
* Input file support
* Interactive analysis mode
* JSON output
* CSV output
* Human-readable security reports
* API configuration through environment variables/configuration files
* API error handling and rate-limit handling
* Result caching to reduce duplicate API requests
* Automated alert enrichment
* Bulk indicator analysis
* Risk scoring and recommended security actions

## 🛡️ Threat Intelligence Sources

### VirusTotal

Used for reputation and threat analysis of indicators including IP addresses, domains, URLs, and file hashes.

### AbuseIPDB

Used primarily for IP reputation analysis, abuse confidence scores, reports, and threat categories.

### AlienVault OTX

Used for threat intelligence enrichment through pulses, tags, and related indicators of compromise (IOCs).

## ⚙️ Project Structure

```text
arzens-threat-intelligence-tool/
│
├── threat_intel_tool.py
├── alert_enricher.py
├── bulk_analyzer.py
│
├── config.yaml
├── .env.example
├── requirements.txt
│
├── data/
│   ├── sample_alert.json
│   ├── sample_indicators.txt
│   └── sample_indicators_bulk.csv
│
├── output/
│   ├── bulk_summary.csv
│   └── incidents/
│
├── Task1_Research_Note.docx
├── Threat Intelligence APIs.pdf
├── WORKFLOWS.md
├── AI_Assistance_Note.md
└── README.md
```

## 🔧 Requirements

* Python 3.x
* Internet connection
* API keys for the supported threat intelligence platforms
* Python packages listed in `requirements.txt`

## 📦 Installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/arzens-threat-intelligence-tool.git
cd arzens-threat-intelligence-tool
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate the virtual environment.

### Windows

```bash
.venv\Scripts\activate
```

### Linux/macOS

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## 🔑 API Configuration

Create your environment file from the provided template:

```bash
copy .env.example .env
```

Then add your API credentials to `.env`.

**Never commit `.env` or expose API keys publicly.**

The repository intentionally provides `.env.example` as a safe configuration template.

## ▶️ Usage

### Analyze an IP address

```bash
python threat_intel_tool.py --ip 8.8.8.8
```

### Analyze a domain

```bash
python threat_intel_tool.py --domain example.com
```

### Analyze a file hash

```bash
python threat_intel_tool.py --hash HASH_VALUE
```

### Analyze a URL

```bash
python threat_intel_tool.py --url https://example.com
```

### Analyze indicators from a file

```bash
python threat_intel_tool.py --input-file data/sample_indicators.txt
```

### Interactive mode

```bash
python threat_intel_tool.py --interactive
```

## 🔄 Automated Workflows

### Alert Enrichment

The alert enrichment workflow accepts a security alert, enriches its indicator using the threat intelligence tool, calculates a risk score, and generates an incident report.

```bash
python alert_enricher.py
```

Generated incident reports are stored in:

```text
output/incidents/
```

### Bulk Indicator Analysis

The bulk analysis workflow processes multiple indicators and generates summary statistics and detailed results.

```bash
python bulk_analyzer.py
```

Bulk analysis results are stored in:

```text
output/
```

More detailed workflow documentation is available in [`WORKFLOWS.md`](WORKFLOWS.md).

## 📊 Output

The tool can produce several forms of output depending on the workflow:

* Console output for analysts
* JSON for machine-readable processing
* CSV for spreadsheet-based analysis
* Text-based incident reports
* Bulk analysis summaries

The enrichment results can include information such as:

* Reputation/verdict
* Detection information
* Abuse confidence
* Number of reports
* Threat categories
* Threat intelligence pulses
* Related indicators
* Risk score
* Recommended security actions

## 🔐 Security Considerations

This project follows basic security practices for API-based security tooling:

* API credentials are stored outside the source code.
* `.env` files containing secrets are excluded from version control.
* Input validation is used for indicators.
* API errors are handled gracefully.
* Rate limits are respected.
* Sensitive API credentials are not included in generated reports.

## 📚 Assignment Context

This project was developed for:

**THE ARZENS (TAS)**
**Engineering Internship Program — AI, Automation & Security Engineering Track**
**Beginner Track — Assignment 4: API Integration & Threat Intelligence Basics**

The assignment focused on threat intelligence research, API integration, indicator enrichment, and automated security workflows.

## 📝 Documentation

* [`WORKFLOWS.md`](WORKFLOWS.md) — automation workflow documentation
* [`Task1_Research_Note.docx`](Task1_Research_Note.docx) — threat intelligence platform research
* [`AI_Assistance_Note.md`](AI_Assistance_Note.md) — AI assistance disclosure
* [`config.yaml`](config.yaml) — configuration template
* [`requirements.txt`](requirements.txt) — Python dependencies

## ⚠️ Disclaimer

This project is intended for educational, research, and authorized security-analysis purposes.

Only analyze indicators that you are authorized to investigate. API usage should comply with the terms and rate limits of the respective threat intelligence services.

## 👨‍💻 Author

**Ramish Faraz**

Computer Engineering
Air University

### Internship

**THE ARZENS — AI, Automation & Security Engineering**
