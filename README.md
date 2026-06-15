# Indago

Indago is a desktop cybersecurity and threat-intelligence application built in Python that helps users assess the safety and reputation of websites and files. It combines multiple sources of intelligence including VirusTotal reputation data, WHOIS records, SSL certificate analysis, redirect-chain inspection, and local scan history tracking into a single desktop interface.

## Features

### URL Security Analysis

* HTTPS validation
* IP-address URL detection
* Suspicious keyword detection
* Domain age analysis
* WHOIS intelligence gathering

### Threat Intelligence

* VirusTotal URL reputation scanning
* VirusTotal file reputation scanning
* Detection of malicious and suspicious indicators

### SSL Certificate Inspection

* Certificate issuer identification
* Certificate expiration monitoring
* SSL health assessment

### Redirect Analysis

* Redirect chain visualization
* Redirect count analysis
* Detection of excessive redirects

### Scan History

* SQLite-powered persistent scan history
* Historical scan tracking
* Recent scan review

### User Experience

* CustomTkinter desktop interface
* Multithreaded scanning
* Progress tracking during analysis
* Responsive user interface

---
## Installation

### Clone the Repository

```bash
git clone https://github.com/pelagornisandersi/Indago.git

cd Indago
```

### Create a Virtual Environment

```bash
python -m venv venv

source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Configuration

Create a `.env` file in the project root:

```env
VT_API_KEY=your_virustotal_api_key
```

You can obtain a free API key from VirusTotal.

---

## Running the Application

```bash
python main.py
```

---

## Technologies Used

* Python
* CustomTkinter
* SQLite
* VirusTotal API
* Requests
* Python-WHOIS
* Threading
* SSL/TLS Analysis

---

## Project Structure

```text
indago/
│
├── main.py
├── scanner.py
├── vt_checker.py
├── file_checker.py
├── history.py
│
├── requirements.txt
├── README.md
├── .gitignore
│
└── screenshots/
```

---

## Future Improvements

* Exportable PDF threat reports
* Additional threat intelligence feeds
* Browser extension integration
* Advanced phishing detection
* Risk scoring enhancements

---

## Disclaimer

Indago is intended for educational, research, and defensive security purposes only. Threat intelligence results should be used as an aid to decision-making and not as the sole indicator of a website's safety.

---

## License

This project is licensed under the MIT License.
