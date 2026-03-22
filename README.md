# VulnScan - Modular Vulnerability Assessment Tool

VulnScan is a fast, modular, and extensible command-line tool built in Python. It is designed to assist security professionals and ethical hackers in discovering live hosts, scanning network ports, identifying running services, and checking for basic web vulnerabilities (like missing security headers and hidden directories).

## Features

- **Host Discovery**: Perform Ping Sweeps on a network CIDR to identify live hosts.
- **Port Scanning**: Scan a target IP or domain for open TCP ports.
- **Banner Grabbing**: Automatically grab and display the service banners of discovered open ports.
- **Web Header Analysis**: Analyze the security headers of a target web application to check for mitigation features like HSTS, CSP, and X-Frame-Options.
- **Directory Brute-Forcing**: Utilize a multi-threaded engine to brute-force URLs and discover hidden directories or files.
- **Reporting**: Export all scan results flawlessly into neatly formatted JSON reports.

## Installation

1. Clone this repository:
```bash
git clone https://github.com/yourusername/vuln_scanner.git
cd vuln_scanner
```

2. Create and activate a virtual environment:
```bash
python -m venv venv
# On Windows:
venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate
```

3. Install the required dependencies:
```bash
pip install -r requirements.txt
```

## Usage

VulnScan uses `click` to provide a seamless CLI experience. You can bring up the help menu by typing:
```bash
python main.py --help
```

### 1. Network Host Discovery
Discover live hosts on your local subnet:
```bash
python main.py discover 192.168.1.0/24 --export
```
*(Note: Requires administrative/root privileges on some systems for crafting ICMP packets).*

### 2. Network Port Scanning & Banner Grabbing
Scan a target for open ports across a specific range:
```bash
python main.py network example.com -p 1-1000 --export
```

### 3. Web Vulnerability Scanning
Analyze security headers and brute-force directories on a target web application using 20 concurrent threads:
```bash
python main.py web http://example.com -t 20 --export
```

## Disclaimer

**Educational Purposes Only.** This tool was developed for educational purposes and authorized auditing. The developer is not responsible for any misuse or damage caused by this program. Always obtain explicit permission before scanning any networks or domains you do not own.
