# Bash Recon Automation

A Bash-based reconnaissance automation tool designed for penetration testers, security researchers, and bug bounty hunters. The script automates common reconnaissance tasks, performs service enumeration, detects outdated software versions, and scans web services for common vulnerabilities.

---

## Features

- Ping connectivity check
- DNS lookup (nslookup)
- WHOIS lookup
- Full TCP port scan with Nmap
- Service and version detection
- Default NSE script scanning
- Detects outdated software versions
- Detects HTTP/HTTPS services
- Automatic Nikto web vulnerability scan
- Generates organized output for every target
- Logs discovered vulnerabilities
- Supports:
  - Single target
  - Multiple targets
  - Target list file

---

## Requirements

The following tools must be installed:

- Bash
- Nmap
- Nikto
- WHOIS
- nslookup (dnsutils)
- grep
- ping

---

## Installation

Clone the repository:

```bash
git clone git@github.com:NoranAhmeddd/Bash-Recon-Automation.git
cd Bash-Recon-Automation
```

Make the script executable:

```bash
chmod +x recon.sh
```

---

## Usage

### Scan one target

```bash
./recon.sh example.com
```

### Scan multiple targets

```bash
./recon.sh google.com github.com example.com
```

### Scan targets from a file

```bash
./recon.sh -f targets.txt
```

---

## Output

The script automatically creates an output directory.

Example:

```
output/
│
├── logs.txt
├── vulnerabilities.txt
│
└── example.com/
    ├── ping.txt
    ├── nslookup.txt
    ├── whois.txt
    ├── nmap.txt
    └── nikto.txt
```

---

## Technologies Used

- Bash Scripting
- Linux
- Nmap
- Nikto
- WHOIS
- DNS Enumeration

---

## Future Improvements

- Colored terminal output
- Command-line options
- Parallel scanning
- HTML report generation
- JSON output
- Better vulnerability detection
- Dependency checking

---

## Disclaimer

This project is intended for educational purposes and authorised security testing only.

Do not use this tool against systems you do not own or have explicit permission to test.

---

## Author

**Noran Ahmed**

Computer & Systems Engineering Student

Cybersecurity Enthusiast
