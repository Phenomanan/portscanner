# Port Scanner

A fast, multi-threaded port scanner written in Python with service detection, banner grabbing, and multiple output formats.

## Features

- **Multi-threaded Scanning**: Leverages ThreadPoolExecutor for concurrent port scanning (50-100x faster than sequential)
- **Service Detection**: Identifies 40+ common services (HTTP, SSH, MySQL, Redis, etc.)
- **Banner Grabbing**: Optional service fingerprinting to identify specific versions
- **Flexible Scan Modes**: Quick scan (top 100 ports), full scan (all 65535 ports), or custom port ranges
- **Progress Indicators**: Real-time progress updates with scan rate and completion estimates
- **Colorized Output**: Easy-to-read terminal output with color coding
- **Multiple Export Formats**: Save results as JSON or CSV
- **Configurable Performance**: Adjust thread count and timeout for optimal scanning speed
- **Proper Resource Management**: Automatic socket cleanup and timeout handling

## Requirements

- Python 3.6+
- Standard library only (no external dependencies)

## Installation

```bash
# Clone the repository
git clone <your-repo-url>
cd portscanner

# Make the script executable
chmod +x portscanner.py
```

## Usage

### Basic Syntax

```bash
./portscanner.py <host> [options]
```

### Quick Start Examples

**Quick scan (top 100 common ports):**
```bash
./portscanner.py localhost
```

**Scan specific ports:**
```bash
./portscanner.py 192.168.1.1 -p 80,443,8000-8100
```

**Full scan with all ports:**
```bash
./portscanner.py example.com --full
```

**Fast scan with custom settings:**
```bash
./portscanner.py 10.0.0.1 --threads 200 --timeout 0.5
```

**Scan with banner grabbing:**
```bash
./portscanner.py 192.168.1.1 --banner
```

**Save results to file:**
```bash
./portscanner.py 192.168.1.1 --json results.json
./portscanner.py 192.168.1.1 --csv results.csv
```

**Quiet mode (minimal output):**
```bash
./portscanner.py localhost -q
```

## Command-Line Options

| Option | Description |
|--------|-------------|
| `host` | Target hostname or IP address (required) |
| `-p, --ports` | Port range (e.g., "80,443,8000-8100") |
| `--quick` | Quick scan (top 100 common ports) - default |
| `--full` | Full scan (all 65535 ports) |
| `-t, --threads` | Number of threads (default: 100, max: 1000) |
| `--timeout` | Socket timeout in seconds (default: 1.0, max: 30) |
| `--banner` | Attempt to grab service banners |
| `--json FILE` | Save results to JSON file |
| `--csv FILE` | Save results to CSV file |
| `-q, --quiet` | Quiet mode (minimal output) |

## Scan Modes

### 1. Quick Scan (Default)
Scans the top 100 most commonly used ports. Fast and efficient for most use cases.

```bash
./portscanner.py 192.168.1.1
# or explicitly
./portscanner.py 192.168.1.1 --quick
```

### 2. Full Scan
Scans all 65,535 ports. Comprehensive but slower.

```bash
./portscanner.py 192.168.1.1 --full
```

### 3. Custom Port Range
Specify exact ports or ranges to scan.

```bash
# Single ports
./portscanner.py 192.168.1.1 -p 80,443,8080

# Port ranges
./portscanner.py 192.168.1.1 -p 8000-9000

# Mixed
./portscanner.py 192.168.1.1 -p 22,80,443,8000-8100,9090
```

## Performance Tuning

### Thread Count
Adjust the number of concurrent threads based on your system and network:

```bash
# Faster scanning (more aggressive)
./portscanner.py 192.168.1.1 --threads 200

# Slower, more conservative
./portscanner.py 192.168.1.1 --threads 50
```

**Recommendations:**
- Local network: 200-500 threads
- Internet hosts: 100-200 threads
- Slow connections: 50-100 threads

### Timeout
Control how long to wait for each port connection:

```bash
# Faster timeout (may miss slow services)
./portscanner.py 192.168.1.1 --timeout 0.5

# Longer timeout (more thorough)
./portscanner.py 192.168.1.1 --timeout 2.0
```

## Output Formats

### Terminal Output (Default)
Colorized, real-time output with progress indicators:

```
============================================================
  PORT SCANNER
  ============================================================

  [*] Starting scan on 192.168.1.1
  [*] Scanning 100 ports with 100 threads
  [*] Timeout: 1.0s

  [+] Port    22 OPEN    SSH
  [+] Port    80 OPEN    HTTP
  [+] Port   443 OPEN    HTTPS
  [*] Progress: 100/100 (100.0%) - 250 ports/sec

  [*] Scan completed in 0.42 seconds
  [*] Found 3 open port(s)
  ```

  ### JSON Export
  Structured data with timestamp and metadata:

  ```bash
  ./portscanner.py 192.168.1.1 --json results.json
  ```

  ```json
  {
    "scan_time": "2026-01-20T10:30:45.123456",
    "target": "192.168.1.1",
    "open_ports": [
      {
        "port": 22,
        "service": "SSH",
        "banner": ""
      },
      {
        "port": 80,
        "service": "HTTP",
        "banner": "HTTP/1.1 200 OK..."
      }
    ]
  }
  ```

### CSV Export
Spreadsheet-compatible format:

```bash
./portscanner.py 192.168.1.1 --csv results.csv
```

## Detected Services

The scanner automatically identifies 40+ common services including:

- **Web**: HTTP (80), HTTPS (443), HTTP-Proxy (8080)
- **Remote Access**: SSH (22), Telnet (23), RDP (3389), VNC (5900)
- **Email**: SMTP (25, 587), POP3 (110, 995), IMAP (143, 993)
- **Databases**: MySQL (3306), PostgreSQL (5432), MongoDB (27017), Redis (6379)
- **File Sharing**: FTP (21), SMB (445), NFS (2049)
- **Directory Services**: LDAP (389, 636), Kerberos (88)
- **And many more...**

## Banner Grabbing

Enable banner grabbing to identify service versions and get additional information:

```bash
./portscanner.py 192.168.1.1 --banner
```

Example output:
```
[+] Port    80 OPEN    HTTP          - HTTP/1.1 200 OK Server: nginx/1.18.0
[+] Port   443 OPEN    HTTPS         - HTTP/1.1 400 Bad Request
```

**Note**: Banner grabbing adds overhead and may trigger security systems. Use responsibly.

## Security & Legal Notice

This tool is for educational purposes and authorized security testing only.

- Only scan systems you own or have explicit permission to test
- Unauthorized port scanning may be illegal in your jurisdiction
- Port scanning can trigger intrusion detection systems
- Be respectful of network resources and rate limits
