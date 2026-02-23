# IP Freely



## Features

- **CIDR Range Support**: Easily scan entire subnets using standard CIDR notation (e.g., `192.168.1.0/24`).
- **Multithreaded Performance**: Utilizes Python's `ThreadPoolExecutor` to perform concurrent pings.

- **Detailed Host Information**:
    - **Status**: Identifies if a host is UP, DOWN, or encountered an ERROR.
    - **Latency**: Measures response time in milliseconds.
    - **Reverse DNS**: Attempts to resolve hostnames for active IPs.
    - **MAC Address Detection**: Lookups MAC addresses for local network hosts.
- **CSV Export**: Save your scan results to a CSV file for auditing or further analysis.
- **Visual Feedback**: Colorful and well-formatted console output for better readability.

## Requirements

- Python 3.6 and beyond
- ping
- Appropriate network permissions to perform ICMP requests

## Usage

Basic scan:
```bash
python3 ip_freely.py 192.168.1.0/24
```

Scan with CSV export:
```bash
python3 ip_freely.py 192.168.1.0/24 --csv results.csv
```

Adjusting thread count (useful for large ranges):
```bash
python3 ip_freely.py 10.0.0.0/16 --threads 100
```

## Output Example

```text
Scanning network 192.168.1.0/24...
Total valid hosts to scan: 254

192.168.1.1     - UP            (2.45ms)
  Hostname: router.local
  MAC:      00:11:22:33:44:55
192.168.1.2     - DOWN          (No response)
...

Scan complete. Found 5 active hosts, 249 down, 0 error
```

## Liability Notice
Port scanning can be perceived as hostile. Only scan networks you own or have explicit permission to test!


***This software was developed with the assistance of an LLM.***