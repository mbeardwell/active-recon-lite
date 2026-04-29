# ActiveReconLite

A TCP connect scanner written in Python. It scans an IPv4 address for open ports, grabs banners where they are available, and supports concurrent scanning, port range selection, and output to file. This is a capstone project to evidence understanding in Python scripting and TCP connect scanning.

## Usage

```bash
python3 activereconlite.py <ipv4_address> [-p PORTS] [-o OUTPUT] [-v] [-y]
```

**Examples:**
```bash
python3 activereconlite.py 192.168.1.1
python3 activereconlite.py 192.168.1.1 -p 80-443
python3 activereconlite.py 192.168.1.1 -p 22 -o results.txt
```

## Requirements

Python 3.7+

## Installation

```bash
git clone https://github.com/mbeardwell/active-recon-lite.git
cd active-recon-lite
python3 activereconlite.py -h
```

* * *
