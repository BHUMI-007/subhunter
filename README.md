# SubHunter

A subdomain enumeration tool combining passive (crt.sh, VirusTotal) and
active (DNS brute-force) techniques.

## Setup
```bash
python -m venv venv
venv\Scripts\activate          # Windows
source venv/bin/activate       # Linux/Mac
pip install -r requirements.txt
```

Copy `config.example.py` to `config.py` and add your VirusTotal API key.
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Edit `config.py` and put your real VirusTotal API key in place of
`your_actual_key_here` (free key: virustotal.com -> profile icon -> API Key).

## Usage

Passive-only scan:
```bash
python main.py -d example.com -o output/results.txt
```

Include active DNS brute-forcing:
```bash
python main.py -d example.com --brute --wordlist wordlists/subdomains-common.txt -o output/results.txt
```

## Project structure

```
Subhunter/
├── main.py                        # CLI entry point
├── config.py                      # API keys (gitignored)
├── modules/
│   ├── validator.py                # hostname validation / cleanup filter
│   ├── passive/
│   │   ├── crtsh.py                 # Certificate Transparency lookup
│   │   └── virustotal.py            # VirusTotal subdomains API
│   └── active/
│       ├── bruteforce.py            # wordlist-based DNS brute force
│       └── permutations.py          # (stub) mutation-based candidate generation
├── wordlists/
│   └── subdomains-common.txt
└── output/
```

## Web UI

There's a small browser interface backed by Flask if you'd rather click
than use the CLI.

```bash
python api.py
```

Then open `http://localhost:5000` in a browser. Enter a domain, optionally
tick "include active dns brute-force", and hit Scan. It calls the same
`modules/` code the CLI uses under the hood.

## Important

Only run the `--brute` (active) mode against domains you own or have
explicit permission to test — it sends direct DNS queries to the
target's infrastructure. Passive sources (crt.sh, VirusTotal) only
query third-party public data, so they're always safe to use.

## Notes

- crt.sh's public service is occasionally unstable (502s/timeouts).
  `crtsh.py` retries automatically; if it still fails, VirusTotal
  results alone are usually enough to keep working.
- `validator.py` filters out malformed entries that public sources
  sometimes return (e.g. stray markdown-formatted strings), so a bad
  entry from one source can't break the whole output.
