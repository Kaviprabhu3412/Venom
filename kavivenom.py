#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  V E N O M  —  Vulnerability Enumeration & Network Operations Monitor       ║
# ║  Elite Recon & Penetration Testing Automation Framework                     ║
# ║  Elite Edition  |  Be the 1%  |  Developed by Kavi                          ║
# ╚══════════════════════════════════════════════════════════════════════════════╝
#
#  USAGE  : python3 venom.py <target-domain>
#  EXAMPLE: python3 venom.py example.com
#  NOTE   : Run as root/sudo for full Nmap privileged scans.
#           All missing tools are skipped gracefully — scan always completes.
#
# ══════════════════════════════════════════════════════════════════════════════
#  INSTALL (one-time):
#    pip install rich
#  OPTIONAL TOOLS (auto-skipped if missing):
#    sudo apt install nmap nikto sqlmap gobuster ffuf dirsearch whois \
#                     dnsutils curl openssl traceroute whatweb dnsenum
#    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
#    go install github.com/projectdiscovery/httpx/cmd/httpx@latest
#    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
#    go install github.com/projectdiscovery/katana/cmd/katana@latest
#    go install github.com/hahwul/dalfox/v2@latest
#    go install github.com/tomnomnom/waybackurls@latest
#    go install github.com/lc/gau/v2/cmd/gau@latest
#    gem install wpscan
# ══════════════════════════════════════════════════════════════════════════════

import os
import re
import sys
import shutil
import socket
import hashlib
import getpass
import subprocess
import time
import json
import random
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field

# ── Dependency guard ──────────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich import box
    from rich.text import Text
    from rich.rule import Rule
    from rich.align import Align
except ImportError:
    print("\n[ERROR] 'rich' library not installed.")
    print("Fix:    pip install rich\n")
    sys.exit(1)

console = Console()

# ══════════════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════
VERSION      = "5.2"
TOOL_NAME    = "VENOM"
CODENAME     = "Recon Framework"
TOTAL_STEPS  = 20
DEFAULT_TIMEOUT = 30
NMAP_TIMEOUT    = 300
NIKTO_TIMEOUT   = 300
SQLMAP_TIMEOUT  = 300
NUCLEI_TIMEOUT  = 600

PORT_DETAILS = {
    20:    {"name": "FTP-Data",     "risk": "HIGH",     "desc": "FTP data transfer port. May allow anonymous file access and data exfiltration."},
    21:    {"name": "FTP",          "risk": "CRITICAL",  "desc": "FTP control port. Transmits credentials in PLAINTEXT. Supports anonymous login. Vulnerable to bounce attacks, brute-force, and MitM."},
    22:    {"name": "SSH",          "risk": "HIGH",     "desc": "Secure Shell. If misconfigured (password auth, root login), vulnerable to brute-force and lateral movement."},
    23:    {"name": "Telnet",       "risk": "CRITICAL",  "desc": "TELNET sends ALL data (including credentials) in PLAINTEXT. Deprecated. Should NEVER be exposed."},
    25:    {"name": "SMTP",         "risk": "HIGH",     "desc": "Mail transfer. Risk of open relay, spam, user enumeration (VRFY/EXPN), and email spoofing."},
    53:    {"name": "DNS",          "risk": "MEDIUM",   "desc": "Domain Name System. Risk of zone transfer leaks, DNS amplification DDoS, cache poisoning."},
    80:    {"name": "HTTP",         "risk": "MEDIUM",   "desc": "Unencrypted web traffic. Susceptible to MitM, credential sniffing, XSS, SQLi, and CSRF."},
    110:   {"name": "POP3",         "risk": "HIGH",     "desc": "Email retrieval in plaintext. Credential theft and email interception risk."},
    111:   {"name": "RPC",          "risk": "HIGH",     "desc": "Remote Procedure Call. Commonly exploited for privilege escalation on Linux systems."},
    135:   {"name": "MSRPC",        "risk": "HIGH",     "desc": "Microsoft RPC. Used in WannaCry/EternalBlue attack chain. High exploitation risk."},
    139:   {"name": "NetBIOS",      "risk": "CRITICAL",  "desc": "NetBIOS session service. Allows SMB attacks, credential relay (NTLM), and lateral movement."},
    143:   {"name": "IMAP",         "risk": "HIGH",     "desc": "Email protocol often in plaintext. Vulnerable to credential interception."},
    389:   {"name": "LDAP",         "risk": "HIGH",     "desc": "Directory service. Anonymous bind may expose user data. Injection and enumeration risks."},
    443:   {"name": "HTTPS",        "risk": "LOW",      "desc": "Encrypted web traffic. Still vulnerable to weak TLS, misconfigs, and web vulnerabilities."},
    445:   {"name": "SMB",          "risk": "CRITICAL",  "desc": "SMB (Server Message Block). EternalBlue/WannaCry exploit vector. Lateral movement, ransomware delivery."},
    1433:  {"name": "MSSQL",        "risk": "CRITICAL",  "desc": "Microsoft SQL Server. Direct DB access risk, xp_cmdshell for RCE, brute-force, data exfiltration."},
    1521:  {"name": "Oracle DB",    "risk": "CRITICAL",  "desc": "Oracle Database. Direct DB access, credential brute-force, TNS poisoning attacks."},
    2049:  {"name": "NFS",          "risk": "HIGH",     "desc": "Network File System. May allow unauthorized file system mounting and data access."},
    3306:  {"name": "MySQL",        "risk": "CRITICAL",  "desc": "MySQL Database. Public exposure allows direct DB queries, brute-force, and data exfiltration."},
    3389:  {"name": "RDP",          "risk": "CRITICAL",  "desc": "Remote Desktop Protocol. BlueKeep vuln (CVE-2019-0708), brute-force, credential capture. HIGH risk."},
    4444:  {"name": "Metasploit",   "risk": "CRITICAL",  "desc": "Common Metasploit default port. May indicate existing compromise or backdoor."},
    5432:  {"name": "PostgreSQL",   "risk": "CRITICAL",  "desc": "PostgreSQL Database. Direct DB access, brute-force, COPY TO/FROM for file read/write."},
    5900:  {"name": "VNC",          "risk": "CRITICAL",  "desc": "Virtual Network Computing. Unauthenticated access risk. Transmits desktop in cleartext."},
    6379:  {"name": "Redis",        "risk": "CRITICAL",  "desc": "Redis DB — NO AUTH by default. Allows full data read/write, arbitrary code execution via config commands."},
    8080:  {"name": "HTTP-Alt",     "risk": "MEDIUM",   "desc": "Alternate HTTP port. Often used for proxies, dev servers, Tomcat admin interfaces."},
    8443:  {"name": "HTTPS-Alt",    "risk": "MEDIUM",   "desc": "Alternate HTTPS port. Common for admin panels and dev servers."},
    9200:  {"name": "Elasticsearch","risk": "CRITICAL",  "desc": "Elasticsearch — often exposed WITHOUT authentication. Full data access, remote code execution risk."},
    27017: {"name": "MongoDB",      "risk": "CRITICAL",  "desc": "MongoDB — historically exposed WITHOUT auth. Complete data access. Ransomware target."},
}

SENSITIVE_SUB_PATTERNS = [
    "dev", "staging", "test", "internal", "admin", "api",
    "vpn", "db", "sql", "backup", "old", "beta", "uat",
    "mail", "ftp", "cpanel", "webmail", "git", "jenkins"
]
SENSITIVE_URL_PATTERNS = [
    "admin", "login", "wp-admin", "phpmyadmin", ".git", ".env",
    "config", "backup", "db", "api", "swagger", "debug", "upload",
    "phpinfo", "server-status", ".htaccess", "passwd", "shadow",
    "console", "actuator", "metrics", "health", "graphql"
]
HIGH_RISK_PORTS     = [21, 23, 445, 3389, 5900, 6379, 27017, 5432, 1433, 3306]
DANGEROUS_SERVICES  = ["ftp","telnet","smtp","rpc","rpcbind","smb","netbios",
                        "ms-sql","mysql","postgres","rdp","vnc","redis","mongodb"]
OUTDATED_TECH = [
    r"WordPress [34]\.", r"PHP/[567]\.[01]\.", r"Apache/2\.[0234]\.",
    r"nginx/1\.[0-9]\.", r"jQuery[/ ]1\.[0-9]", r"Joomla [12]\.",
    r"Drupal [67]\.",    r"Bootstrap [23]\."
]
VULN_PARAM_PATTERNS = {
    "XSS":  r"[?&](q|query|search|s|input|data|value|text|msg|message|comment|name|redirect|src|href)=",
    "LFI":  r"[?&](file|page|path|dir|document|folder|inc|include|load|template|layout|module|config)=",
    "SSRF": r"[?&](url=|uri=|path=|dest=|target=|host=|endpoint=|proxy=|callback=|api=)",
    "REDIR":r"[?&](redirect=|redirecturl=|redirecturi=|returnurl=|returnto=|nexturl=|forwardto=|destination=)",
    "SQLi": r"[?&](id=|uid=|user_id=|item_id=|product=|order=|cat=|category=|pid=)",
    "CMD":  r"[?&](cmd=|exec=|command=|run=|shell=|ping=|system=|process=)",
}
JUICY_URL_PATTERNS = ["password","token","api_key","secret","admin",
                       "debug","backup",".env","config","database"]
WORDLISTS = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-small-words.txt",
]
HACKER_QUOTES = [
    '"The cobra strikes once. Strike where it hurts." — VENOM',
    '"The quieter you become, the more you are able to hear." — Kali Linux',
    '"Offense informs defense. Hack to protect." — Unknown',
    '"Know your enemy, know yourself; in a hundred battles, you will never be in peril." — Sun Tzu',
    '"Every system has a vulnerability. Find it before someone else does." — Unknown',
    '"Security is always excessive until it is not enough." — Robbie Sinclair',
    '"The snake does not announce its presence. Neither should a great pentester." — kavi',
    '"In the digital jungle, the silent hunter wins." — VENOM',
    '"There are only two types of networks: compromised and undetected." — Unknown',
    '"Hackers are breaking systems for profit. Before, it was intellectual curiosity." — Kevin Mitnick',
]

TOOLS = {
    "whois":       "Domain registration recon",
    "dig":         "DNS record enumeration",
    "nslookup":    "Name server lookups",
    "host":        "Quick DNS host resolution",
    "ping":        "Host availability & latency",
    "traceroute":  "Network path & hop analysis",
    "subfinder":   "Passive subdomain discovery",
    "assetfinder": "Asset subdomain discovery",
    "amass":       "OSINT subdomain & infra mapping",
    "httpx":       "Live host probing & tech detect",
    "nmap":        "Port, service & OS scanning",
    "whatweb":     "Web technology fingerprinting",
    "katana":      "JS-aware web crawler",
    "gobuster":    "Directory & DNS enumeration",
    "ffuf":        "Fast web fuzzing",
    "dirsearch":   "Web content discovery",
    "curl":        "HTTP request & header inspection",
    "openssl":     "SSL/TLS certificate analysis",
    "waybackurls": "Wayback archived URL discovery",
    "gau":         "GetAllURLs from OSINT sources",
    "nuclei":      "CVE & template-based vuln scanner",
    "nikto":       "Web server vulnerability audit",
    "sqlmap":      "SQL injection detection & exploit",
    "dalfox":      "XSS testing & verification",
    "arjun":       "HTTP parameter discovery",
    "wpscan":      "WordPress security scanner",
    "dnsenum":     "DNS enumeration & zone mapping",
    "testssl.sh":  "Deep TLS/cipher analysis",
}

# ══════════════════════════════════════════════════════════════════════════════
#  DATA CLASSES
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class Finding:
    severity: str
    module: str
    title: str
    detail: str = ""
    port: Optional[int] = None
    service: Optional[str] = None

@dataclass
class ModuleResult:
    name: str
    critical: int = 0
    high: int     = 0
    medium: int   = 0
    low: int      = 0
    info: int     = 0
    elapsed: float= 0.0
    notes: str    = ""
    command: str  = ""
    findings: List[Finding] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.info

    @property
    def severity(self) -> str:
        if self.critical > 0: return "CRITICAL"
        if self.high > 0:     return "HIGH"
        if self.medium > 0:   return "MEDIUM"
        if self.low > 0:      return "LOW"
        if self.info > 0:     return "INFO"
        return "CLEAN"

    def add(self, sev: str, title: str, detail: str = "",
            port: int = None, service: str = None) -> None:
        s = sev.upper()
        if s == "CRITICAL":   self.critical += 1
        elif s == "HIGH":     self.high += 1
        elif s == "MEDIUM":   self.medium += 1
        elif s == "LOW":      self.low += 1
        else:                 self.info += 1
        self.findings.append(Finding(s, self.name, title, detail, port, service))

@dataclass
class ScanState:
    target:     str
    outdir:     Path
    timestamp:  str
    operator:   str
    start_time: float
    step:       int = 0
    sub_count:  int = 0
    live_count: int = 0
    open_ports: int = 0
    url_count:  int = 0
    hist_count: int = 0
    total_crit: int = 0
    total_high: int = 0
    total_med:  int = 0
    total_low:  int = 0
    total_info: int = 0
    highlights: List[str]        = field(default_factory=list)
    errors:     List[str]        = field(default_factory=list)
    skipped:    List[str]        = field(default_factory=list)
    modules:    Dict[str, ModuleResult] = field(default_factory=dict)
    all_findings: List[Finding]  = field(default_factory=list)
    open_port_details: List[Dict] = field(default_factory=list)

    def f(self, name: str) -> Path:
        return self.outdir / name

    def read(self, name: str) -> str:
        p = self.outdir / name
        try:
            return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
        except Exception:
            return ""

    def count_lines(self, name: str) -> int:
        p = self.outdir / name
        try:
            return sum(1 for _ in p.open(encoding="utf-8", errors="replace")) if p.exists() else 0
        except Exception:
            return 0

# ══════════════════════════════════════════════════════════════════════════════
#  UTILITIES
# ══════════════════════════════════════════════════════════════════════════════
def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None

def run_cmd(label: str, cmd: List[str], outfile: Optional[Path] = None,
            timeout: int = DEFAULT_TIMEOUT * 10,
            stdin_data: Optional[str] = None) -> Tuple[bool, str]:
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, input=stdin_data
        )
        out = result.stdout or ""
        if outfile and out:
            outfile.write_text(out, encoding="utf-8", errors="replace")
        return True, out
    except subprocess.TimeoutExpired:
        return False, f"[TIMEOUT after {timeout}s]"
    except FileNotFoundError:
        return False, f"[NOT FOUND: {cmd[0]}]"
    except Exception as e:
        return False, str(e)

def require_tool(ctx: ScanState, name: str) -> bool:
    if not tool_exists(name):
        if name not in ctx.skipped:
            ctx.skipped.append(name)
        return False
    return True

def grep_count(text: str, pattern: str) -> int:
    return len(re.findall(pattern, text, re.IGNORECASE))

def grep_lines(text: str, pattern: str) -> List[str]:
    return [l for l in text.splitlines() if re.search(pattern, l, re.IGNORECASE)]

def get_risk_tier(crit, high, med, low, info) -> str:
    total = crit + high + med + low + info
    if crit > 0 or total > 20: return "CRITICAL"
    if high > 0 or total > 10: return "HIGH"
    if med  > 0 or total > 3:  return "MEDIUM"
    return "LOW"

def safe_filename(url: str) -> str:
    return re.sub(r'[^\w]', '_', re.sub(r'https?://', '', url))[:60]

# ══════════════════════════════════════════════════════════════════════════════
#  TERMINAL UI
# ══════════════════════════════════════════════════════════════════════════════
VENOM_ASCII = r"""
  ██╗   ██╗███████╗███╗   ██╗  ██████╗ ███╗   ███╗
  ██║   ██║██╔════╝████╗  ██║ ██╔═══██╗████╗ ████║
  ██║   ██║█████╗  ██╔██╗ ██║ ██║   ██║██╔████╔██║
  ╚██╗ ██╔╝██╔══╝  ██║╚██╗██║ ██║   ██║██║╚██╔╝██║
   ╚████╔╝ ███████╗██║ ╚████║ ╚██████╔╝██║ ╚═╝ ██║
    ╚═══╝  ╚══════╝╚═╝  ╚═══╝  ╚═════╝ ╚═╝     ╚═╝
  ════════════════════════════════════════════════════
  ░▒▓█  ELITE PENTESTING AUTOMATION FRAMEWORK  █▓▒░"""

VENOM_SNAKE = r"""



                   @@           #########    ###   ###
                 @@    %%  ##########  ########@##########
               @@@  %#% %%%%%%%####  #####%##@@@####@
              @@  %%%% %%%%%%%%#### ####%###@  @###%%#-:%+
            @@@ @@%%%%%%%%%%%%%%%% #######%@  @%##@@@@@%%%=*+
            @@ @@@%%%%%%%%%%%%%######%###@    @######%% @@%%%-*
           @@@@@@@%%%%%%%%%@ #####%####%@    @####%@@@%%% @@@%%%+
           @@@@@ @@%%%%%%@@%####@####%@     @@%%%@%%%%% @@%% @@%%%
         @@@@@@@@ @@%%%@@@##%@%@%%@%@      @@%%%%%%%%%%%%%%    @@%%
        @@@@@@@@@@ @%%@ @#@.-%%%@%@        @%%%%%%%%@@@@@%%%%%  @@%%
        @@@@@@@@@@@@@%@@#% @%%%%@@        @%%@@%%%@@     @@@%%%%%@@%%
        @@@@@@@@ @@@@@@@@.@+@%%@         @@%%%%%@@           @@%%%@@%%
        @@ @@@@@@%@@@@@@ @@%%@@         @@%%@@%%@              @@%%@@%
        @@@  @@@@-@@@@@%%@%@@        @@@%%@* @%%@                @@%@%%
         @@   @@@*@@@@@@@@@@      @@%%%%@: #%@@@@                  @%@@
         @@@    @@@@@@@@@      @@@@@@   @@%%@.@@@                   @%@
           @@@@@@ @@@@@ @@@@@@@@@@@   @@@@@@.@@                     @@@
            @@@%@@@@@@@@@@.@@@@@@@     @@@@.@@                       @@
            @@@@.@@@@@@@@#@@@@@@@    @@@@@@@@@                       @@
            @@@@@*@@@@@@@@@@@@@@@  @@@@@@@@@@@                       @@
            @@@@@@@@@@@@@@@@@@@    @@@@@  @@@                        @@
               @@@@@@@@@@@@@@@@  @ @@@@@ @@@                        @@
               @@@@@@@@@@@@@ @@  @@@@@@@@@                          @@
                 @ @@@@@ @@@ @@@@@@@@ @ @@                         @@
                 @ @@ @@  @   @@@@@@   @@                         @@
                     @     @@@@@@@@   @                          @@
                   @@@@@  @@@@@@@@@                            @@
                    @@@@@@@@@@@@@@                           @
                     @@@@@@@@@@@@@
                       @@@@@@@@
"""

def print_banner() -> None:
    os.system("clear" if os.name == "posix" else "cls")
    console.print(f"[bold green]{VENOM_ASCII}[/]")
    console.print(f"[bold green]{VENOM_SNAKE}[/]")
    console.print("")
    console.print("   [bold white]Vulnerability Enumeration & Network Operations Monitor[/]")
    console.print("   [dim]Developed by Kavi  ·  Authorized use only[/]")
    console.print(f"   [bold magenta]{'═' * 76}[/]")
    console.print("")

def print_quote() -> None:
    console.print(f"   [dim italic]{random.choice(HACKER_QUOTES)}[/]")
    console.print("")

def print_preflight() -> None:
    console.print("   [bold white]🔧  PRE-FLIGHT TOOL CHECK[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    t = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", expand=False,
              min_width=60, pad_edge=True)
    t.add_column("TOOL",    width=16, no_wrap=True)
    t.add_column("STATUS",  width=12, no_wrap=True)
    t.add_column("PURPOSE", style="dim", width=46, no_wrap=False)
    ok = miss = 0
    missing_tools = []
    for tool, purpose in TOOLS.items():
        if tool in ("subfinder","httpx","nuclei","katana","dalfox","waybackurls","gau","assetfinder","amass"):
            install_cmd = f"go install github.com/projectdiscovery/{tool}/...@latest"
        elif tool == "wpscan":
            install_cmd = "gem install wpscan"
        elif tool == "testssl.sh":
            install_cmd = "git clone https://github.com/drwetter/testssl.sh"
        else:
            install_cmd = f"sudo apt install {tool}"
        if tool_exists(tool):
            t.add_row(f"[bold green]{tool}[/]", "[bold green]READY ✔[/]", purpose)
            ok += 1
        else:
            t.add_row(f"[dim]{tool}[/]", "[yellow]MISSING[/]", purpose)
            miss += 1
            missing_tools.append((tool, install_cmd))
    console.print(t)
    console.print(f"   [bold green]{ok} tools ready[/]   [yellow]{miss} missing[/]")
    console.print("")

    if missing_tools:
        console.print(f"   [bold yellow]⚠  {miss} tool(s) are missing and will be skipped during scan.[/]")
        console.print("")
        console.print(f"   [bold cyan]→  Install missing tools now before scanning?[/]")
        console.print(f"   [dim]   [I] Install now    [S] Skip and continue    [L] Show install commands[/]")
        console.print("")
        try:
            choice = input("   Select [I/S/L]: ").strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "S"

        if choice == "I":
            console.print(f"\n   [bold green]Installing missing tools...[/]")
            for tool, install_cmd in missing_tools:
                console.print(f"   [bold cyan]→[/]  Installing [bold white]{tool}[/] ...")
                console.print(f"   [dim]   $ {install_cmd}[/]")
                try:
                    parts = install_cmd.split()
                    result = subprocess.run(parts, capture_output=True, text=True, timeout=120)
                    if result.returncode == 0:
                        console.print(f"   [bold green][✔][/]  {tool} installed successfully")
                    else:
                        console.print(f"   [bold red][✘][/]  {tool} install failed — skipping")
                except Exception as e:
                    console.print(f"   [bold red][✘][/]  {tool} install error: {e} — skipping")
            console.print(f"\n   [bold green]Tool installation complete. Continuing scan...[/]\n")
        elif choice == "L":
            console.print(f"\n   [bold yellow]  Install commands for missing tools:[/]")
            for tool, install_cmd in missing_tools:
                console.print(f"   [dim]   {tool}:[/]  [cyan]{install_cmd}[/]")
            console.print(f"\n   [bold cyan]  Continuing scan with available tools...[/]\n")
        else:
            console.print(f"\n   [bold cyan]  Continuing with available tools...[/]\n")

def step_header(ctx: ScanState, title: str, icon: str = "◈") -> None:
    ctx.step += 1
    pct    = int(ctx.step * 100 / TOTAL_STEPS)
    filled = int(pct * 36 / 100)
    bar    = "█" * filled + "░" * (36 - filled)
    console.print(f"\n   [bold magenta]╔══════════════════════════════════════════════════════════════════════════╗[/]")
    console.print(f"   [bold magenta]║[/]  {icon}  [bold white]{title:<54}[/]  [dim]{ctx.step:02d}/{TOTAL_STEPS:02d}[/]  [bold magenta]║[/]")
    console.print(f"   [bold magenta]║[/]  [bold green][{bar}][/]  [bold white]{pct:3d}%[/]           [bold magenta]║[/]")
    console.print(f"   [bold magenta]╚══════════════════════════════════════════════════════════════════════════╝[/]\n")

def print_module_result(res: ModuleResult) -> None:
    sev_cols  = {"CRITICAL":"bold red","HIGH":"bold yellow","MEDIUM":"bold cyan",
                 "LOW":"bold blue","INFO":"dim","CLEAN":"bold green"}
    sev_icons = {"CRITICAL":"☠","HIGH":"⚠","MEDIUM":"●","LOW":"·","INFO":"ℹ","CLEAN":"✔"}
    col  = sev_cols.get(res.severity, "white")
    icon = sev_icons.get(res.severity, "?")
    parts = []
    if res.critical: parts.append(f"[bold red]☠{res.critical}C[/]")
    if res.high:     parts.append(f"[bold yellow]⚠{res.high}H[/]")
    if res.medium:   parts.append(f"[bold cyan]●{res.medium}M[/]")
    if res.low:      parts.append(f"[bold blue]·{res.low}L[/]")
    if res.info:     parts.append(f"[dim]ℹ{res.info}I[/]")
    if not parts:    parts = ["[dim]─[/]"]
    bar_str = "  ".join(parts)
    console.print(f"\n   [bold magenta]┌─────────────────────────────────────────────────────────────────────────┐[/]")
    console.print(f"   [bold magenta]│[/]  [bold cyan]🎯 {res.name:<16} SCAN RESULT[/]")
    console.print(f"   [bold magenta]├───────────────────┬──────────────────┬──────────────────────────────────┤[/]")
    console.print(f"   [bold magenta]│[/]  [{col}]{icon} {res.severity:<14}[/]  [bold magenta]│[/]  Total: [bold white]{res.total:<5}[/]  [bold magenta]│[/]  Elapsed: [dim]{res.elapsed:.1f}s[/]")
    console.print(f"   [bold magenta]│[/]  Findings: {bar_str}")
    if res.notes:
        console.print(f"   [bold magenta]├─────────────────────────────────────────────────────────────────────────┤[/]")
        console.print(f"   [bold magenta]│[/]  [dim]↳ {res.notes[:73]}[/]")
    console.print(f"   [bold magenta]└─────────────────────────────────────────────────────────────────────────┘[/]\n")

def _log_ok(msg):   console.print(f"   [bold green][✔][/]  [green]{msg}[/]")
def _log_err(msg):  console.print(f"   [bold red][✘][/]  [red]{msg}[/]")
def _log_warn(msg): console.print(f"   [yellow][⚠][/]  [yellow]{msg}[/]")
def _log_info(msg): console.print(f"   [bold cyan][→][/]  [white]{msg}[/]")
def _log_dim(msg):  console.print(f"       [dim]{msg}[/]")
def _log_find(msg): console.print(f"   [bold magenta][⚡][/]  [magenta]{msg}[/]")
def _log_vuln(msg): console.print(f"   [bold red][☠][/]  [bold red]{msg}[/]")
def _log_venom(msg):console.print(f"   [bold magenta][🐍][/] [bold magenta]{msg}[/]")

def _alert(ctx: ScanState, sev: str, msg: str) -> None:
    sev = sev.upper()
    labels = {"CRITICAL": ("[bold white on red]  ☠  CRITICAL  [/]", f"[bold red]{msg}[/]"),
              "HIGH":     ("[bold black on yellow]  ⚠  HIGH     [/]", f"[bold yellow]{msg}[/]"),
              "MEDIUM":   ("[bold black on cyan]  ●  MEDIUM   [/]",   f"[bold cyan]{msg}[/]"),
              "LOW":      ("[bold white on blue]  ·  LOW      [/]",   f"[blue]{msg}[/]")}
    lbl, txt = labels.get(sev, ("", msg))
    console.print(f"   {lbl}  {txt}")
    ctx.highlights.append(f"{sev}: {msg}")

def _finalise(ctx: ScanState, res: ModuleResult) -> None:
    ctx.modules[res.name] = res
    ctx.all_findings.extend(res.findings)
    ctx.total_crit += res.critical
    ctx.total_high += res.high
    ctx.total_med  += res.medium
    ctx.total_low  += res.low
    ctx.total_info += res.info
    print_module_result(res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 01 — PING & TRACEROUTE
# ══════════════════════════════════════════════════════════════════════════════
def mod_ping_traceroute(ctx: ScanState) -> None:
    step_header(ctx, "Ping & Traceroute", "📡")
    res = ModuleResult("Ping/Trace", command="ping / traceroute")
    t0  = time.time()

    _log_info(f"Pinging {ctx.target} ...")
    ok, out = run_cmd("ping", ["ping", "-c", "4", ctx.target],
                      ctx.f("ping.txt"), timeout=20)
    if ok and "bytes from" in out:
        lines = [l for l in out.splitlines() if "time=" in l]
        _log_ok(f"Host is UP — {len(lines)}/4 packets received")
        match = re.search(r"rtt.*=\s*([\d.]+)/([\d.]+)/([\d.]+)", out)
        if match:
            _log_dim(f"Latency avg: {match.group(2)} ms")
            lat = float(match.group(2))
            if lat < 20:
                res.add("INFO", "Host UP — low latency", f"{lat:.1f}ms avg")
            elif lat < 100:
                res.add("INFO", "Host UP — medium latency", f"{lat:.1f}ms avg")
            else:
                res.add("LOW",  "High network latency detected", f"{lat:.1f}ms avg")
    else:
        _log_warn("Host appears DOWN or ICMP is blocked")
        res.add("INFO", "Host may be down or ICMP blocked", "No ping response")

    if tool_exists("traceroute"):
        _log_info("Running traceroute ...")
        run_cmd("traceroute", ["traceroute", "-m", "15", ctx.target],
                ctx.f("traceroute.txt"), timeout=60)
        tr = ctx.read("traceroute.txt")
        hops = [l for l in tr.splitlines() if re.match(r"^\s*\d+", l)]
        _log_ok(f"Traceroute complete — {len(hops)} hops")
        if len(hops) > 20:
            res.add("LOW", "Deep network path", f"{len(hops)} hops to target")

    res.elapsed = time.time() - t0
    res.notes   = "Host availability, latency, and network path analyzed."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 02 — WHOIS
# ══════════════════════════════════════════════════════════════════════════════
def mod_whois(ctx: ScanState) -> None:
    step_header(ctx, "WHOIS Domain Reconnaissance", "🌐")
    res = ModuleResult("WHOIS", command="whois")
    t0  = time.time()

    if not require_tool(ctx, "whois"):
        res.elapsed = time.time() - t0
        res.notes = "whois not found — WHOIS recon skipped"
        _finalise(ctx, res)
        return

    _log_info("Running WHOIS lookup ...")
    ok, out = run_cmd("whois", ["whois", ctx.target], ctx.f("whois.txt"), timeout=30)
    if not ok or not out.strip():
        _log_warn("WHOIS lookup returned no data")
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_ok("WHOIS lookup complete")

    registrar = next((l for l in out.splitlines() if re.search(r"Registrar:", l, re.I)), "")
    if registrar: _log_dim(f"Registrar: {registrar.split(':',1)[-1].strip()[:60]}")

    exp = next((l for l in out.splitlines() if re.search(r"Expiry|Expiration|Registry Expiry", l, re.I)), "")
    if exp:
        _log_dim(f"Expiry: {exp.split(':',1)[-1].strip()[:60]}")
        try:
            from datetime import timedelta
            date_str = exp.split(":", 1)[-1].strip()[:20].strip()
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%d-%b-%Y"):
                try:
                    exp_date = datetime.strptime(date_str[:len(fmt)], fmt)
                    days_left = (exp_date - datetime.now()).days
                    if days_left < 30:
                        _alert(ctx, "HIGH", f"Domain expires in {days_left} days!")
                        res.add("HIGH", f"Domain expiring soon: {days_left} days", exp)
                    break
                except ValueError:
                    continue
        except Exception:
            pass

    emails = list(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", out)))
    if emails:
        _log_find(f"Contact emails found: {', '.join(emails[:3])}")
        res.add("INFO", f"WHOIS contact emails exposed: {', '.join(emails[:3])}", "Intel gathered")

    privacycheck = re.search(r"privacy|redacted|protected", out, re.I)
    if not privacycheck:
        res.add("LOW", "WHOIS data publicly exposed (no privacy guard)", "Registrant info may be visible")
    else:
        _log_ok("WHOIS privacy guard active")

    res.elapsed = time.time() - t0
    res.notes   = "Domain registration, expiry, registrar, and contact details analyzed."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 03 — DNS ENUMERATION
# ══════════════════════════════════════════════════════════════════════════════
def mod_dns(ctx: ScanState) -> None:
    step_header(ctx, "DNS Enumeration & Zone Analysis", "🔍")
    res = ModuleResult("DNS", command="dig / nslookup / host / dnsenum")
    t0  = time.time()

    dns_out = ctx.f("dns_records.txt")
    results = []

    # Write domain header first
    results.append(f"=== TARGET DOMAIN ===\n{ctx.target}")

    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]:
        ok, out = run_cmd(f"dig-{rtype}", ["dig", "+short", ctx.target, rtype], timeout=15)
        if ok and out.strip():
            # For A records extract clean IPs/names line by line
            clean_lines = [l.strip() for l in out.strip().splitlines() if l.strip()]
            results.append(f"=== {rtype} ===\n" + "\n".join(clean_lines))
            _log_ok(f"{rtype} records: {out.strip()[:60]}")

    # Zone transfer attempt
    ns_out = ""
    ok, ns_out = run_cmd("dig-NS", ["dig", "+short", ctx.target, "NS"], timeout=15)
    if ok and ns_out.strip():
        for ns in ns_out.strip().splitlines():
            ns = ns.strip().rstrip(".")
            if not ns:
                continue
            ok2, axfr_out = run_cmd("axfr", ["dig", "AXFR", ctx.target, f"@{ns}"], timeout=20)
            if ok2 and "Transfer failed" not in axfr_out and len(axfr_out) > 200:
                _alert(ctx, "CRITICAL", f"DNS ZONE TRANSFER allowed on {ns}!")
                res.add("CRITICAL", f"Zone transfer allowed on {ns}",
                        "Full zone data leaked — reveals ALL DNS records")

    if results:
        dns_out.write_text("\n\n".join(results), encoding="utf-8")

    # SPF check
    ok, spf = run_cmd("spf", ["dig", "+short", ctx.target, "TXT"], timeout=15)
    spf_recs = [l for l in (spf or "").splitlines() if "spf" in l.lower()]
    if not spf_recs:
        _alert(ctx, "HIGH", "No SPF record found — email spoofing risk!")
        res.add("HIGH", "Missing SPF record", "Email spoofing and phishing vector enabled")
    else:
        _log_ok(f"SPF present: {spf_recs[0][:60]}")
        res.add("INFO", "SPF record present", spf_recs[0][:80])

    # DMARC check
    ok, dmarc = run_cmd("dmarc", ["dig", "+short", f"_dmarc.{ctx.target}", "TXT"], timeout=15)
    if not (dmarc or "").strip():
        _alert(ctx, "HIGH", "No DMARC record found — phishing risk elevated!")
        res.add("HIGH", "Missing DMARC record", "No email authentication enforcement policy")
    else:
        _log_ok("DMARC present")

    # DKIM check
    ok, dkim = run_cmd("dkim", ["dig", "+short", f"default._domainkey.{ctx.target}", "TXT"], timeout=15)
    if not (dkim or "").strip():
        _log_warn("No DKIM (default selector) found — email integrity risk")
        res.add("LOW", "Missing DKIM record", "Email integrity cannot be verified")
    else:
        _log_ok("DKIM present")

    if require_tool(ctx, "dnsenum"):
        _log_info("Running DNSenum deep DNS mapping ...")
        ok, de_out = run_cmd("dnsenum",
                             ["dnsenum", "--noreverse", "--nocolor", ctx.target],
                             ctx.f("dnsenum.txt"), timeout=120)
        subs = grep_count(ctx.read("dnsenum.txt"), r"has address")
        _log_ok(f"DNSenum found {subs} DNS-resolved hosts")
        if subs > 0:
            res.add("INFO", f"DNSenum resolved {subs} hosts", "Deep DNS enumeration complete")

    res.elapsed = time.time() - t0
    res.notes   = "A/MX/TXT/NS records, AXFR zone transfer, SPF/DMARC/DKIM policies checked."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 04 — SUBDOMAIN ENUMERATION
# ══════════════════════════════════════════════════════════════════════════════
def mod_subdomains(ctx: ScanState) -> None:
    step_header(ctx, "Subdomain Enumeration", "🗺️")
    res = ModuleResult("Subdomains", command="subfinder / assetfinder / amass")
    t0  = time.time()

    sub_files = []
    for tool in ["subfinder", "assetfinder", "amass"]:
        if not require_tool(ctx, tool):
            continue
        outf = ctx.f(f"{tool}.txt")
        if tool == "subfinder":
            _log_info("Running Subfinder ...")
            run_cmd("subfinder", ["subfinder", "-d", ctx.target, "-all", "-silent", "-o", str(outf)], timeout=120)
        elif tool == "assetfinder":
            _log_info("Running Assetfinder ...")
            ok, out = run_cmd("assetfinder", ["assetfinder", "--subs-only", ctx.target], timeout=60)
            if ok and out: outf.write_text(out, encoding="utf-8")
        elif tool == "amass":
            _log_info("Running Amass (passive) ...")
            run_cmd("amass", ["amass", "enum", "-passive", "-d", ctx.target, "-o", str(outf)], timeout=180)
        cnt = sum(1 for l in outf.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()) if outf.exists() else 0
        _log_ok(f"{tool}: {cnt} subdomains")
        if outf.exists():
            sub_files.append(outf)

    if sub_files:
        all_subs = set()
        for f in sub_files:
            all_subs.update(l.strip() for l in f.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip())

        # Resolve each subdomain to IP via nslookup and write annotated output
        _log_info("Resolving subdomains to IP addresses ...")
        resolved_lines = []
        for sub in sorted(all_subs):
            try:
                ip = socket.gethostbyname(sub)
                resolved_lines.append(f"{sub:<50}  {ip}")
            except Exception:
                resolved_lines.append(f"{sub:<50}  (unresolved)")
        ctx.f("subdomains.txt").write_text("\n".join(resolved_lines), encoding="utf-8")
        ctx.sub_count = len(all_subs)
        _log_venom(f"{ctx.sub_count} unique subdomains found and resolved")

        for pattern in SENSITIVE_SUB_PATTERNS:
            matches = [s for s in all_subs if pattern in s.lower()]
            if matches:
                _log_find(f"Sensitive subdomain pattern '{pattern}': {len(matches)} found")
                res.add("HIGH", f"Sensitive subdomain pattern '{pattern}' detected",
                        f"{len(matches)} subdomains: {', '.join(matches[:3])}")
    else:
        ctx.f("subdomains.txt").write_text("", encoding="utf-8")

    res.elapsed = time.time() - t0
    res.notes   = f"{ctx.sub_count} unique subdomains mapped. Sensitive/internal patterns flagged."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 05 — LIVE HOST PROBING (httpx)
# ══════════════════════════════════════════════════════════════════════════════
def mod_live_hosts(ctx: ScanState) -> None:
    step_header(ctx, "Live Host Probing", "💓")
    res = ModuleResult("LiveHosts", command="httpx")
    t0  = time.time()

    all_hosts = set()
    subs_text = ctx.read("subdomains.txt")
    for line in subs_text.splitlines():
        if line.strip():
            # subdomains.txt may contain "subdomain  IP" — take the first token
            host = line.split()[0]
            if host:
                all_hosts.add(host)
    all_hosts.add(ctx.target)
    ctx.f("all_hosts.txt").write_text("\n".join(sorted(all_hosts)), encoding="utf-8")

    if require_tool(ctx, "httpx"):
        _log_info("Probing live hosts with httpx ...")
        run_cmd("httpx", ["httpx", "-l", str(ctx.f("all_hosts.txt")),
                          "-title", "-tech-detect", "-status-code",
                          "-follow-redirects", "-silent",
                          "-o", str(ctx.f("live_raw.txt"))], timeout=120)
        ctx.live_count = ctx.count_lines("live_raw.txt")
        _log_ok(f"{ctx.live_count} live hosts confirmed")

        live_raw = ctx.read("live_raw.txt")
        fivex = grep_count(live_raw, r"\[5[0-9][0-9]\]")
        if fivex > 0:
            _log_warn(f"{fivex} hosts returning 5xx server errors")
            res.add("HIGH", f"{fivex} hosts with 5xx errors", "Potential misconfiguration or instability")

        # Extract only the URL (first token) from each httpx line
        lines_live = []
        for l in live_raw.splitlines():
            if l.strip():
                token = l.split()[0]
                if token.startswith("http"):
                    lines_live.append(token)
        # Always include the base target URL
        base_url = f"https://{ctx.target}"
        if base_url not in lines_live:
            lines_live.insert(0, base_url)
        ctx.f("live.txt").write_text("\n".join(lines_live), encoding="utf-8")
        if not lines_live:
            ctx.f("live.txt").write_text(base_url, encoding="utf-8")
            ctx.live_count = 1
    else:
        fallback = [f"https://{h}" for h in all_hosts]
        ctx.f("live.txt").write_text("\n".join(fallback), encoding="utf-8")
        ctx.live_count = len(fallback)
        _log_warn(f"httpx unavailable — using raw host list ({ctx.live_count} entries)")

    res.elapsed = time.time() - t0
    res.notes   = f"{ctx.live_count} live hosts probed. Titles, status codes, and tech detected."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 06 — PORT & SERVICE SCAN (nmap)
# ══════════════════════════════════════════════════════════════════════════════
def mod_nmap(ctx: ScanState) -> None:
    step_header(ctx, "Port & Service Enumeration (Nmap)", "🔭")
    res = ModuleResult("Nmap", command="nmap -sV -sC -A --top-ports 1000")
    t0  = time.time()

    if not require_tool(ctx, "nmap"):
        res.notes = "nmap not installed — port scan skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_info("Running Nmap (top 1000 ports, version + OS detection) ...")
    nmap_base = str(ctx.f("nmap"))
    is_root   = (os.geteuid() == 0) if hasattr(os, "geteuid") else False

    cmd = ["nmap", "-sV", "-sC", "-A", "--top-ports", "1000", "-T4",
           "--open", "-oA", nmap_base, ctx.target]
    if is_root:
        cmd.insert(1, "-O")

    run_cmd("nmap", cmd, timeout=NMAP_TIMEOUT)

    nmap_txt = ctx.read("nmap.nmap")
    if not nmap_txt:
        _log_warn("Nmap produced no output")
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    # Parse open ports
    open_lines = [l for l in nmap_txt.splitlines() if re.search(r"\d+/tcp.*open", l)]
    ctx.open_ports = len(open_lines)
    _log_ok(f"{ctx.open_ports} open ports discovered")

    for line in open_lines:
        port_match = re.match(r"\s*(\d+)/tcp", line)
        if not port_match:
            continue
        port = int(port_match.group(1))
        svc  = line.strip()
        port_info = PORT_DETAILS.get(port)

        if port_info:
            risk = port_info["risk"]
            desc = port_info["desc"]
            name = port_info["name"]
            ctx.open_port_details.append({
                "port": port, "name": name, "risk": risk,
                "desc": desc, "raw": svc
            })
            _alert(ctx, risk, f"Port {port} ({name}) OPEN — {desc[:70]}")
            res.add(risk, f"Port {port}/tcp open: {name}", desc, port=port, service=name)
        else:
            # Generic port detection
            svc_name = re.search(r"\d+/tcp\s+open\s+(\S+)", line)
            svc_name = svc_name.group(1) if svc_name else "unknown"
            ctx.open_port_details.append({
                "port": port, "name": svc_name, "risk": "INFO",
                "desc": f"Service: {svc}", "raw": svc
            })
            res.add("INFO", f"Port {port}/tcp open: {svc_name}", svc)

    # Dangerous services
    for svc in DANGEROUS_SERVICES:
        if re.search(svc, nmap_txt, re.IGNORECASE):
            _alert(ctx, "HIGH", f"Exposed service: {svc.upper()}")
            res.add("HIGH", f"Dangerous service exposed: {svc}", "Service accessible from network")

    # OS detection
    os_det = next((l for l in nmap_txt.splitlines() if "OS details:" in l), "")
    if os_det:
        _log_find(f"OS Detected: {os_det.strip()}")
        res.add("INFO", f"OS Fingerprint: {os_det.strip()}", "OS version information disclosed")

    res.elapsed = time.time() - t0
    res.notes   = f"Port scan complete. {ctx.open_ports} open ports. Services, OS, and high-risk exposures enumerated."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 07 — WEB TECHNOLOGY FINGERPRINTING
# ══════════════════════════════════════════════════════════════════════════════
def mod_fingerprint(ctx: ScanState) -> None:
    step_header(ctx, "Web Technology Fingerprinting", "🔬")
    res = ModuleResult("Fingerprint", command="whatweb")
    t0  = time.time()

    if require_tool(ctx, "whatweb"):
        _log_info("WhatWeb scanning all live hosts ...")
        live = ctx.read("live.txt").splitlines()
        lines_out = []
        for url in live[:10]:
            if not url.strip(): continue
            ok, out = run_cmd("whatweb", ["whatweb", "--color=never", url.strip()], timeout=30)
            if ok and out: lines_out.append(out.strip())
        ctx.f("whatweb.txt").write_text("\n".join(lines_out), encoding="utf-8")
        _log_ok("WhatWeb fingerprinting complete")

        ww = ctx.read("whatweb.txt")
        for pat in OUTDATED_TECH:
            if re.search(pat, ww, re.IGNORECASE):
                clean_pat = re.sub(r'[\\.]', '', pat).rstrip("0-9")
                _alert(ctx, "HIGH", f"Potentially outdated technology detected: {clean_pat}")
                res.add("HIGH", f"Outdated technology: {clean_pat}", "Update required — known vulnerabilities exist")

        ver_leaks = re.findall(r"(PHP|Apache|nginx|IIS|Tomcat)/[0-9]+\.[0-9]+[^\s,\"]*", ww)
        for vl in list(set(ver_leaks))[:5]:
            _log_find(f"Version disclosure: {vl}")
            res.add("MEDIUM", f"Version disclosure: {vl}", "Exposed version info aids targeted exploitation")

    res.elapsed = time.time() - t0
    res.notes   = "Technology stack, CMS, frameworks, and library versions enumerated."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 08 — SSL/TLS ANALYSIS
# ══════════════════════════════════════════════════════════════════════════════
def mod_ssl(ctx: ScanState) -> None:
    step_header(ctx, "SSL/TLS Certificate Analysis", "🔒")
    res = ModuleResult("SSL/TLS", command="openssl s_client / testssl.sh")
    t0  = time.time()

    if require_tool(ctx, "openssl"):
        _log_info("Inspecting TLS certificates and cipher suites ...")
        live = ctx.read("live.txt").splitlines()
        for url in live[:5]:
            if not url.strip(): continue
            host = re.sub(r'https?://', '', url.strip()).split('/')[0].split(':')[0]
            if not host: continue

            ok, cert_raw = run_cmd("openssl",
                ["openssl", "s_client", "-connect", f"{host}:443",
                 "-servername", host], stdin_data="", timeout=15)
            if not ok or not cert_raw:
                continue

            ctx.f(f"ssl_{host}.txt").write_text(cert_raw, encoding="utf-8", errors="replace")

            # Expiry check
            ok2, enddate = run_cmd("openssl-enddate",
                ["openssl", "x509", "-noout", "-enddate"],
                stdin_data=cert_raw, timeout=10)
            if ok2 and "notAfter" in enddate:
                date_str = enddate.split("=", 1)[-1].strip()
                try:
                    exp = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
                    days = (exp - datetime.now()).days
                    if days < 0:
                        _alert(ctx, "CRITICAL", f"SSL certificate EXPIRED on {host}!")
                        res.add("CRITICAL", f"SSL certificate EXPIRED: {host}", f"Expired: {date_str}")
                    elif days < 14:
                        _alert(ctx, "CRITICAL", f"SSL expires in {days} days: {host}")
                        res.add("CRITICAL", f"SSL expiring in {days} days: {host}", date_str)
                    elif days < 30:
                        _alert(ctx, "HIGH", f"SSL expires in {days} days: {host}")
                        res.add("HIGH", f"SSL certificate expires soon: {host}", f"{days} days remaining")
                    else:
                        _log_ok(f"TLS valid — {days} days remaining ({host})")
                        res.add("INFO", f"SSL valid: {host}", f"{days} days remaining")
                except ValueError:
                    pass

            # Weak protocols
            if re.search(r"TLSv1\.0|TLSv1\.1|SSLv2|SSLv3", cert_raw, re.IGNORECASE):
                _alert(ctx, "HIGH", f"Weak TLS protocol detected: {host}")
                res.add("HIGH", f"Weak TLS protocol on {host}", "TLSv1.0/1.1/SSLv2/3 enabled — downgrade attack risk")

            # Self-signed check
            ok3, issuer  = run_cmd("openssl-issuer",  ["openssl","x509","-noout","-issuer"],  stdin_data=cert_raw, timeout=10)
            ok4, subject = run_cmd("openssl-subject", ["openssl","x509","-noout","-subject"], stdin_data=cert_raw, timeout=10)
            if ok3 and ok4 and issuer.strip() == subject.strip() and issuer.strip():
                _alert(ctx, "HIGH", f"Self-signed certificate on {host}")
                res.add("HIGH", f"Self-signed certificate: {host}", "Browser warnings, MitM risk, no CA validation")

    if require_tool(ctx, "testssl.sh"):
        _log_info("testssl.sh — deep cipher & vulnerability analysis ...")
        run_cmd("testssl", ["testssl.sh", "--quiet", "--color", "0", ctx.target],
                ctx.f("testssl.txt"), timeout=300)
        tssl = ctx.read("testssl.txt")
        for vuln, sev in [("heartbleed", "CRITICAL"), ("POODLE", "CRITICAL"), ("BEAST", "HIGH"), ("LUCKY13", "HIGH")]:
            if re.search(vuln, tssl, re.IGNORECASE) and "VULNERABLE" in tssl.upper():
                _alert(ctx, sev, f"{vuln} vulnerability confirmed by testssl.sh!")
                res.add(sev, f"{vuln} attack vulnerability confirmed", "Immediate patching required")

    res.elapsed = time.time() - t0
    res.notes   = "Certificate expiry, weak protocols, self-signed certs, known TLS CVEs analyzed."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 09 — HTTP HEADER SECURITY AUDIT
# ══════════════════════════════════════════════════════════════════════════════
def mod_headers(ctx: ScanState) -> None:
    step_header(ctx, "HTTP Header Security Audit", "📋")
    res = ModuleResult("HTTP Headers", command="curl -sI")
    t0  = time.time()

    if not require_tool(ctx, "curl"):
        res.notes = "curl not found — header audit skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_info("Fetching and auditing HTTP response headers ...")
    live = ctx.read("live.txt").splitlines()
    if not live:
        live = [f"https://{ctx.target}"]
    all_headers = []
    for url in live[:5]:
        if not url.strip(): continue
        ok, out = run_cmd("curl-headers",
                          ["curl", "-sI", "--max-time", "10", "--location", url.strip()],
                          timeout=20)
        if ok and out:
            all_headers.append(f"=== {url} ===\n{out}\n")

    # Always write headers.txt even if empty
    ctx.f("headers.txt").write_text("\n".join(all_headers) if all_headers else f"# No headers captured for {ctx.target}\n", encoding="utf-8")
    hdrs_combined = "\n".join(all_headers)

    security_headers = {
        "Content-Security-Policy":     "HIGH",
        "Strict-Transport-Security":   "HIGH",
        "X-Frame-Options":             "MEDIUM",
        "X-Content-Type-Options":      "MEDIUM",
        "Referrer-Policy":             "LOW",
        "Permissions-Policy":          "LOW",
        "X-XSS-Protection":            "LOW",
        "Cross-Origin-Opener-Policy":  "MEDIUM",
    }

    for hdr, risk in security_headers.items():
        if re.search(hdr, hdrs_combined, re.IGNORECASE):
            _log_ok(f"Present: {hdr}")
            res.add("INFO", f"Security header present: {hdr}", "Good security posture")
        else:
            detail = {
                "Content-Security-Policy":   "No CSP — XSS and injection attacks not mitigated",
                "Strict-Transport-Security": "No HSTS — HTTPS downgrade attacks possible",
                "X-Frame-Options":           "No X-Frame — clickjacking attack possible",
                "X-Content-Type-Options":    "No XCTO — MIME-type sniffing attacks possible",
            }.get(hdr, f"Missing {hdr}")
            if risk == "HIGH":
                _alert(ctx, "HIGH", f"Missing security header: {hdr}")
            elif risk == "MEDIUM":
                _log_warn(f"Missing: {hdr} — MEDIUM risk")
            else:
                _log_dim(f"Missing: {hdr} — LOW risk")
            res.add(risk, f"Missing HTTP security header: {hdr}", detail)

    for leak in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "X-Runtime"]:
        match = re.search(rf"^{leak}:\s*(.+)$", hdrs_combined, re.IGNORECASE | re.MULTILINE)
        if match:
            val = match.group(1).strip()
            _log_find(f"Version disclosure via {leak}: {val}")
            res.add("MEDIUM", f"Server information leaked via {leak}", f"Value: {val}")

    res.elapsed = time.time() - t0
    res.notes   = "Security headers audited. Missing headers and version disclosures flagged."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 10 — WEB CRAWLER (katana)
# ══════════════════════════════════════════════════════════════════════════════
def mod_crawler(ctx: ScanState) -> None:
    step_header(ctx, "Web Crawler — Katana", "🕷️")
    res = ModuleResult("Crawler", command="katana -jc -jsl -d 3")
    t0  = time.time()

    ctx.f("katana_urls.txt").write_text("", encoding="utf-8")
    if require_tool(ctx, "katana"):
        _log_info("Crawling (depth 3, JS parsing enabled) ...")
        # Use -u for single URL if live.txt might be empty/missing
        live_urls = [l.strip() for l in ctx.read("live.txt").splitlines() if l.strip()]
        if not live_urls:
            live_urls = [f"https://{ctx.target}"]
            ctx.f("live.txt").write_text(live_urls[0], encoding="utf-8")
        all_crawled = []
        for url in live_urls[:5]:
            ok, out = run_cmd("katana",
                    ["katana", "-u", url,
                     "-d", "3", "-jc", "-jsl", "-silent"],
                    timeout=300)
            if ok and out:
                all_crawled.extend([l.strip() for l in out.splitlines() if l.strip()])
        if all_crawled:
            ctx.f("katana_urls.txt").write_text("\n".join(sorted(set(all_crawled))), encoding="utf-8")
        ctx.url_count = ctx.count_lines("katana_urls.txt")
        _log_ok(f"{ctx.url_count} URLs crawled and mapped")

        katana_txt = ctx.read("katana_urls.txt")
        for pat in SENSITIVE_URL_PATTERNS:
            cnt = grep_count(katana_txt, re.escape(pat))
            if cnt > 0:
                _log_find(f"Sensitive endpoint '{pat}' ({cnt} URLs)")
                res.add("MEDIUM", f"Sensitive path discovered: /{pat}", f"{cnt} URLs containing '{pat}'")
    else:
        ctx.url_count = 0
        _log_warn("katana not found — web crawling skipped")

    res.elapsed = time.time() - t0
    res.notes   = f"{ctx.url_count} URLs mapped. Sensitive endpoints and API paths flagged."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 11 — DIRECTORY ENUMERATION
# ══════════════════════════════════════════════════════════════════════════════
def mod_dirbust(ctx: ScanState) -> None:
    step_header(ctx, "Directory & Content Discovery", "📂")
    res = ModuleResult("DirBrute", command="gobuster / ffuf / dirsearch")
    t0  = time.time()

    wordlist = next((w for w in WORDLISTS if Path(w).exists()), None)
    if not wordlist:
        _log_warn("No wordlist found — directory enumeration skipped")
        ctx.errors.append("[DirBrute] No wordlist found — install seclists or dirb")
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_dim(f"Wordlist: {wordlist}")
    live = [l.strip() for l in ctx.read("live.txt").splitlines() if l.strip()]

    for url in live[:3]:
        safe = safe_filename(url)
        if tool_exists("gobuster"):
            _log_info(f"Directory scan (gobuster): {url}")
            run_cmd("gobuster",
                    ["gobuster", "dir", "-u", url, "-w", wordlist,
                     "-t", "40", "-q", "--no-error",
                     "-x", "php,html,txt,bak,old,zip,sql,conf,log,json",
                     "-o", str(ctx.f(f"gobuster_{safe}.txt"))],
                    timeout=300)
            gb_out = ctx.read(f"gobuster_{safe}.txt")
            risky  = grep_count(gb_out, r"\.(sql|bak|old|zip|env|conf|log)|admin|backup|config|phpmyadmin|swagger")
            if risky > 0:
                _alert(ctx, "HIGH", f"{risky} high-risk paths found on {url}")
                res.add("HIGH", f"{risky} risky paths on {url}", "Exposed backups/configs/admin panels")

            total_paths = len([l for l in gb_out.splitlines() if l.strip()])
            res.add("INFO", f"Directory scan found {total_paths} paths on {url}", f"Wordlist: {wordlist}")

        elif tool_exists("ffuf"):
            _log_info(f"Fuzzing with ffuf: {url}")
            run_cmd("ffuf",
                    ["ffuf", "-u", f"{url}/FUZZ", "-w", wordlist,
                     "-mc", "200,301,302,403", "-t", "40",
                     "-o", str(ctx.f(f"ffuf_{safe}.json")), "-of", "json", "-s"],
                    timeout=300)
            _log_ok(f"ffuf scan complete: {url}")

        elif tool_exists("dirsearch"):
            _log_info(f"Running dirsearch: {url}")
            run_cmd("dirsearch",
                    ["dirsearch", "-u", url, "-t", "30", "--quiet",
                     "-o", str(ctx.f(f"dirsearch_{safe}.txt"))],
                    timeout=300)
        else:
            _log_warn("No directory enumeration tool found (gobuster/ffuf/dirsearch)")
            ctx.errors.append("[DirBrute] Install gobuster, ffuf, or dirsearch")
            break

    res.elapsed = time.time() - t0
    res.notes   = "Directory enumeration complete. Exposed backups, configs, and admin files flagged."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 12 — HISTORICAL URL DISCOVERY (OSINT)
# ══════════════════════════════════════════════════════════════════════════════
def mod_osint(ctx: ScanState) -> None:
    step_header(ctx, "Historical URL Discovery (OSINT)", "📜")
    res = ModuleResult("OSINT", command="waybackurls / gau")
    t0  = time.time()

    hist_files = []
    for tool in ["waybackurls", "gau"]:
        if not require_tool(ctx, tool):
            continue
        outf = ctx.f(f"{tool}.txt")
        if tool == "waybackurls":
            _log_info("waybackurls — querying Wayback Machine ...")
            ok, out = run_cmd("waybackurls", ["waybackurls", ctx.target], timeout=120)
            if ok and out: outf.write_text(out, encoding="utf-8")
        elif tool == "gau":
            _log_info("gau — querying Wayback/Common Crawl/URLScan ...")
            run_cmd("gau", ["gau", ctx.target, "--o", str(outf)], timeout=120)
        cnt = ctx.count_lines(f"{tool}.txt")
        _log_ok(f"{tool}: {cnt} URLs")
        if outf.exists() and cnt > 0:
            hist_files.append(outf)

    if hist_files:
        all_hist = set()
        for f in hist_files:
            all_hist.update(l.strip() for l in f.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip())
        ctx.f("historical_urls.txt").write_text("\n".join(sorted(all_hist)), encoding="utf-8")
        ctx.hist_count = len(all_hist)
        _log_venom(f"Total unique historical URLs: {ctx.hist_count}")

        hist_txt = ctx.read("historical_urls.txt")
        for juicy in JUICY_URL_PATTERNS:
            cnt = grep_count(hist_txt, re.escape(juicy))
            if cnt > 0:
                _alert(ctx, "HIGH", f"Historical URLs contain '{juicy}' pattern: {cnt} matches")
                res.add("HIGH", f"Sensitive data in historical URLs: '{juicy}'",
                        f"{cnt} archived URLs contain this pattern — data may be exposed")
    else:
        ctx.f("historical_urls.txt").write_text(f"# No historical URLs found for {ctx.target}\n", encoding="utf-8")

    res.elapsed = time.time() - t0
    res.notes   = f"{ctx.hist_count} archived URLs collected from public OSINT sources."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 13 — ARJUN PARAMETER DISCOVERY
# ══════════════════════════════════════════════════════════════════════════════
def mod_arjun(ctx: ScanState) -> None:
    step_header(ctx, "HTTP Parameter Discovery (Arjun)", "🧩")
    res = ModuleResult("Arjun", command="arjun")
    t0  = time.time()

    if not require_tool(ctx, "arjun"):
        res.notes = "arjun not found — parameter discovery skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    live = [l.strip() for l in ctx.read("live.txt").splitlines() if l.strip()]
    _log_info("Running Arjun to discover hidden HTTP parameters ...")
    for url in live[:3]:
        if not url: continue
        safe = safe_filename(url)
        outf = ctx.f(f"arjun_{safe}.json")
        run_cmd("arjun", ["arjun", "-u", url, "--quiet", "-o", str(outf)], timeout=120)
        if outf.exists():
            try:
                arjun_data = json.loads(outf.read_text(encoding="utf-8", errors="replace"))
                params = []
                if isinstance(arjun_data, dict):
                    for v in arjun_data.values():
                        if isinstance(v, list): params.extend(v)
                elif isinstance(arjun_data, list):
                    params = arjun_data
                if params:
                    _log_find(f"Arjun found {len(params)} parameters on {url}")
                    res.add("MEDIUM", f"Hidden parameters found on {url}",
                            f"Parameters: {', '.join(str(p) for p in params[:5])}")
            except Exception:
                pass

    res.elapsed = time.time() - t0
    res.notes   = "Hidden GET/POST parameters enumerated across live endpoints."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 14 — NUCLEI CVE & TEMPLATE SCAN
# ══════════════════════════════════════════════════════════════════════════════
def mod_nuclei(ctx: ScanState) -> None:
    step_header(ctx, "Nuclei CVE & Template Scan", "⚡")
    res = ModuleResult("Nuclei", command="nuclei -severity low,medium,high,critical")
    t0  = time.time()

    ctx.f("nuclei.txt").write_text(f"# Nuclei scan for {ctx.target}\n", encoding="utf-8")
    if not require_tool(ctx, "nuclei"):
        res.notes = "nuclei not found — CVE scan skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_info("Updating Nuclei templates ...")
    run_cmd("nuclei-update", ["nuclei", "-update-templates", "-silent"], timeout=60)

    live_urls = [l.strip() for l in ctx.read("live.txt").splitlines() if l.strip()]
    if not live_urls:
        live_urls = [f"https://{ctx.target}"]
        ctx.f("live.txt").write_text(live_urls[0], encoding="utf-8")

    _log_info("Scanning with all severity levels ...")
    run_cmd("nuclei-scan",
            ["nuclei", "-l", str(ctx.f("live.txt")),
             "-severity", "low,medium,high,critical",
             "-c", "50", "-silent",
             "-o", str(ctx.f("nuclei.txt"))],
            timeout=NUCLEI_TIMEOUT)

    nuclei_txt = ctx.read("nuclei.txt")
    for sev in ["critical", "high", "medium", "low"]:
        lines = grep_lines(nuclei_txt, rf"\[{sev}\]")
        if lines:
            for line in lines[:5]:
                _alert(ctx, sev.upper(), f"Nuclei: {line.strip()[:100]}")
                res.add(sev.upper(), f"Nuclei {sev.upper()} finding", line.strip())

    res.elapsed = time.time() - t0
    res.notes   = "CVEs, misconfigurations, exposed panels, and sensitive files scanned via Nuclei templates."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 15 — NIKTO WEB SERVER AUDIT
# ══════════════════════════════════════════════════════════════════════════════
def mod_nikto(ctx: ScanState) -> None:
    step_header(ctx, "Nikto Web Server Vulnerability Audit", "🕵️")
    res = ModuleResult("Nikto", command="nikto -h")
    t0  = time.time()

    if not require_tool(ctx, "nikto"):
        res.notes = "nikto not found — web server audit skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    live = [l.strip() for l in ctx.read("live.txt").splitlines() if l.strip()]
    for url in live[:3]:
        if not url: continue
        safe = safe_filename(url)
        _log_info(f"Auditing: {url}")
        run_cmd("nikto",
                ["nikto", "-h", url, "-timeout", "10", "-maxtime", "300",
                 "-output", str(ctx.f(f"nikto_{safe}.txt"))],
                timeout=NIKTO_TIMEOUT)

        nikto_out = ctx.read(f"nikto_{safe}.txt")
        issues = len([l for l in nikto_out.splitlines() if l.startswith("+")])
        _log_ok(f"{issues} findings on {url}")

        cve_matches = grep_lines(nikto_out, r"CVE-|OSVDB-|XSS|SQL|RCE|Injection|Traversal")
        if cve_matches:
            _alert(ctx, "CRITICAL", f"Nikto: {len(cve_matches)} CVE/critical findings on {url}")
            for line in cve_matches[:5]:
                res.add("CRITICAL", f"Nikto CVE finding: {line.strip()[:80]}", url)

        high_matches = grep_lines(nikto_out, r"outdated|deprecated|insecure|default.password|TRACE|DEBUG")
        if high_matches:
            res.add("HIGH", f"Nikto: {len(high_matches)} high-risk issues on {url}",
                    "\n".join(high_matches[:3]))

        if issues > 0 and not cve_matches and not high_matches:
            res.add("INFO", f"Nikto found {issues} informational findings on {url}", url)

    res.elapsed = time.time() - t0
    res.notes   = "Web server misconfigs, CVE references, dangerous HTTP methods, outdated software audited."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 16 — WORDPRESS SCAN
# ══════════════════════════════════════════════════════════════════════════════
def mod_wpscan(ctx: ScanState) -> None:
    step_header(ctx, "WordPress Security Scan (WPScan)", "📰")
    res = ModuleResult("WPScan", command="wpscan --enumerate u,p,t,vp,vt")
    t0  = time.time()

    wp_detected = "wordpress" in ctx.read("whatweb.txt").lower()
    if not wp_detected:
        _log_dim("WordPress not detected — WPScan skipped")
        res.notes = "WordPress not detected on target."
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    if not require_tool(ctx, "wpscan"):
        res.notes = "wpscan not found — WordPress scan skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_venom("WordPress detected — initiating WPScan ...")
    live = [l.strip() for l in ctx.read("live.txt").splitlines() if l.strip()]
    for url in live[:3]:
        if not url: continue
        safe = safe_filename(url)
        run_cmd("wpscan",
                ["wpscan", "--url", url, "--enumerate", "u,p,t,vt,vp",
                 "--no-banner", "-o", str(ctx.f(f"wpscan_{safe}.txt"))],
                timeout=NIKTO_TIMEOUT)

        wp_out = ctx.read(f"wpscan_{safe}.txt")
        vuln_plugins = grep_count(wp_out, r"\[!\] Title:")
        users        = grep_count(wp_out, r"\| Username:")

        if vuln_plugins > 0:
            _alert(ctx, "CRITICAL", f"WPScan: {vuln_plugins} vulnerable plugins/themes found!")
            res.add("CRITICAL", f"{vuln_plugins} vulnerable WordPress components found",
                    "Vulnerable plugins/themes — direct exploitation vector")
        if users > 0:
            _alert(ctx, "HIGH", f"WPScan: {users} WordPress usernames enumerated!")
            res.add("HIGH", f"{users} WordPress usernames enumerated",
                    "Username enumeration enables targeted brute-force attacks")

    res.elapsed = time.time() - t0
    res.notes   = "WordPress plugins, themes, users, and known CVEs enumerated."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 17 — SQL INJECTION SCAN
# ══════════════════════════════════════════════════════════════════════════════
def mod_sqli(ctx: ScanState) -> None:
    step_header(ctx, "SQL Injection Surface Scan", "💉")
    res = ModuleResult("SQLi", command="sqlmap --batch --smart")
    t0  = time.time()

    if not require_tool(ctx, "sqlmap"):
        res.notes = "sqlmap not found — SQL injection scan skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    katana_txt = ctx.read("katana_urls.txt")
    param_urls = [l.strip() for l in katana_txt.splitlines() if "?" in l][:20]

    if not param_urls:
        _log_warn("No parameterized URLs found — running direct SQLi probe")
        param_urls = [f"https://{ctx.target}/?id=1"]

    ctx.f("sqli_targets.txt").write_text("\n".join(param_urls), encoding="utf-8")
    _log_info(f"{len(param_urls)} parameterized URLs targeted for SQLi testing ...")

    for url in param_urls[:5]:
        if not url: continue
        safe = hashlib.md5(url.encode()).hexdigest()[:8]
        outdir = ctx.outdir / f"sqlmap_{safe}"
        run_cmd("sqlmap",
                ["sqlmap", "-u", url, "--batch", "--level=2", "--risk=2",
                 "--random-agent", "--smart", f"--output-dir={outdir}"],
                timeout=SQLMAP_TIMEOUT)

        # Check for injection confirmed
        log_files = list(outdir.glob("*.log")) if outdir.exists() else []
        for lf in log_files:
            content = lf.read_text(encoding="utf-8", errors="replace")
            if re.search(r"is vulnerable|parameter.*is injectable", content, re.IGNORECASE):
                _alert(ctx, "CRITICAL", f"SQL Injection CONFIRMED: {url}")
                res.add("CRITICAL", f"SQL Injection confirmed: {url}",
                        "Verified SQL injection — database compromise risk. Immediate patching required.")

    res.elapsed = time.time() - t0
    res.notes   = "Parameterized URLs tested for SQL injection using automated payloads."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 18 — XSS TESTING (dalfox)
# ══════════════════════════════════════════════════════════════════════════════
def mod_xss(ctx: ScanState) -> None:
    step_header(ctx, "XSS Vulnerability Testing (Dalfox)", "🎭")
    res = ModuleResult("XSS", command="dalfox url")
    t0  = time.time()

    if not require_tool(ctx, "dalfox"):
        _log_dim("Dalfox not found — XSS scan skipped")
        res.notes = "dalfox not found — XSS scan skipped"
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    _log_info("Dalfox — scanning for Reflected, Stored, and DOM XSS ...")
    katana_txt = ctx.read("katana_urls.txt")
    xss_targets = [l.strip() for l in katana_txt.splitlines() if "?" in l][:15]

    if not xss_targets:
        xss_targets = [f"https://{ctx.target}/?q=test"]

    ctx.f("xss_targets.txt").write_text("\n".join(xss_targets), encoding="utf-8")

    for url in xss_targets:
        if not url: continue
        safe = hashlib.md5(url.encode()).hexdigest()[:8]
        outf = ctx.f(f"dalfox_{safe}.txt")
        run_cmd("dalfox",
                ["dalfox", "url", url, "--skip-bav", "--no-color", "-o", str(outf)],
                timeout=120)
        dalfox_out = ctx.read(f"dalfox_{safe}.txt")
        verified   = grep_count(dalfox_out, r"FOUND|CONFIRMED|\[V\]")
        if verified > 0:
            _alert(ctx, "CRITICAL", f"XSS CONFIRMED: {url} — {verified} payload(s) verified!")
            res.add("CRITICAL", f"XSS confirmed: {url}",
                    f"{verified} payloads verified. Immediate fix required.")

    res.elapsed = time.time() - t0
    res.notes   = "Reflected, Stored, and DOM-based XSS tested and verified with payloads."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 19 — AUTHENTICATION SURFACE AUDIT
# ══════════════════════════════════════════════════════════════════════════════
def mod_auth(ctx: ScanState) -> None:
    step_header(ctx, "Authentication Surface Audit", "🔑")
    res = ModuleResult("Auth", command="curl (ftp anon) / nmap port analysis")
    t0  = time.time()

    _log_info("Auditing authentication exposure on open services ...")
    nmap_txt = ctx.read("nmap.nmap")

    if not nmap_txt:
        _log_warn("Nmap results not available — auth surface audit limited")
        ctx.errors.append("[Auth] Nmap output missing — run Nmap module first")
        res.elapsed = time.time() - t0
        _finalise(ctx, res)
        return

    if re.search(r"22/tcp.*open.*ssh", nmap_txt, re.IGNORECASE):
        _alert(ctx, "HIGH", "SSH port 22 open — verify key-only authentication is enforced")
        res.add("HIGH", "SSH (port 22) exposed",
                "Verify: PasswordAuthentication no, PermitRootLogin no in /etc/ssh/sshd_config")

    if re.search(r"21/tcp.*open.*ftp", nmap_txt, re.IGNORECASE) and require_tool(ctx, "curl"):
        _log_info("Testing FTP anonymous login ...")
        ok, ftp_out = run_cmd("ftp-anon",
                               ["curl", "-s", "--max-time", "5",
                                f"ftp://anonymous:anon@{ctx.target}"],
                               timeout=10)
        if ok and ftp_out.strip():
            _alert(ctx, "CRITICAL", f"FTP Anonymous login ALLOWED on {ctx.target}!")
            res.add("CRITICAL", "FTP anonymous login allowed",
                    "Anyone can read/write files via FTP without credentials")
        else:
            _log_ok("FTP anonymous login blocked")

    if re.search(r"3389/tcp.*open", nmap_txt):
        _alert(ctx, "HIGH", "RDP port 3389 open — verify NLA enforcement and access controls")
        res.add("HIGH", "RDP (port 3389) exposed",
                "Verify NLA enforcement. BlueKeep (CVE-2019-0708) risk if unpatched.")

    katana_txt = ctx.read("katana_urls.txt")
    if re.search(r"login|admin|auth|signin", katana_txt, re.IGNORECASE):
        _log_find("Login/auth pages detected — verify account lockout and MFA policies")
        res.add("HIGH", "Login/auth pages found — MFA and lockout policies unverified",
                f"Check: {ctx.outdir}/katana_urls.txt for auth page list")

    res.elapsed = time.time() - t0
    res.notes   = "Authentication surfaces audited. Exposed services and misconfigurations flagged."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  MODULE 20 — PARAMETER VULNERABILITY PATTERN ANALYSIS
# ══════════════════════════════════════════════════════════════════════════════
def mod_params(ctx: ScanState) -> None:
    step_header(ctx, "Parameter Vulnerability Pattern Analysis", "🧪")
    res = ModuleResult("Params", command="grep pattern analysis")
    t0  = time.time()

    all_urls = set()
    for fname in ["historical_urls.txt", "katana_urls.txt"]:
        for line in ctx.read(fname).splitlines():
            if line.strip(): all_urls.add(line.strip())

    ctx.f("all_urls.txt").write_text("\n".join(sorted(all_urls)), encoding="utf-8")
    url_text = ctx.read("all_urls.txt")
    total = len(all_urls)
    _log_info(f"Analyzing {total} URLs for vulnerable parameter patterns ...")

    sev_map = {"XSS":"HIGH","LFI":"HIGH","SSRF":"CRITICAL","REDIR":"HIGH","SQLi":"HIGH","CMD":"CRITICAL"}
    for vuln_type, pattern in VULN_PARAM_PATTERNS.items():
        cnt = len(re.findall(pattern, url_text, re.IGNORECASE))
        if cnt > 0:
            sev = sev_map.get(vuln_type, "HIGH")
            if sev == "CRITICAL":
                _alert(ctx, "CRITICAL", f"{cnt} URLs with {vuln_type}-prone parameters!")
            else:
                _log_find(f"{cnt} URLs with {vuln_type}-prone parameters")
            res.add(sev, f"{vuln_type}-prone parameters: {cnt} URLs",
                    f"Pattern analysis — manual verification recommended. Pattern: {pattern[:60]}")

    res.elapsed = time.time() - t0
    res.notes   = f"Analyzed {total} URLs for XSS, LFI, SSRF, SQLi, CMD, REDIR patterns."
    _finalise(ctx, res)

# ══════════════════════════════════════════════════════════════════════════════
#  ALL MODULES
# ══════════════════════════════════════════════════════════════════════════════
ALL_MODULES = [
    mod_ping_traceroute, mod_whois,    mod_dns,       mod_subdomains,
    mod_live_hosts,      mod_nmap,     mod_fingerprint,mod_ssl,
    mod_headers,         mod_crawler,  mod_dirbust,   mod_osint,
    mod_arjun,           mod_nuclei,   mod_nikto,     mod_wpscan,
    mod_sqli,            mod_xss,      mod_auth,      mod_params,
]

# ══════════════════════════════════════════════════════════════════════════════
#  FINAL TERMINAL REPORT
# ══════════════════════════════════════════════════════════════════════════════
def print_final_report(ctx: ScanState) -> None:
    risk  = get_risk_tier(ctx.total_crit, ctx.total_high, ctx.total_med, ctx.total_low, ctx.total_info)
    total = ctx.total_crit + ctx.total_high + ctx.total_med + ctx.total_low + ctx.total_info
    elapsed = time.time() - ctx.start_time
    mins, secs = divmod(int(elapsed), 60)

    risk_styles = {
        "CRITICAL": "bold white on red",
        "HIGH":     "bold black on yellow",
        "MEDIUM":   "bold black on cyan",
        "LOW":      "bold white on green",
    }

    console.print(f"\n   [bold magenta]{'═' * 76}[/]")
    console.print(f"   [bold white on magenta]  🐍  VENOM  —  VULNERABILITY ASSESSMENT FINAL REPORT  🐍  [/]")
    console.print("")

    # Scan overview
    console.print("   [bold white]◉  SCAN OVERVIEW[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    for label, val in [
        ("Target:", ctx.target), ("Timestamp:", ctx.timestamp),
        ("Operator:", ctx.operator), ("Output Dir:", str(ctx.outdir)),
        ("Duration:", f"{mins}m {secs}s"), ("Modules Run:", str(TOTAL_STEPS)),
    ]:
        console.print(f"   [white]{label:<22}[/]  [cyan]{val}[/]")
    console.print("")

    # Recon stats
    console.print("   [bold white]◉  RECON STATISTICS[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    stats_table = Table(box=box.SIMPLE, show_header=False)
    stats_table.add_column("", style="dim white", width=20)
    stats_table.add_column("", style="bold cyan")
    for label, val in [
        ("Subdomains Found:", str(ctx.sub_count)),
        ("Live Hosts:",       str(ctx.live_count)),
        ("Open Ports:",       str(ctx.open_ports)),
        ("Crawled URLs:",     str(ctx.url_count)),
        ("Historical URLs:",  str(ctx.hist_count)),
    ]:
        stats_table.add_row(label, val)
    console.print(stats_table)
    console.print("")

    # Vulnerability totals
    console.print("   [bold white]◉  VULNERABILITY TOTALS[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    for sev, cnt, col, icon, note in [
        ("CRITICAL", ctx.total_crit, "bold red",    "☠", "Immediate action required!"),
        ("HIGH",     ctx.total_high, "bold yellow", "⚠", "Remediate within 24–72h"),
        ("MEDIUM",   ctx.total_med,  "bold cyan",   "●", "Remediate within 2 weeks"),
        ("LOW",      ctx.total_low,  "bold blue",   "·", ""),
        ("INFO",     ctx.total_info, "dim",         "ℹ", ""),
    ]:
        if cnt > 0:
            console.print(f"   [{col}]{icon}  {sev:<10}[/]  [{col}]{cnt:<6}[/]  [dim]{note}[/]")
        else:
            console.print(f"   [bold green]✔  {sev:<10}[/]  [dim]0       — clean[/]")
    console.print(f"\n   Overall Risk: [{risk_styles.get(risk,'white')}]  {risk}  [/]  [dim]Total: {total} findings[/]\n")

    # Key highlights
    if ctx.highlights:
        console.print("   [bold white]◉  KEY HIGHLIGHTS[/]")
        console.print(f"   [dim]{'─' * 76}[/]")
        for hl in ctx.highlights[:15]:
            sev_part = hl.split(":")[0].upper()
            col = {"CRITICAL":"bold red","HIGH":"bold yellow","MEDIUM":"bold cyan","LOW":"blue"}.get(sev_part,"dim")
            icon = {"CRITICAL":"☠","HIGH":"⚠","MEDIUM":"●","LOW":"·"}.get(sev_part,"ℹ")
            console.print(f"   [{col}]{icon}  {hl}[/]")
        console.print("")

    # Module results table
    console.print("   [bold white]◉  MODULE RESULTS[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    mt = Table(box=box.ROUNDED, header_style="bold cyan", show_header=True,
               border_style="dim", expand=False, pad_edge=True)
    mt.add_column("MODULE",   width=18, no_wrap=True)
    mt.add_column("SEVERITY", width=10, no_wrap=True)
    mt.add_column("FINDINGS", width=9,  no_wrap=True)
    mt.add_column("TIME",     width=8,  no_wrap=True)
    mt.add_column("COMMAND",  width=30, style="dim", no_wrap=False)
    sev_cols = {"CRITICAL":"bold red","HIGH":"bold yellow","MEDIUM":"bold cyan",
                "LOW":"bold blue","INFO":"dim","CLEAN":"bold green"}
    sev_icons= {"CRITICAL":"☠","HIGH":"⚠","MEDIUM":"●","LOW":"·","INFO":"ℹ","CLEAN":"✔"}
    for name, res in ctx.modules.items():
        col  = sev_cols.get(res.severity, "white")
        icon = sev_icons.get(res.severity, "?")
        mt.add_row(f"[{col}]{icon} {name}[/]", f"[{col}]{res.severity}[/]",
                   str(res.total), f"{res.elapsed:.1f}s", res.command[:30])
    console.print(mt)
    console.print("")

    # Open ports table
    if ctx.open_port_details:
        console.print("   [bold white]◉  OPEN PORTS DETAIL[/]")
        console.print(f"   [dim]{'─' * 76}[/]")
        pt = Table(box=box.ROUNDED, header_style="bold cyan", show_header=True,
                   pad_edge=True, expand=False)
        pt.add_column("PORT",    width=7,  no_wrap=True)
        pt.add_column("SERVICE", width=14, no_wrap=True)
        pt.add_column("RISK",    width=10, no_wrap=True)
        pt.add_column("DETAIL",  width=52, no_wrap=False)
        for p in sorted(ctx.open_port_details, key=lambda x: x.get("port", 0)):
            rcol = {"CRITICAL":"bold red","HIGH":"bold yellow","MEDIUM":"bold cyan",
                    "LOW":"bold blue","INFO":"dim"}.get(p["risk"], "white")
            pt.add_row(str(p["port"]), p["name"],
                       f"[{rcol}]{p['risk']}[/]", p["desc"][:52])
        console.print(pt)
        console.print("")

    # Skipped tools
    if ctx.skipped:
        console.print("   [bold white]◉  MISSING TOOLS (install for full coverage)[/]")
        console.print(f"   [dim]{'─' * 76}[/]")
        mt2 = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", expand=False)
        mt2.add_column("TOOL",        width=18, no_wrap=True)
        mt2.add_column("INSTALL CMD", width=58, style="dim", no_wrap=False)
        for tool in ctx.skipped:
            if tool in ("subfinder","httpx","nuclei","katana","dalfox","waybackurls","gau","assetfinder","amass"):
                icmd = f"go install github.com/projectdiscovery/{tool}/...@latest"
            elif tool == "wpscan":
                icmd = "gem install wpscan"
            elif tool == "testssl.sh":
                icmd = "git clone https://github.com/drwetter/testssl.sh"
            else:
                icmd = f"sudo apt install {tool}"
            mt2.add_row(f"[yellow]{tool}[/]", icmd)
        console.print(mt2)
        console.print("")

    # Errors
    if ctx.errors:
        console.print("   [bold white]◉  SCAN DIAGNOSTICS[/]")
        console.print(f"   [dim]{'─' * 76}[/]")
        for i, err in enumerate(ctx.errors, 1):
            console.print(f"   [bold red][{i:02d}][/]  [yellow]{err}[/]")
        console.print("")

    # Final summary paragraph
    total_f = ctx.total_crit + ctx.total_high + ctx.total_med + ctx.total_low + ctx.total_info
    console.print("   [bold white]◉  SCAN SUMMARY[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    console.print(f"   [bold cyan]Target:[/]  [white]{ctx.target}[/]  →  IP: [cyan]{_get_target_ip(ctx.target)}[/]")
    console.print(f"   [bold cyan]Assets:[/]  [green]{ctx.sub_count}[/] subdomains  |  [green]{ctx.live_count}[/] live hosts  |  [green]{ctx.open_ports}[/] open ports  |  [green]{ctx.url_count}[/] URLs")
    console.print(f"   [bold cyan]Vulns :[/]  [bold red]☠ {ctx.total_crit} Critical[/]  [bold yellow]⚠ {ctx.total_high} High[/]  [bold cyan]● {ctx.total_med} Medium[/]  [bold blue]· {ctx.total_low} Low[/]  [dim]ℹ {ctx.total_info} Info[/]")
    risk_col2 = {"CRITICAL":"bold red","HIGH":"bold yellow","MEDIUM":"bold cyan","LOW":"bold green"}.get(risk,"white")
    console.print(f"   [bold cyan]Rating:[/]  [{risk_col2}]{risk}[/]  [{risk_col2}]({total_f} total findings)[/]")
    console.print(f"   [dim]{'─' * 76}[/]")
    console.print("")
    console.print(f"   [bold magenta]{'═' * 76}[/]")

# ══════════════════════════════════════════════════════════════════════════════
#  TXT REPORT
# ══════════════════════════════════════════════════════════════════════════════
def write_txt_report(ctx: ScanState) -> Path:
    risk    = get_risk_tier(ctx.total_crit, ctx.total_high, ctx.total_med, ctx.total_low, ctx.total_info)
    total   = ctx.total_crit + ctx.total_high + ctx.total_med + ctx.total_low + ctx.total_info
    elapsed = time.time() - ctx.start_time
    mins, secs = divmod(int(elapsed), 60)
    path = ctx.f("VENOM_REPORT.txt")
    lines = [
        "╔══════════════════════════════════════════════════════════════════════════════╗",
        "║  V E N O M  — Vulnerability Enumeration & Network Operations Monitor         ║",
        f"║  Automated VAPT Report  |  v{VERSION}  |  Developed by Kavi                      ║",
        "╚══════════════════════════════════════════════════════════════════════════════╝",
        "",
        f"  Target     : {ctx.target}",
        f"  Date       : {ctx.timestamp}",
        f"  Operator   : {ctx.operator}",
        f"  Duration   : {mins}m {secs}s",
        f"  Output Dir : {ctx.outdir}",
        "",
        "══════════════════════════════════════════════════════════════════════════════",
        "  EXECUTIVE SUMMARY",
        "══════════════════════════════════════════════════════════════════════════════",
        f"  Overall Risk Rating : {risk}",
        f"  Total Findings      : {total}",
        f"    CRITICAL : {ctx.total_crit}   <- Immediate action required",
        f"    HIGH     : {ctx.total_high}   <- Remediate within 24-72 hours",
        f"    MEDIUM   : {ctx.total_med}   <- Remediate within 2 weeks",
        f"    LOW      : {ctx.total_low}",
        f"    INFO     : {ctx.total_info}",
        "",
        "══════════════════════════════════════════════════════════════════════════════",
        "  ASSET SUMMARY",
        "══════════════════════════════════════════════════════════════════════════════",
        f"  Subdomains      : {ctx.sub_count}",
        f"  Live Hosts      : {ctx.live_count}",
        f"  Open Ports      : {ctx.open_ports}",
        f"  Crawled URLs    : {ctx.url_count}",
        f"  Historical URLs : {ctx.hist_count}",
        "",
        "══════════════════════════════════════════════════════════════════════════════",
        "  OPEN PORTS DETAIL",
        "══════════════════════════════════════════════════════════════════════════════",
    ]
    for p in sorted(ctx.open_port_details, key=lambda x: x.get("port", 0)):
        lines.append(f"  Port {p['port']:5d}  [{p['risk']:8s}]  {p['name']:16s}  {p['desc'][:60]}")
    lines += [
        "",
        "══════════════════════════════════════════════════════════════════════════════",
        "  ALL FINDINGS",
        "══════════════════════════════════════════════════════════════════════════════",
    ]
    for f in sorted(ctx.all_findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x.severity) if x.severity in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] else 5):
        lines.append(f"  [{f.severity:8s}]  [{f.module:12s}]  {f.title}")
        if f.detail:
            lines.append(f"               Detail: {f.detail[:80]}")
    lines += [
        "",
        "══════════════════════════════════════════════════════════════════════════════",
        "  MODULE RESULTS",
        "══════════════════════════════════════════════════════════════════════════════",
        f"  {'MODULE':<20}  {'SEVERITY':<10}  {'TOTAL':<8}  {'TIME':<8}  COMMAND",
        "  " + "─" * 74,
    ]
    for name, res in ctx.modules.items():
        lines.append(f"  {name:<20}  {res.severity:<10}  {res.total:<8}  {res.elapsed:<7.1f}s  {res.command[:30]}")
    lines += [
        "",
        "══════════════════════════════════════════════════════════════════════════════",
        '  "The cobra strikes once. Strike where it hurts." — VENOM',
        f"  VENOM v{VERSION} — scan complete at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "  Developed by Kavi  |  For authorized use only",
        "══════════════════════════════════════════════════════════════════════════════",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path

# ══════════════════════════════════════════════════════════════════════════════
#  JSON REPORT
# ══════════════════════════════════════════════════════════════════════════════
def write_json_report(ctx: ScanState) -> Path:
    risk    = get_risk_tier(ctx.total_crit, ctx.total_high, ctx.total_med, ctx.total_low, ctx.total_info)
    elapsed = time.time() - ctx.start_time
    path = ctx.f("VENOM_REPORT.json")
    data = {
        "meta":    {"tool": "VENOM", "version": VERSION, "generated": datetime.now().isoformat()},
        "scan":    {"target": ctx.target, "timestamp": ctx.timestamp, "operator": ctx.operator,
                    "outdir": str(ctx.outdir), "duration_sec": round(elapsed, 1)},
        "summary": {"risk_tier": risk, "total": ctx.total_crit+ctx.total_high+ctx.total_med+ctx.total_low+ctx.total_info,
                    "critical": ctx.total_crit, "high": ctx.total_high, "medium": ctx.total_med,
                    "low": ctx.total_low, "info": ctx.total_info,
                    "subdomains": ctx.sub_count, "live_hosts": ctx.live_count,
                    "open_ports": ctx.open_ports, "crawled_urls": ctx.url_count,
                    "historical_urls": ctx.hist_count},
        "open_ports": ctx.open_port_details,
        "findings": [{"severity": f.severity, "module": f.module, "title": f.title,
                      "detail": f.detail} for f in ctx.all_findings],
        "modules":  {name: {"severity": res.severity, "total": res.total,
                             "critical": res.critical, "high": res.high, "medium": res.medium,
                             "low": res.low, "info": res.info, "elapsed": round(res.elapsed, 2),
                             "notes": res.notes, "command": res.command}
                     for name, res in ctx.modules.items()},
        "highlights": ctx.highlights,
        "errors":     ctx.errors,
        "skipped":    ctx.skipped,
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path

# ══════════════════════════════════════════════════════════════════════════════
#  HELPER — GET TARGET IP
# ══════════════════════════════════════════════════════════════════════════════
def _get_target_ip(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except Exception:
        return "N/A"

# ══════════════════════════════════════════════════════════════════════════════
#  HTML REPORT — STUNNING HACKER UI
# ══════════════════════════════════════════════════════════════════════════════
def write_html_report(ctx: ScanState) -> Path:
    risk    = get_risk_tier(ctx.total_crit, ctx.total_high, ctx.total_med, ctx.total_low, ctx.total_info)
    total   = ctx.total_crit + ctx.total_high + ctx.total_med + ctx.total_low + ctx.total_info
    elapsed = time.time() - ctx.start_time
    mins, secs = divmod(int(elapsed), 60)
    path = ctx.f("VENOM_REPORT.html")

    sev_ord = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(ctx.all_findings, key=lambda f: sev_ord.get(f.severity, 5))

    # Possible attacks per vulnerability type
    ATTACK_MAP = {
        "xss":        ["Reflected XSS", "Stored XSS", "DOM XSS", "Cookie theft", "Keylogging", "Phishing redirect"],
        "sqli":       ["Data exfiltration", "Authentication bypass", "Blind SQLi", "Out-of-band SQLi", "Remote Code Execution via xp_cmdshell"],
        "ssrf":       ["Internal network pivot", "Cloud metadata exposure (AWS/GCP)", "Port scanning via server", "RCE via internal services"],
        "lfi":        ["Read /etc/passwd", "Log poisoning → RCE", "SSH key theft", "Source code disclosure"],
        "redir":      ["Phishing / credential harvest", "OAuth token theft", "Malware delivery redirect"],
        "cmd":        ["Remote Code Execution", "Reverse shell", "Data exfiltration", "Privilege escalation"],
        "ftp":        ["Anonymous login", "Credential sniffing", "Bounce attack", "Brute-force"],
        "telnet":     ["Credential sniffing", "Man-in-the-middle", "Remote code execution"],
        "ssh":        ["Brute-force", "Key-based compromise", "Lateral movement"],
        "smb":        ["EternalBlue/WannaCry", "NTLM relay", "Pass-the-hash", "Ransomware delivery"],
        "rdp":        ["BlueKeep (CVE-2019-0708)", "Brute-force", "Credential capture", "Lateral movement"],
        "redis":      ["Unauthenticated data read/write", "RCE via CONFIG SET", "SSH key injection"],
        "mongodb":    ["Unauthenticated data dump", "Ransomware", "Data exfiltration"],
        "mysql":      ["Data exfiltration", "Brute-force", "Privilege escalation via UDF"],
        "mssql":      ["xp_cmdshell RCE", "Data exfiltration", "Brute-force", "Linked server pivoting"],
        "elasticsearch": ["Unauthenticated data read", "RCE via Groovy/script", "Index deletion"],
        "vnc":        ["Unauthenticated desktop access", "Credential capture", "Data exfiltration"],
        "spf":        ["Email spoofing", "Phishing", "Business email compromise (BEC)"],
        "dmarc":      ["Phishing", "Brand impersonation", "BEC attacks"],
        "zone":       ["Full DNS record disclosure", "Internal network mapping", "Subdomain takeover"],
        "ssl":        ["Downgrade attack", "BEAST/POODLE", "Certificate forgery", "MitM decryption"],
        "wordpress":  ["Plugin exploits", "Brute-force wp-login", "XML-RPC abuse", "File inclusion"],
        "csrf":       ["State-changing action hijack", "Account modification", "Fund transfer abuse"],
    }

    def get_attacks(finding_title: str, finding_detail: str) -> str:
        combined = (finding_title + " " + finding_detail).lower()
        matched = set()
        for key, attacks in ATTACK_MAP.items():
            if key in combined:
                matched.update(attacks)
        if not matched:
            return ""
        items = "".join(f"<span class='atk-tag'>{a}</span>" for a in list(matched)[:5])
        return f"<div class='attack-list'>{items}</div>"

    # Build findings rows
    finding_rows = ""
    for f in sorted_findings:
        sev_cls = f.severity.lower()
        pinfo   = ""
        if f.port:
            pinfo = f"<span class='port-badge'>:{f.port}</span>"
        attacks = get_attacks(f.title, f.detail)
        finding_rows += f"""
        <tr class='finding-row'>
          <td><span class='badge b-{sev_cls}'>{f.severity}</span></td>
          <td>{f.module}</td>
          <td>{f.title} {pinfo}{attacks}</td>
          <td class='detail-cell'>{f.detail[:120] if f.detail else '—'}</td>
        </tr>"""

    # Build module rows
    module_rows = ""
    for name, res in ctx.modules.items():
        sev_cls = res.severity.lower()
        bar_w   = min(100, res.total * 8)
        module_rows += f"""
        <tr>
          <td>{name}</td>
          <td><span class='badge b-{sev_cls}'>{res.severity}</span></td>
          <td>
            <div class='mini-bar-wrap'>
              <div class='mini-bar sev-{sev_cls}' style='width:{bar_w}%'></div>
            </div>
            {res.total}
          </td>
          <td>{res.elapsed:.1f}s</td>
          <td><code>{res.command[:40]}</code></td>
          <td class='detail-cell'>{res.notes[:80] if res.notes else '—'}</td>
        </tr>"""

    # Build port rows with attack hints
    port_rows = ""
    for p in sorted(ctx.open_port_details, key=lambda x: x.get("port", 0)):
        risk_cls  = p["risk"].lower()
        atk_hints = get_attacks(p["name"] + " " + p["desc"], p.get("raw", ""))
        port_rows += f"""
        <tr>
          <td><span class='port-num'>{p['port']}</span></td>
          <td><span class='badge b-{risk_cls}'>{p['risk']}</span></td>
          <td><strong>{p['name']}</strong></td>
          <td>{p['desc']}{atk_hints}</td>
        </tr>"""
    if not port_rows:
        port_rows = "<tr><td colspan='4' class='empty-row'>No open ports detected or Nmap was not run.</td></tr>"

    # Build subdomain list for inline iframe
    sub_lines = ctx.read("subdomains.txt").strip().splitlines()
    sub_iframe_rows = ""
    for line in sub_lines[:200]:
        parts = line.split()
        sub   = parts[0] if parts else line.strip()
        ip    = parts[1] if len(parts) > 1 else "(unresolved)"
        ip_cls = "color:#22d3ee" if ip != "(unresolved)" else "color:#64748b"
        sub_iframe_rows += f"<div class='si-row'><span class='si-sub'>{sub}</span><span class='si-ip' style='{ip_cls}'>{ip}</span></div>"
    if not sub_iframe_rows:
        sub_iframe_rows = "<div style='color:#64748b;padding:12px'>No subdomains recorded.</div>"

    # Build highlights
    highlight_items = ""
    for hl in ctx.highlights[:20]:
        sev_part = hl.split(":")[0].upper()
        sev_cls  = sev_part.lower() if sev_part in ["CRITICAL","HIGH","MEDIUM","LOW"] else "info"
        icon     = {"CRITICAL":"☠","HIGH":"⚠","MEDIUM":"●","LOW":"·"}.get(sev_part, "ℹ")
        highlight_items += f"<div class='hl-item hl-{sev_cls}'>{icon} {hl}</div>\n"
    if not highlight_items:
        highlight_items = "<div class='hl-item hl-info'>ℹ No critical findings detected.</div>"

    # Build skipped tools list
    skipped_html = ""
    for tool in ctx.skipped:
        skipped_html += f"<span class='tool-badge missing'>{tool}</span>"
    if not skipped_html:
        skipped_html = "<span style='color:var(--green)'>✔ All tools present</span>"

    # Build error items
    error_items = ""
    for err in ctx.errors:
        error_items += f"<div class='err-item'>⚠ {err}</div>"
    if not error_items:
        error_items = "<div style='color:var(--green);padding:8px'>✔ No errors during scan</div>"

    # Risk colors
    risk_colors = {"CRITICAL":"#ef4444","HIGH":"#f59e0b","MEDIUM":"#06b6d4","LOW":"#10b981"}
    risk_color  = risk_colors.get(risk, "#6366f1")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VENOM Report — {ctx.target}</title>
<style>
  :root {{
    --bg0:#050510; --bg1:#0a0a1a; --bg2:#0f0f20; --bg3:#141428;
    --critical:#ef4444; --high:#f59e0b; --medium:#06b6d4;
    --low:#3b82f6; --green:#10b981; --info:#94a3b8;
    --accent:#a78bfa; --cyan:#22d3ee; --magenta:#e879f9;
    --text:#e2e8f0; --muted:#64748b; --border:#1e1e35;
    --glow-green:0 0 20px rgba(16,185,129,.4);
    --glow-red:0 0 20px rgba(239,68,68,.4);
    --glow-purple:0 0 30px rgba(167,139,250,.3);
    --glow-cyan:0 0 20px rgba(34,211,238,.3);
  }}
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:var(--bg0);color:var(--text);font-family:'Courier New',Courier,monospace;
        font-size:13px;line-height:1.6;overflow-x:hidden;cursor:default}}

  /* ── Animated matrix background ── */
  body::before{{content:'';position:fixed;top:0;left:0;width:100%;height:100%;
    background:
      repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,255,0,.015) 2px,rgba(0,255,0,.015) 4px),
      repeating-linear-gradient(90deg,transparent,transparent 40px,rgba(100,100,255,.02) 40px,rgba(100,100,255,.02) 41px);
    pointer-events:none;z-index:0}}

  .container{{max-width:1400px;margin:0 auto;padding:20px;position:relative;z-index:1}}

  /* ── Banner with animated travelling border ── */
  @property --angle {{syntax:'<angle>';initial-value:0deg;inherits:false}}
  @keyframes border-spin{{to{{--angle:360deg}}}}
  .banner{{
    position:relative;border-radius:14px;padding:2px;
    background:conic-gradient(from var(--angle),var(--accent),var(--cyan),var(--magenta),transparent,transparent,var(--accent));
    animation:border-spin 4s linear infinite;
    margin-bottom:24px;
  }}
  .banner-inner{{
    background:linear-gradient(135deg,#050510 0%,#0a0522 50%,#050510 100%);
    border-radius:12px;padding:32px;text-align:center;
    box-shadow:inset 0 1px 0 rgba(255,255,255,.05);
    position:relative;overflow:hidden
  }}
  .banner-inner::before{{
    content:'';position:absolute;top:0;left:-100%;right:0;height:2px;width:60%;
    background:linear-gradient(90deg,transparent,var(--accent),var(--cyan),var(--magenta),transparent);
    animation:scanline 3s linear infinite
  }}
  @keyframes scanline{{0%{{left:-60%}}100%{{left:100%}}}}

  /* ── Snake SVG graphic ── */
  .snake-wrap{{display:flex;justify-content:center;margin-bottom:12px}}
  .snake-wrap svg{{filter:drop-shadow(0 0 8px rgba(16,185,129,.5))}}

  .venom-ascii{{
    font-size:11px;line-height:1.25;color:var(--magenta);
    text-shadow:0 0 8px rgba(232,121,249,.5);
    white-space:pre;display:inline-block;margin-bottom:8px
  }}
  .banner-title{{color:var(--accent);font-size:18px;font-weight:bold;
                 letter-spacing:4px;text-shadow:var(--glow-purple);margin:8px 0}}
  .banner-sub{{color:var(--muted);font-size:11px;letter-spacing:2px}}
  .banner-target{{
    display:inline-block;background:rgba(167,139,250,.1);
    border:1px solid var(--accent);border-radius:6px;
    padding:6px 20px;margin:12px 0;color:var(--cyan);
    font-size:15px;letter-spacing:2px;
    box-shadow:var(--glow-cyan);text-decoration:none;
    transition:background .2s,box-shadow .2s
  }}
  .banner-target:hover{{background:rgba(167,139,250,.2);box-shadow:0 0 30px rgba(34,211,238,.5)}}

  /* ── Grid layout ── */
  .grid-2{{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}}
  .grid-3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;margin-bottom:16px}}
  .grid-5{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:16px}}
  @media(max-width:900px){{.grid-2,.grid-3,.grid-5{{grid-template-columns:1fr 1fr}}}}
  @media(max-width:600px){{.grid-2,.grid-3,.grid-5{{grid-template-columns:1fr}}}}

  /* ── Cards ── */
  .card{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:16px;
         transition:border-color .3s,box-shadow .3s,transform .2s}}
  .card:hover{{border-color:rgba(167,139,250,.5);box-shadow:0 0 20px rgba(167,139,250,.15);transform:translateY(-2px)}}
  .card .label{{color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:4px}}
  .card .value{{color:var(--cyan);font-size:14px;font-weight:bold;word-break:break-all}}

  /* ── Section headers ── */
  .section{{margin:24px 0 12px}}
  .section-title{{
    color:var(--accent);font-size:14px;font-weight:bold;letter-spacing:2px;
    text-transform:uppercase;padding:10px 16px;
    background:linear-gradient(90deg,rgba(167,139,250,.1),transparent);
    border-left:3px solid var(--accent);border-radius:0 6px 6px 0;
    display:flex;align-items:center;gap:8px
  }}
  .section-title .icon{{font-size:18px}}

  /* ── Vuln cards ── */
  .vuln-card{{
    border-radius:10px;padding:20px;text-align:center;
    cursor:pointer;transition:transform .2s,box-shadow .3s;
    position:relative;overflow:hidden
  }}
  .vuln-card:hover{{transform:translateY(-4px)}}
  .vuln-card .count{{font-size:42px;font-weight:bold;line-height:1;font-family:monospace}}
  .vuln-card .name{{font-size:11px;text-transform:uppercase;letter-spacing:2px;margin-top:8px;opacity:.85}}
  .vuln-card .pulse{{
    position:absolute;top:8px;right:8px;width:8px;height:8px;
    border-radius:50%;animation:pulse 2s infinite
  }}
  @keyframes pulse{{0%,100%{{opacity:1;transform:scale(1)}}50%{{opacity:.5;transform:scale(1.4)}}}}
  .vc-critical{{background:linear-gradient(135deg,#1a0505,#2d0808);border:2px solid var(--critical);
                color:var(--critical);box-shadow:var(--glow-red)}}
  .vc-critical .pulse{{background:var(--critical)}}
  .vc-high{{background:linear-gradient(135deg,#1a1005,#2d1e08);border:2px solid var(--high);color:var(--high)}}
  .vc-high .pulse{{background:var(--high)}}
  .vc-medium{{background:linear-gradient(135deg,#050e1a,#081622);border:2px solid var(--medium);color:var(--medium)}}
  .vc-medium .pulse{{background:var(--medium)}}
  .vc-low{{background:linear-gradient(135deg,#05081a,#080d22);border:2px solid var(--low);color:var(--low)}}
  .vc-low .pulse{{background:var(--low)}}
  .vc-info{{background:var(--bg3);border:2px solid var(--muted);color:var(--muted)}}
  .vc-info .pulse{{background:var(--muted)}}

  /* ── Severity bar chart ── */
  .sev-chart{{background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:20px;margin-bottom:16px}}
  .sev-chart-title{{color:var(--accent);font-size:11px;text-transform:uppercase;letter-spacing:2px;margin-bottom:16px}}
  .sev-bar-row{{display:flex;align-items:center;gap:12px;margin-bottom:10px}}
  .sev-bar-label{{width:80px;font-size:11px;color:var(--muted);text-align:right;flex-shrink:0}}
  .sev-bar-track{{flex:1;height:16px;background:var(--bg3);border-radius:8px;overflow:hidden}}
  .sev-bar-fill{{height:100%;border-radius:8px;transition:width 1.2s cubic-bezier(.22,.61,.36,1);width:0}}
  .sev-bar-count{{width:36px;font-size:12px;font-weight:bold;flex-shrink:0}}
  .fill-critical{{background:linear-gradient(90deg,#7f1d1d,var(--critical));box-shadow:0 0 8px rgba(239,68,68,.4)}}
  .fill-high    {{background:linear-gradient(90deg,#78350f,var(--high))}}
  .fill-medium  {{background:linear-gradient(90deg,#0c4a6e,var(--medium))}}
  .fill-low     {{background:linear-gradient(90deg,#1e3a8a,var(--low))}}
  .fill-info    {{background:var(--muted)}}

  /* ── Risk badge ── */
  .risk-badge{{
    display:inline-block;padding:8px 28px;border-radius:24px;
    font-weight:bold;font-size:16px;letter-spacing:3px;text-transform:uppercase;
    margin:12px 0;box-shadow:0 0 20px currentColor
  }}
  .risk-CRITICAL{{background:var(--critical);color:#fff;box-shadow:var(--glow-red)}}
  .risk-HIGH{{background:var(--high);color:#1a1a1a}}
  .risk-MEDIUM{{background:var(--medium);color:#0a0a0a}}
  .risk-LOW{{background:var(--green);color:#fff}}

  /* ── Tables ── */
  .table-wrap{{overflow-x:auto;border-radius:8px;border:1px solid var(--border)}}
  table{{width:100%;border-collapse:collapse}}
  th{{background:var(--bg3);color:var(--accent);font-size:10px;text-transform:uppercase;
      padding:10px 14px;text-align:left;letter-spacing:1.5px;border-bottom:1px solid var(--border);
      white-space:nowrap}}
  td{{padding:9px 14px;border-bottom:1px solid rgba(30,30,53,.8);vertical-align:top}}
  tr:hover td{{background:rgba(167,139,250,.04)}}
  .finding-row:hover td{{background:rgba(239,68,68,.05)}}
  .empty-row{{color:var(--muted);text-align:center;padding:24px;font-style:italic}}
  .detail-cell{{color:var(--muted);font-size:11px;max-width:300px}}
  code{{background:rgba(167,139,250,.1);color:var(--cyan);padding:1px 6px;
        border-radius:4px;font-size:11px;font-family:inherit}}

  /* ── Badges ── */
  .badge{{display:inline-block;padding:3px 10px;border-radius:4px;
          font-size:11px;font-weight:bold;letter-spacing:.5px;white-space:nowrap}}
  .b-critical{{background:rgba(239,68,68,.15);color:var(--critical);border:1px solid rgba(239,68,68,.4)}}
  .b-high    {{background:rgba(245,158,11,.15);color:var(--high);    border:1px solid rgba(245,158,11,.4)}}
  .b-medium  {{background:rgba(6,182,212,.15);color:var(--medium);   border:1px solid rgba(6,182,212,.4)}}
  .b-low     {{background:rgba(59,130,246,.15);color:var(--low);     border:1px solid rgba(59,130,246,.4)}}
  .b-info    {{background:rgba(148,163,184,.1);color:var(--info);    border:1px solid rgba(148,163,184,.3)}}
  .b-clean   {{background:rgba(16,185,129,.15);color:var(--green);   border:1px solid rgba(16,185,129,.4)}}

  /* ── Port badge ── */
  .port-num{{display:inline-block;background:rgba(34,211,238,.1);color:var(--cyan);
             border:1px solid rgba(34,211,238,.3);border-radius:4px;
             padding:2px 8px;font-weight:bold;font-family:monospace}}
  .port-badge{{background:rgba(34,211,238,.1);color:var(--cyan);
               border:1px solid rgba(34,211,238,.3);border-radius:4px;
               padding:1px 5px;font-size:11px;margin-left:4px}}

  /* ── Attack tags ── */
  .attack-list{{margin-top:5px;display:flex;flex-wrap:wrap;gap:4px}}
  .atk-tag{{display:inline-block;background:rgba(239,68,68,.08);color:#fca5a5;
             border:1px solid rgba(239,68,68,.25);border-radius:4px;
             padding:1px 7px;font-size:10px;letter-spacing:.3px}}

  /* ── Mini progress bar ── */
  .mini-bar-wrap{{height:4px;background:var(--bg3);border-radius:2px;
                  width:80px;display:inline-block;vertical-align:middle;margin-right:6px}}
  .mini-bar{{height:100%;border-radius:2px;transition:width .5s}}
  .sev-critical{{background:var(--critical)}}
  .sev-high    {{background:var(--high)}}
  .sev-medium  {{background:var(--medium)}}
  .sev-low     {{background:var(--low)}}
  .sev-info    {{background:var(--muted)}}
  .sev-clean   {{background:var(--green)}}

  /* ── Highlights ── */
  .hl-item{{padding:10px 14px;margin:4px 0;border-radius:6px;font-size:12px;
            transition:transform .2s}}
  .hl-item:hover{{transform:translateX(4px)}}
  .hl-critical{{background:rgba(239,68,68,.08);border-left:4px solid var(--critical);
                color:#fca5a5;box-shadow:inset 0 0 20px rgba(239,68,68,.05)}}
  .hl-high    {{background:rgba(245,158,11,.08);border-left:4px solid var(--high);    color:#fcd34d}}
  .hl-medium  {{background:rgba(6,182,212,.08); border-left:4px solid var(--medium);  color:#67e8f9}}
  .hl-low     {{background:rgba(59,130,246,.08);border-left:4px solid var(--low);     color:#93c5fd}}
  .hl-info    {{background:var(--bg3);          border-left:4px solid var(--muted);   color:var(--muted)}}

  /* ── Stat items ── */
  .stat-grid{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px}}
  .stat-item{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;
              padding:12px 18px;flex:1;min-width:100px;text-align:center;
              cursor:default;transition:border-color .3s,transform .2s}}
  .stat-item:hover{{border-color:rgba(34,211,238,.4);transform:translateY(-2px)}}
  .stat-item .sv{{color:var(--cyan);font-size:26px;font-weight:bold;line-height:1;
                  text-shadow:var(--glow-cyan)}}
  .stat-item .sl{{color:var(--muted);font-size:10px;text-transform:uppercase;
                  letter-spacing:1.5px;margin-top:4px}}
  .stat-clickable{{cursor:pointer}}

  /* ── Subdomain inline panel ── */
  .sub-panel{{display:none;background:var(--bg2);border:1px solid var(--accent);
              border-radius:8px;padding:0;margin-top:12px;overflow:hidden;
              animation:fadeIn .3s ease}}
  .sub-panel.open{{display:block}}
  @keyframes fadeIn{{from{{opacity:0;transform:translateY(-8px)}}to{{opacity:1;transform:translateY(0)}}}}
  .sub-panel-head{{background:linear-gradient(90deg,rgba(167,139,250,.15),transparent);
                   padding:10px 16px;display:flex;justify-content:space-between;align-items:center;
                   border-bottom:1px solid var(--border)}}
  .sub-panel-head span{{color:var(--accent);font-size:11px;text-transform:uppercase;letter-spacing:2px}}
  .sub-panel-body{{max-height:320px;overflow-y:auto;padding:8px 0}}
  .si-row{{display:flex;justify-content:space-between;padding:5px 16px;
           border-bottom:1px solid rgba(30,30,53,.5);font-size:12px;
           transition:background .15s}}
  .si-row:hover{{background:rgba(167,139,250,.05)}}
  .si-sub{{color:var(--text)}}
  .si-ip {{font-family:monospace;font-size:11px}}

  /* ── Tools ── */
  .tool-badge{{display:inline-block;background:rgba(245,158,11,.1);color:var(--high);
               border:1px solid rgba(245,158,11,.3);border-radius:4px;
               padding:2px 8px;margin:3px;font-size:11px}}
  .tool-badge.missing{{background:rgba(239,68,68,.1);color:var(--critical);
                        border-color:rgba(239,68,68,.3)}}

  /* ── Error items ── */
  .err-item{{padding:8px 14px;margin:4px 0;border-radius:6px;font-size:11px;
             background:rgba(239,68,68,.05);border-left:4px solid rgba(239,68,68,.4);
             color:#fca5a5}}

  /* ── Filter tabs ── */
  .filter-tabs{{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}}
  .filter-btn{{
    background:var(--bg3);border:1px solid var(--border);border-radius:6px;
    padding:5px 14px;cursor:pointer;color:var(--muted);font-size:11px;
    font-family:inherit;letter-spacing:1px;text-transform:uppercase;
    transition:all .25s;position:relative;overflow:hidden;
  }}
  .filter-btn::after{{
    content:'';position:absolute;top:50%;left:50%;width:0;height:0;
    background:rgba(167,139,250,.3);border-radius:50%;
    transform:translate(-50%,-50%);transition:width .4s ease,height .4s ease,opacity .4s ease;
    opacity:0;
  }}
  .filter-btn:active::after{{width:200px;height:200px;opacity:1;transition:0s}}
  .filter-btn:hover,.filter-btn.active{{
    background:rgba(167,139,250,.15);border-color:var(--accent);color:var(--accent);
    transform:translateY(-1px);box-shadow:0 4px 12px rgba(167,139,250,.2)
  }}
  .filter-btn:active{{transform:translateY(0px);box-shadow:none}}
  .filter-btn.f-critical:hover,.filter-btn.f-critical.active{{
    background:rgba(239,68,68,.15);border-color:var(--critical);color:var(--critical)
  }}
  .filter-btn.f-high:hover,.filter-btn.f-high.active{{
    background:rgba(245,158,11,.15);border-color:var(--high);color:var(--high)
  }}

  /* ── Scrollbar ── */
  ::-webkit-scrollbar{{width:6px;height:6px}}
  ::-webkit-scrollbar-track{{background:var(--bg1)}}
  ::-webkit-scrollbar-thumb{{background:var(--accent);border-radius:3px}}

  /* ── Scan progress ── */
  .scan-progress{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;
                  padding:16px;margin-bottom:16px}}
  .progress-bar{{height:6px;background:var(--bg3);border-radius:3px;overflow:hidden;margin-top:8px}}
  .progress-fill{{height:100%;background:linear-gradient(90deg,var(--green),var(--cyan),var(--accent));
                  border-radius:3px;width:100%}}

  /* ── Keep in touch ── */
  .contact-card{{
    background:linear-gradient(135deg,rgba(167,139,250,.08),rgba(34,211,238,.05));
    border:1px solid rgba(167,139,250,.3);border-radius:12px;padding:28px;
    text-align:center;margin:24px 0;position:relative;overflow:hidden
  }}
  .contact-card::before{{
    content:'';position:absolute;inset:0;
    background:radial-gradient(ellipse at 50% 0%,rgba(167,139,250,.12),transparent 70%);
    pointer-events:none
  }}
  .contact-title{{color:var(--accent);font-size:16px;font-weight:bold;
                  letter-spacing:3px;margin-bottom:8px}}
  .contact-sub{{color:var(--muted);font-size:11px;letter-spacing:1px;margin-bottom:20px}}
  .contact-links{{display:flex;gap:12px;justify-content:center;flex-wrap:wrap}}
  .contact-link{{
    display:inline-flex;align-items:center;gap:6px;padding:8px 20px;
    border:1px solid rgba(167,139,250,.4);border-radius:8px;color:var(--accent);
    font-size:12px;text-decoration:none;background:rgba(167,139,250,.08);
    transition:all .25s;letter-spacing:.5px
  }}
  .contact-link:hover{{background:rgba(167,139,250,.2);border-color:var(--accent);
                       box-shadow:0 0 16px rgba(167,139,250,.3);transform:translateY(-2px)}}

  /* ── Scroll-reveal ── */
  .reveal{{opacity:0;transform:translateY(24px);transition:opacity .6s ease,transform .6s ease}}
  .reveal.visible{{opacity:1;transform:translateY(0)}}

  /* ── Footer ── */
  footer{{
    text-align:center;color:var(--muted);font-size:11px;margin-top:32px;
    padding:24px;border-radius:12px;position:relative;
    background:linear-gradient(135deg,#050510,#0a0522,#050510);
    border:1px solid rgba(167,139,250,.2);
  }}
  footer .quote{{color:var(--accent);font-style:italic;margin-top:8px;font-size:12px}}

  /* ── Tooltip ── */
  [title]{{cursor:help}}
  .ip-link{{color:var(--cyan);text-decoration:none;border-bottom:1px dashed rgba(34,211,238,.4);
             transition:border-color .2s}}
  .ip-link:hover{{border-color:var(--cyan)}}
</style>
</head>
<body>
<div class="container">

<!-- ═══════════════════════ BANNER ═══════════════════════ -->
<div class="banner reveal">
  <div class="banner-inner">
    <!-- Snake SVG graphic -->
    <div class="snake-wrap">
      <svg width="140" height="90" viewBox="0 0 140 90" fill="none" xmlns="http://www.w3.org/2000/svg">
        <ellipse cx="70" cy="45" rx="54" ry="38" fill="none" stroke="#10b981" stroke-width="1.5" opacity="0.3"/>
        <!-- Snake body coils -->
        <path d="M20 60 Q35 80 55 70 Q75 58 85 72 Q100 88 120 72" stroke="#10b981" stroke-width="3" fill="none" stroke-linecap="round"/>
        <path d="M18 55 Q34 75 54 65 Q74 53 84 67 Q99 83 118 67" stroke="#10b981" stroke-width="5" fill="none" stroke-linecap="round" opacity="0.4"/>
        <!-- Head -->
        <ellipse cx="122" cy="62" rx="14" ry="9" fill="#0f2b1e" stroke="#10b981" stroke-width="2"/>
        <!-- Eyes -->
        <circle cx="126" cy="59" r="2.5" fill="#22d3ee" opacity="0.9"/>
        <circle cx="126" cy="59" r="1" fill="#0a0a1a"/>
        <!-- Tongue -->
        <path d="M136 62 L142 58 M136 62 L142 66" stroke="#ef4444" stroke-width="1.5" stroke-linecap="round"/>
        <!-- Rattle -->
        <ellipse cx="22" cy="61" rx="6" ry="4" fill="#1a1a2e" stroke="#a78bfa" stroke-width="1.5"/>
        <ellipse cx="14" cy="61" rx="4" ry="3" fill="#1a1a2e" stroke="#a78bfa" stroke-width="1.2"/>
        <ellipse cx="8" cy="61" rx="3" ry="2.5" fill="#1a1a2e" stroke="#a78bfa" stroke-width="1"/>
        <!-- Scales detail -->
        <path d="M50 71 Q55 67 60 71" stroke="#10b981" stroke-width="1" opacity="0.5" fill="none"/>
        <path d="M68 65 Q73 61 78 65" stroke="#10b981" stroke-width="1" opacity="0.5" fill="none"/>
        <path d="M90 73 Q95 69 100 73" stroke="#10b981" stroke-width="1" opacity="0.5" fill="none"/>
      </svg>
    </div>
    <pre class="venom-ascii">
   ██╗   ██╗███████╗███╗   ██╗  ██████╗ ███╗   ███╗
   ██║   ██║██╔════╝████╗  ██║ ██╔═══██╗████╗ ████║
   ██║   ██║█████╗  ██╔██╗ ██║ ██║   ██║██╔████╔██║
   ╚██╗ ██╔╝██╔══╝  ██║╚██╗██║ ██║   ██║██║╚██╔╝██║
    ╚████╔╝ ███████╗██║ ╚████║ ╚██████╔╝██║ ╚═╝ ██║
     ╚═══╝  ╚══════╝╚═╝  ╚═══╝  ╚═════╝ ╚═╝     ╚═╝</pre>
    <div class="banner-title">🐍 VULNERABILITY ENUMERATION &amp; NETWORK OPERATIONS MONITOR</div>
    <div class="banner-sub">Penetration Testing &amp; Recon Framework &nbsp;·&nbsp; Developed by Kavi &nbsp;·&nbsp; v{VERSION}</div>
    <a class="banner-target" href="https://{ctx.target}" target="_blank" rel="noopener">
      🎯 {ctx.target}
    </a>
    <div style="color:var(--muted);font-size:11px;margin-top:8px">
      🖥️ Target IP:
      <a class="ip-link" href="https://{_get_target_ip(ctx.target)}" target="_blank" rel="noopener"
         title="Open target IP in browser">{_get_target_ip(ctx.target)}</a>
      &nbsp;|&nbsp;
      ⏱️ Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
      ⏳ Duration: {mins}m {secs}s
    </div>
  </div>
</div>

<!-- ═══════════════════════ SCAN OVERVIEW ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">📊</span> SCAN OVERVIEW</div>
</div>
<div class="grid-2 reveal">
  <div class="card">
    <div class="label">🎯 Target Domain</div>
    <div class="value">
      <a href="https://{ctx.target}" target="_blank" rel="noopener"
         style="color:var(--cyan);text-decoration:none">{ctx.target}</a>
    </div>
  </div>
  <div class="card">
    <div class="label">🌐 Target IP Address</div>
    <div class="value">
      <a class="ip-link" href="https://{_get_target_ip(ctx.target)}" target="_blank" rel="noopener"
         title="Visit target IP">{_get_target_ip(ctx.target)}</a>
    </div>
  </div>
  <div class="card"><div class="label">📁 Output Directory</div><div class="value">{ctx.outdir}</div></div>
  <div class="card"><div class="label">⏳ Scan Duration</div><div class="value">{mins}m {secs}s</div></div>
  <div class="card"><div class="label">🕐 Timestamp</div><div class="value">{ctx.timestamp}</div></div>
  <div class="card"><div class="label">⚙️ Modules Executed</div><div class="value">{TOTAL_STEPS} / {TOTAL_STEPS}</div></div>
</div>

<!-- ═══════════════════════ RECON STATISTICS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">🔭</span> RECON STATISTICS</div>
</div>
<div class="stat-grid reveal">
  <div class="stat-item stat-clickable" onclick="toggleSubPanel()" title="Click to view subdomain list">
    <div class="sv" id="sub-count">{ctx.sub_count}</div>
    <div class="sl">Subdomains ↓</div>
  </div>
  <div class="stat-item"><div class="sv">{ctx.live_count}</div><div class="sl">Live Hosts</div></div>
  <div class="stat-item"><div class="sv">{ctx.open_ports}</div><div class="sl">Open Ports</div></div>
  <div class="stat-item"><div class="sv">{ctx.url_count}</div><div class="sl">Crawled URLs</div></div>
  <div class="stat-item"><div class="sv">{ctx.hist_count}</div><div class="sl">Historical URLs</div></div>
</div>
<!-- Inline subdomain panel -->
<div class="sub-panel reveal" id="sub-panel">
  <div class="sub-panel-head">
    <span>🗺️ Subdomain List — {ctx.sub_count} discovered</span>
    <span style="color:var(--muted);font-size:10px;cursor:pointer" onclick="toggleSubPanel()">✕ Close</span>
  </div>
  <div class="sub-panel-body">
    <div style="display:flex;justify-content:space-between;padding:4px 16px 8px;
                font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;
                border-bottom:1px solid var(--border)">
      <span>Subdomain</span><span>Resolved IP</span>
    </div>
    {sub_iframe_rows}
  </div>
</div>

<!-- ═══════════════════════ VULNERABILITY TOTALS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">🔴</span> VULNERABILITY TOTALS</div>
</div>
<div class="grid-5 reveal">
  <div class="vuln-card vc-critical" onclick="filterFindings('critical');document.getElementById('findings-table').scrollIntoView({{behavior:'smooth'}});" title="Click to view Critical findings">
    <div class="pulse"></div>
    <div style="font-size:22px;margin-bottom:4px">☠️</div>
    <div class="count">{ctx.total_crit}</div><div class="name">Critical</div>
    <div style="font-size:9px;margin-top:6px;opacity:.6">Click to filter ↓</div>
  </div>
  <div class="vuln-card vc-high" onclick="filterFindings('high');document.getElementById('findings-table').scrollIntoView({{behavior:'smooth'}});" title="Click to view High findings">
    <div class="pulse"></div>
    <div style="font-size:22px;margin-bottom:4px">⚠️</div>
    <div class="count">{ctx.total_high}</div><div class="name">High</div>
    <div style="font-size:9px;margin-top:6px;opacity:.6">Click to filter ↓</div>
  </div>
  <div class="vuln-card vc-medium" onclick="filterFindings('medium');document.getElementById('findings-table').scrollIntoView({{behavior:'smooth'}});" title="Click to view Medium findings">
    <div class="pulse"></div>
    <div style="font-size:22px;margin-bottom:4px">🔶</div>
    <div class="count">{ctx.total_med}</div><div class="name">Medium</div>
    <div style="font-size:9px;margin-top:6px;opacity:.6">Click to filter ↓</div>
  </div>
  <div class="vuln-card vc-low" onclick="filterFindings('low');document.getElementById('findings-table').scrollIntoView({{behavior:'smooth'}});" title="Click to view Low findings">
    <div class="pulse"></div>
    <div style="font-size:22px;margin-bottom:4px">🔵</div>
    <div class="count">{ctx.total_low}</div><div class="name">Low</div>
    <div style="font-size:9px;margin-top:6px;opacity:.6">Click to filter ↓</div>
  </div>
  <div class="vuln-card vc-info" onclick="filterFindings('info');document.getElementById('findings-table').scrollIntoView({{behavior:'smooth'}});" title="Click to view Info findings">
    <div class="pulse"></div>
    <div style="font-size:22px;margin-bottom:4px">ℹ️</div>
    <div class="count">{ctx.total_info}</div><div class="name">Info</div>
    <div style="font-size:9px;margin-top:6px;opacity:.6">Click to filter ↓</div>
  </div>
</div>

<!-- ── Overall risk rating bar ── -->
<div class="reveal" style="margin:16px 0;padding:14px 20px;background:var(--bg2);border:1px solid var(--border);border-radius:10px;display:flex;align-items:center;gap:16px;flex-wrap:wrap">
  <span style="color:var(--muted);font-size:12px">🛡️ Overall Risk Rating:</span>
  <span class="risk-badge risk-{risk}">
    {"☠️ " if risk == "CRITICAL" else "⚠️ " if risk == "HIGH" else "🔶 " if risk == "MEDIUM" else "✅ "}{risk}
  </span>
  <span style="color:var(--muted);font-size:12px">Total: <strong style="color:var(--cyan)">{total}</strong> findings across all modules</span>
</div>

<!-- ── Severity bar chart ── -->
<div class="sev-chart reveal">
  <div class="sev-chart-title">📊 Severity Distribution</div>
  <div class="sev-bar-row">
    <span class="sev-bar-label" style="color:var(--critical)">Critical</span>
    <div class="sev-bar-track">
      <div class="sev-bar-fill fill-critical" data-target="{min(100, int(ctx.total_crit / max(total,1) * 100))}"></div>
    </div>
    <span class="sev-bar-count" style="color:var(--critical)">{ctx.total_crit}</span>
  </div>
  <div class="sev-bar-row">
    <span class="sev-bar-label" style="color:var(--high)">High</span>
    <div class="sev-bar-track">
      <div class="sev-bar-fill fill-high" data-target="{min(100, int(ctx.total_high / max(total,1) * 100))}"></div>
    </div>
    <span class="sev-bar-count" style="color:var(--high)">{ctx.total_high}</span>
  </div>
  <div class="sev-bar-row">
    <span class="sev-bar-label" style="color:var(--medium)">Medium</span>
    <div class="sev-bar-track">
      <div class="sev-bar-fill fill-medium" data-target="{min(100, int(ctx.total_med / max(total,1) * 100))}"></div>
    </div>
    <span class="sev-bar-count" style="color:var(--medium)">{ctx.total_med}</span>
  </div>
  <div class="sev-bar-row">
    <span class="sev-bar-label" style="color:var(--low)">Low</span>
    <div class="sev-bar-track">
      <div class="sev-bar-fill fill-low" data-target="{min(100, int(ctx.total_low / max(total,1) * 100))}"></div>
    </div>
    <span class="sev-bar-count" style="color:var(--low)">{ctx.total_low}</span>
  </div>
  <div class="sev-bar-row">
    <span class="sev-bar-label" style="color:var(--info)">Info</span>
    <div class="sev-bar-track">
      <div class="sev-bar-fill fill-info" data-target="{min(100, int(ctx.total_info / max(total,1) * 100))}"></div>
    </div>
    <span class="sev-bar-count" style="color:var(--info)">{ctx.total_info}</span>
  </div>
</div>

<!-- ═══════════════════════ OPEN PORTS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">🔭</span> OPEN PORTS — FULL DETAIL</div>
</div>
<div class="table-wrap reveal">
<table>
  <thead>
    <tr><th>Port</th><th>Risk</th><th>Service</th><th>Vulnerability Details &amp; Possible Attacks</th></tr>
  </thead>
  <tbody>
    {port_rows}
  </tbody>
</table>
</div>

<!-- ═══════════════════════ KEY HIGHLIGHTS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">⚡</span> KEY HIGHLIGHTS</div>
</div>
<div class="reveal">
  {highlight_items}
</div>

<!-- ═══════════════════════ ALL FINDINGS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">☠</span> ALL FINDINGS ({total})</div>
</div>
<div class="filter-tabs reveal">
  <button class="filter-btn active" onclick="filterFindings('all')">All ({total})</button>
  <button class="filter-btn f-critical" onclick="filterFindings('critical')">☠ Critical ({ctx.total_crit})</button>
  <button class="filter-btn f-high"     onclick="filterFindings('high')">⚠ High ({ctx.total_high})</button>
  <button class="filter-btn"            onclick="filterFindings('medium')">● Medium ({ctx.total_med})</button>
  <button class="filter-btn"            onclick="filterFindings('low')">· Low ({ctx.total_low})</button>
  <button class="filter-btn"            onclick="filterFindings('info')">ℹ Info ({ctx.total_info})</button>
</div>
<div class="table-wrap reveal">
<table id="findings-table">
  <thead>
    <tr><th>Severity</th><th>Module</th><th>Finding &amp; Possible Attacks</th><th>Details</th></tr>
  </thead>
  <tbody>
    {finding_rows if finding_rows else "<tr><td colspan='4' class='empty-row'>No findings recorded.</td></tr>"}
  </tbody>
</table>
</div>

<!-- ═══════════════════════ MODULE RESULTS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">🎯</span> MODULE RESULTS — ALL {TOTAL_STEPS} MODULES</div>
</div>
<div class="table-wrap reveal">
<table>
  <thead>
    <tr><th>Module</th><th>Severity</th><th>Findings</th><th>Time</th><th>Command</th><th>Notes</th></tr>
  </thead>
  <tbody>
    {module_rows}
  </tbody>
</table>
</div>

<!-- ═══════════════════════ SCAN DIAGNOSTICS ═══════════════════════ -->
<div class="section reveal">
  <div class="section-title"><span class="icon">🔧</span> SCAN DIAGNOSTICS</div>
</div>
<div class="grid-2 reveal">
  <div class="card">
    <div class="label">⚠ Missing Tools (Skipped)</div>
    <div style="margin-top:8px">{skipped_html}</div>
  </div>
  <div class="card">
    <div class="label">🔴 Scan Errors</div>
    <div style="margin-top:8px">{error_items}</div>
  </div>
</div>

<!-- ── Scan progress ── -->
<div class="scan-progress reveal">
  <div style="display:flex;justify-content:space-between;align-items:center">
    <span style="color:var(--accent);font-weight:bold">Scan Completion</span>
    <span style="color:var(--green);font-weight:bold">100% — {TOTAL_STEPS}/{TOTAL_STEPS} Modules Complete</span>
  </div>
  <div class="progress-bar"><div class="progress-fill"></div></div>
</div>

<!-- ═══════════════════════ KEEP IN TOUCH ═══════════════════════ -->
<div class="contact-card reveal">
  <div class="contact-title">🐍 Keep in Touch</div>
  <div class="contact-sub">Reach out for collaboration, questions, or to report issues with VENOM</div>
  <div class="contact-links">
    <a class="contact-link" href="https://github.com/Kaviprabhu3412" target="_blank" rel="noopener">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M12 0C5.37 0 0 5.37 0 12c0 5.3 3.44 9.8 8.2 11.38.6.11.82-.26.82-.58v-2.03c-3.34.72-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.74.08-.73.08-.73 1.2.08 1.84 1.24 1.84 1.24 1.07 1.83 2.8 1.3 3.49 1 .11-.78.42-1.3.76-1.6-2.67-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.14-.3-.54-1.52.11-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 3-.4c1.02.01 2.04.14 3 .4 2.28-1.55 3.29-1.23 3.29-1.23.65 1.66.25 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.83.58C20.57 21.8 24 17.3 24 12c0-6.63-5.37-12-12-12z"/></svg>
      GitHub
    </a>
    <a class="contact-link" href="mailto:kavi@example.com">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
      Email
    </a>
    <a class="contact-link" href="https://in.linkedin.com/in/kaviprabhu-ranganathan-68463a331" target="_blank" rel="noopener">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M20.45 20.45h-3.55v-5.57c0-1.33-.03-3.04-1.85-3.04-1.85 0-2.14 1.45-2.14 2.94v5.67H9.36V9h3.41v1.56h.05c.47-.9 1.63-1.85 3.35-1.85 3.58 0 4.24 2.36 4.24 5.43v6.31zM5.34 7.43a2.06 2.06 0 1 1 0-4.12 2.06 2.06 0 0 1 0 4.12zm1.78 13.02H3.56V9h3.56v11.45zM22.22 0H1.77C.79 0 0 .77 0 1.73v20.54C0 23.23.79 24 1.77 24h20.45c.98 0 1.78-.77 1.78-1.73V1.73C24 .77 23.2 0 22.22 0z"/></svg>
      LinkedIn
    </a>
    <a class="contact-link" href="https://www.instagram.com/sudha_rangs/?__d=1%2B" target="_blank" rel="noopener">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M18.24 3H21.5l-7.19 8.22L22.75 21h-6.63l-5.18-6.77L4.6 21H1.33l7.68-8.78L1.5 3h6.8l4.68 6.12L18.24 3zm-1.15 16.17h1.85L7.05 4.87H5.07l12.02 14.3z"/></svg>
      X / Twitter
    </a>
  </div>
</div>

<!-- ═══════════════════════ FOOTER ═══════════════════════ -->
  <footer class="reveal">
  <div style="font-size:20px;margin-bottom:8px">🐍</div>
  <p><strong>VENOM</strong> — Vulnerability Enumeration &amp; Network Operations Monitor &nbsp;·&nbsp; v{VERSION}</p>
  <p style="margin-top:6px;color:var(--accent);font-weight:bold">Developed by Kavi &nbsp;·&nbsp; For authorized use only</p>
  <p style="margin-top:4px;color:var(--muted);font-size:10px">Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
  <p class="quote">"The snake does not announce its presence. Neither should a skilled pentester."</p>
  <p style="margin-top:10px;color:rgba(100,116,139,.5);font-size:10px">
    ⚠ This report is confidential. For authorized penetration testing only.
    All findings should be remediated before public deployment.
  </p>
</footer>
</div>

<script>
// ── Mouse glow follow effect ──
const glow = document.createElement('div');
glow.style.cssText = 'position:fixed;pointer-events:none;width:400px;height:400px;border-radius:50%;background:radial-gradient(circle,rgba(167,139,250,.06) 0%,transparent 70%);transform:translate(-50%,-50%);z-index:0;transition:opacity .3s;';
document.body.appendChild(glow);
document.addEventListener('mousemove', e => {{
  glow.style.left = e.clientX + 'px';
  glow.style.top  = e.clientY + 'px';
}});

// ── Filter findings ──
function filterFindings(sev) {{
  const rows = document.querySelectorAll('#findings-table tbody tr');
  rows.forEach(r => {{
    const badge = r.querySelector('.badge');
    if (!badge) return;
    const rowSev = badge.textContent.trim().toLowerCase();
    r.style.display = (sev === 'all' || rowSev === sev) ? '' : 'none';
  }});
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
}}

// ── Toggle subdomain inline panel ──
function toggleSubPanel() {{
  const panel = document.getElementById('sub-panel');
  panel.classList.toggle('open');
}}

// ── Scroll-reveal ──
const revealObserver = new IntersectionObserver((entries) => {{
  entries.forEach(e => {{
    if (e.isIntersecting) {{
      e.target.classList.add('visible');
      revealObserver.unobserve(e.target);
    }}
  }});
}}, {{ threshold: 0.08 }});
document.querySelectorAll('.reveal').forEach(el => revealObserver.observe(el));

// ── Finding row click → detail toast ──
document.addEventListener('click', e => {{
  const row = e.target.closest('#findings-table tbody tr');
  if (!row) return;
  const cells = row.querySelectorAll('td');
  if (cells.length < 4) return;
  const sev    = cells[0].textContent.trim();
  const mod    = cells[1].textContent.trim();
  const title  = cells[2].innerText.split('\\n')[0].trim();
  const detail = cells[3].textContent.trim();
  let toast = document.getElementById('venom-toast');
  if (!toast) {{
    toast = document.createElement('div');
    toast.id = 'venom-toast';
    toast.style.cssText = 'position:fixed;bottom:24px;right:24px;max-width:380px;background:#0a0a1a;border:1px solid #a78bfa;border-radius:10px;padding:16px 20px;z-index:9999;box-shadow:0 0 30px rgba(167,139,250,.3);font-family:Courier New,monospace;font-size:12px;color:#e2e8f0;transition:opacity .3s;';
    document.body.appendChild(toast);
  }}
  toast.innerHTML = `
    <div style="color:#a78bfa;font-size:10px;text-transform:uppercase;letter-spacing:2px;margin-bottom:8px">⚡ Finding Detail</div>
    <div style="margin-bottom:4px"><span style="color:#64748b">Severity:</span> <strong>${{sev}}</strong></div>
    <div style="margin-bottom:4px"><span style="color:#64748b">Module:</span> ${{mod}}</div>
    <div style="margin-bottom:8px"><span style="color:#64748b">Finding:</span> ${{title}}</div>
    ${{detail !== '—' ? `<div style="color:#94a3b8;font-size:11px;border-top:1px solid #1e1e35;padding-top:8px">${{detail}}</div>` : ''}}
    <div style="text-align:right;margin-top:10px"><span style="color:#64748b;font-size:10px;cursor:pointer" onclick="this.closest('#venom-toast').style.opacity='0'">✕ close</span></div>
  `;
  toast.style.opacity = '1';
  setTimeout(() => {{ if(toast) toast.style.opacity = '0'; }}, 7000);
}});

// ── DOMContentLoaded animations ──
document.addEventListener('DOMContentLoaded', () => {{
  // Count-up vuln cards
  document.querySelectorAll('.vuln-card .count').forEach(el => {{
    const target = parseInt(el.textContent) || 0;
    if (target === 0) return;
    let current = 0;
    const step  = Math.max(1, Math.ceil(target / 30));
    const timer = setInterval(() => {{
      current = Math.min(current + step, target);
      el.textContent = current;
      if (current >= target) clearInterval(timer);
    }}, 40);
  }});

  // Count-up stat items
  document.querySelectorAll('.stat-item .sv').forEach(el => {{
    const target = parseInt(el.textContent) || 0;
    if (target === 0) return;
    let current = 0;
    const step  = Math.max(1, Math.ceil(target / 25));
    const timer = setInterval(() => {{
      current = Math.min(current + step, target);
      el.textContent = current;
      if (current >= target) clearInterval(timer);
    }}, 50);
  }});

  // Severity bar chart animation
  setTimeout(() => {{
    document.querySelectorAll('.sev-bar-fill').forEach(el => {{
      const t = el.getAttribute('data-target') || '0';
      el.style.width = t + '%';
    }});
  }}, 400);

  // Button hover color transition per severity class
  document.querySelectorAll('.filter-btn').forEach(btn => {{
    btn.addEventListener('mouseover', function() {{
      this.style.transition = 'all .25s cubic-bezier(.22,.61,.36,1)';
    }});
  }});

  // Table row click cursor
  document.querySelectorAll('#findings-table tbody tr').forEach(r => {{
    r.style.cursor = 'pointer';
    r.title = 'Click to view detail';
  }});
}});
</script>
</body>
</html>"""

    path.write_text(html, encoding="utf-8")
    return path

# ══════════════════════════════════════════════════════════════════════════════
#  VULNERABILITIES.TXT — quick reference list
# ══════════════════════════════════════════════════════════════════════════════
def write_vuln_list(ctx: ScanState) -> Path:
    path = ctx.f("VULNERABILITIES.txt")
    lines = [
        "VENOM — VULNERABILITY LIST",
        f"Target: {ctx.target}  |  Date: {ctx.timestamp}",
        "═" * 60, ""
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        relevant = [f for f in ctx.all_findings if f.severity == sev]
        if relevant:
            lines.append(f"── {sev} ({len(relevant)}) " + "─" * 40)
            for f in relevant:
                lines.append(f"  [{f.module}] {f.title}")
                if f.detail:
                    lines.append(f"    → {f.detail[:100]}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN SCAN RUNNER
# ══════════════════════════════════════════════════════════════════════════════
def run_scan(target: str) -> None:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir    = Path(f"{target}_venom_{timestamp}")
    outdir.mkdir(parents=True, exist_ok=True)
    operator  = f"{getpass.getuser()}@{socket.gethostname()}"

    ctx = ScanState(
        target    = target,
        outdir    = outdir,
        timestamp = timestamp,
        operator  = operator,
        start_time= time.time(),
    )

    # Boot screen
    print_banner()
    print_quote()
    print_preflight()

    # Resolve IP
    try:
        ip = socket.gethostbyname(target)
        _log_ok(f"Target resolved: {target} → {ip}")
    except socket.gaierror:
        _log_warn(f"Could not resolve {target} — proceeding anyway")
    console.print("")

    # Target header
    console.print(f"   [bold magenta]╔══════════════════════════════════════════════════════════════════════════╗[/]")
    console.print(f"   [bold magenta]║[/]  [bold green]🐍  TARGET ACQUIRED — VENOM INITIALIZING[/]")
    console.print(f"   [bold magenta]╠══════════════════════════════════════════════════════════════════════════╣[/]")
    for label, val in [
        ("Target:",    target),
        ("Output dir:",str(outdir) + "/"),
        ("Started:",   datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("Operator:",  operator),
        ("Modules:",   f"{TOTAL_STEPS} scan modules"),
    ]:
        console.print(f"   [bold magenta]║[/]  [white]{label:<14}[/]  [cyan]{val:<56}[/][bold magenta]║[/]")
    console.print(f"   [bold magenta]╚══════════════════════════════════════════════════════════════════════════╝[/]")
    console.print("")

    # Run all modules
    for module_fn in ALL_MODULES:
        try:
            module_fn(ctx)
        except KeyboardInterrupt:
            console.print("\n\n   [bold yellow][⚠]  Scan interrupted by user.[/]")
            break
        except Exception as e:
            msg = f"[{module_fn.__name__}] Unhandled error: {e}"
            ctx.errors.append(msg)
            _log_err(msg)

    # Final terminal report
    print_final_report(ctx)

    # Write output files
    _log_info("Writing reports ...")
    txt_path  = write_txt_report(ctx)
    json_path = write_json_report(ctx)
    html_path = write_html_report(ctx)
    vuln_path = write_vuln_list(ctx)

    elapsed   = time.time() - ctx.start_time
    mins, secs= divmod(int(elapsed), 60)

    # Final footer
    console.print(f"   [bold magenta]╔══════════════════════════════════════════════════════════════════════════╗[/]")
    console.print(f"   [bold magenta]║[/]  [bold green]🐍  VENOM SCAN COMPLETE — THE COBRA HAS STRUCK[/]")
    console.print(f"   [bold magenta]╠══════════════════════════════════════════════════════════════════════════╣[/]")
    for label, val in [
        ("Report (TXT):",  str(txt_path)),
        ("Report (JSON):", str(json_path)),
        ("Report (HTML):", str(html_path)),
        ("Vuln list:",     str(vuln_path)),
        ("Artifacts:",     str(outdir) + "/"),
        ("Duration:",      f"{mins}m {secs}s"),
    ]:
        console.print(f"   [bold magenta]║[/]  [white]{label:<14}[/]  [cyan]{val[:57]}[/][bold magenta]║[/]")
    console.print(f"   [bold magenta]╚══════════════════════════════════════════════════════════════════════════╝[/]")
    console.print("")
    console.print(f'   [dim italic]"The only truly secure system is one powered off, cast in concrete,[/]')
    console.print(f'   [dim italic] and sealed in a lead-lined room with armed guards." — Gene Spafford[/]')
    console.print("")
    console.print(f"   [dim]VENOM v{VERSION} — scan complete at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/]")
    console.print(f"   [dim]Developed by Kavi  ·  Authorized use only[/]")
    console.print("")

# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════
def main() -> None:
    print_banner()
    print_quote()

    if len(sys.argv) < 2:
        console.print(f"   [bold red][ ERROR ][/]  No target specified.\n")
        console.print(f"   [bold magenta]{'═' * 76}[/]")
        console.print(f"   [bold white]Usage   :[/]  [bold cyan]python3 venom.py[/] [cyan]<target-domain>[/]")
        console.print(f"   [bold white]Example :[/]  [bold cyan]python3 venom.py[/] [cyan]example.com[/]")
        console.print(f"   [bold magenta]{'═' * 76}[/]")
        console.print(f"   [dim]Tip: Run as root/sudo for full Nmap privileged scans.[/]")
        console.print(f"   [dim]The cobra requires a target. Give it one.[/]\n")
        sys.exit(1)

    target = sys.argv[1].strip().lstrip("https://").lstrip("http://").rstrip("/")
    if not target:
        console.print("   [bold red]Invalid target.[/]")
        sys.exit(1)

    run_scan(target)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n\n   [bold yellow][⚠]  Interrupted by user. Goodbye.[/]\n")
        sys.exit(0)
