#!/usr/bin/env python3
"""
AutoReconX v2.0 – Web Intelligence Scanner (Terminal-Only, Continuous Mode)
===========================================================================
Modular reconnaissance CLI for AUTHORIZED security testing.

- No reports written to disk (TXT/JSON/HTML removed).
- Continuous loop: scans target after target until user exits.
- Clean, readable terminal output via `rich`.

Usage:
    python3 main.py
    python3 main.py example.com           # scan one, then prompt for next
    python3 main.py --quick --no-ports
"""
from __future__ import annotations

import argparse
import sys
import urllib.parse
import warnings

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn,
)
from rich.table import Table

warnings.filterwarnings("ignore")

from modules import resolver, ip_check, cms_detector, scanner, subdomain
from modules.reporting import save_report
from modules.subdomain import DEFAULT_WORDLIST

console = Console()

BANNER = r"""
[bold cyan]
   ___       __         ___                  _  __
  / _ |__ __/ /____    / _ \___ _______  ___| |/_/
 / __ / // / __/ _ \  / , _/ -_) __/ _ \/ _ >  <
/_/ |_\_,_/\__/\___/ /_/|_|\__/\__/\___/\___/_/|_|
[/bold cyan]
   [bold]Web Intelligence Scanner[/bold]  ·  v2.0  ·  [dim]terminal-only · continuous[/dim]
"""

ETHICS = (
    "[bold yellow]⚠  AUTHORIZED USE ONLY[/bold yellow]\n"
    "This tool is for [bold]educational and ethical security testing[/bold].\n"
    "Scan only systems you own or have written permission to test."
)

EXIT_WORDS = {"exit", "quit", "stop", "q"}


def _normalise_domain(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("empty input")
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urllib.parse.urlparse(raw)
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"Could not parse domain from: {raw!r}")
    return host.lower()


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="autoreconx",
        description="AutoReconX v2.0 – Web Intelligence Scanner (authorized use only).",
    )
    p.add_argument("target", nargs="?", default=None,
                   help="Optional first domain/URL. If omitted, you'll be prompted.")
    p.add_argument("-t", "--threads", type=int, default=50,
                   help="Threads for socket scan & subdomain brute-force (default: 50)")
    p.add_argument("--timeout", type=int, default=10,
                   help="HTTP timeout seconds (default: 10)")
    p.add_argument("--no-ports", action="store_true", help="Skip port scan")
    p.add_argument("--no-subs", action="store_true", help="Skip subdomain enum")
    p.add_argument("--no-sublist3r", action="store_true",
                   help="Force wordlist brute-force even if sublist3r is installed")
    p.add_argument("--quick", action="store_true",
                   help="Faster scan: top-100 ports, smaller wordlist")
    p.add_argument("--open", action="store_true",
                   help="One-click: auto-open HTML report in browser after scan")
    p.add_argument("--no-zip", action="store_true",
                   help="Do not bundle the run into a single .zip file")
    return p.parse_args()


def _print_results(domain: str, data: dict) -> None:
    """Render a single target's results to the terminal."""
    res = data.get("resolution", {})
    acc = data.get("accessibility", {})
    srv = data.get("server", {})
    cms = data.get("cms", {})
    ports = data.get("ports", {})
    subs = data.get("subdomains", {})

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", no_wrap=True)
    table.add_column()

    ips = res.get("ips") or []
    table.add_row("Target", domain)
    table.add_row("IP", ", ".join(ips) if ips else f"[red]{res.get('error', 'n/a')}[/red]")
    table.add_row(
        "Accessible via IP",
        "[green]Yes[/green]" if acc.get("accessible_via_ip") else "[red]No[/red]",
    )
    table.add_row("URL Status", str(acc.get("url_status", "n/a")))
    table.add_row("IP Status", str(acc.get("ip_status", "n/a")))
    table.add_row("Same Content", str(acc.get("same_content", "n/a")))
    table.add_row("Server", str(srv.get("server", "Unknown")))
    table.add_row("X-Powered-By", str(srv.get("powered_by", "Unknown")))
    table.add_row("CMS", str(cms.get("name", "Unknown")))

    console.print()
    console.print(Panel(table, title=f"[bold green]Scan Result · {domain}[/bold green]",
                        border_style="green"))

    # Open ports
    open_ports = ports.get("open", []) or []
    if ports.get("scanner") == "skipped":
        console.print("[dim]Open Ports: skipped[/dim]")
    elif not open_ports:
        err = ports.get("error")
        console.print(f"[yellow]Open Ports:[/yellow] none found"
                      + (f" [dim]({err})[/dim]" if err else ""))
    else:
        ptable = Table(title=f"Open Ports ({len(open_ports)})",
                       header_style="bold cyan", border_style="cyan")
        ptable.add_column("Port", justify="right", style="bold")
        ptable.add_column("Service")
        ptable.add_column("Version", style="dim")
        for p in open_ports:
            ptable.add_row(
                str(p.get("port", "")),
                str(p.get("service", "") or ""),
                str(p.get("version", "") or ""),
            )
        console.print(ptable)

    # Subdomains
    found = subs.get("found", []) or []
    if subs.get("source") == "skipped":
        console.print("[dim]Subdomains: skipped[/dim]")
    elif not found:
        err = subs.get("error")
        console.print(f"[yellow]Subdomains:[/yellow] none found"
                      + (f" [dim]({err})[/dim]" if err else ""))
    else:
        stable = Table(title=f"Subdomains ({len(found)}) · source: {subs.get('source','?')}",
                       header_style="bold cyan", border_style="cyan")
        stable.add_column("#", justify="right", style="dim")
        stable.add_column("Subdomain")
        for i, s in enumerate(found, 1):
            stable.add_row(str(i), str(s))
        console.print(stable)


def _scan_target(domain: str, args: argparse.Namespace) -> dict:
    report: dict = {}

    with console.status(f"[cyan]Resolving DNS for {domain}…[/cyan]"):
        report["resolution"] = resolver.resolve(domain)
    primary_ip = (report["resolution"].get("ips") or [None])[0]

    with console.status("[cyan]Checking URL vs IP accessibility…[/cyan]"):
        acc = ip_check.check_accessibility(domain, primary_ip, timeout=args.timeout)
    report["accessibility"] = {k: v for k, v in acc.items() if not k.startswith("_")}

    report["server"] = ip_check.detect_server(acc.get("_url_response", {}))

    with console.status("[cyan]Detecting CMS…[/cyan]"):
        report["cms"] = cms_detector.detect(
            domain, url_response=acc.get("_url_response"), timeout=args.timeout,
        )

    if args.no_ports:
        report["ports"] = {"scanner": "skipped", "open": [], "error": None}
    else:
        top = 100 if args.quick else 1000
        with Progress(
            SpinnerColumn(), TextColumn("[bold]Port scan[/bold]"),
            BarColumn(), TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(), console=console, transient=True,
        ) as progress:
            task = progress.add_task("ports", total=len(scanner.DEFAULT_FALLBACK_PORTS))
            def cb(n=1):
                progress.update(task, advance=n)
            report["ports"] = scanner.scan(
                domain, prefer_nmap=True, top=top,
                threads=args.threads, timeout=1.0, progress_cb=cb,
            )

    if args.no_subs:
        report["subdomains"] = {"source": "skipped", "found": [], "error": None}
    else:
        wordlist = DEFAULT_WORDLIST[:40] if args.quick else None
        total = len(wordlist) if wordlist else len(DEFAULT_WORDLIST)
        with Progress(
            SpinnerColumn(), TextColumn("[bold]Subdomains[/bold]"),
            BarColumn(), TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(), console=console, transient=True,
        ) as progress:
            task = progress.add_task("subs", total=total)
            def cb(n=1):
                progress.update(task, advance=n)
            report["subdomains"] = subdomain.enumerate_subdomains(
                domain, threads=args.threads, wordlist=wordlist,
                use_sublist3r=not args.no_sublist3r, progress_cb=cb,
            )

    return report


def _prompt_next() -> str | None:
    try:
        raw = console.input("\n[bold cyan]Enter next URL (or type 'exit' to stop):[/bold cyan] ")
    except EOFError:
        return None
    raw = raw.strip()
    if not raw or raw.lower() in EXIT_WORDS:
        return None
    return raw


def main() -> int:
    args = _parse_args()
    console.print(Panel.fit(BANNER, border_style="cyan"))
    console.print(Panel(ETHICS, border_style="yellow"))

    pending: str | None = args.target

    while True:
        if pending is None:
            pending = _prompt_next()
            if pending is None:
                console.print("\n[green]Goodbye.[/green]")
                return 0

        try:
            domain = _normalise_domain(pending)
        except ValueError as e:
            console.print(f"[bold red]Input error:[/bold red] {e}")
            pending = None
            continue

        try:
            data = _scan_target(domain, args)
            _print_results(domain, data)
            files = save_report(
                domain, data,
                make_zip=not args.no_zip,
                auto_open=args.open,
            )
            console.print("\n[bold green]✓ Report saved:[/bold green]")
            for kind, path in files.items():
                label = "ZIP ⬇" if kind == "zip" else kind.upper()
                style = "bold magenta" if kind == "zip" else "cyan"
                console.print(f"   [{style}]{label:<6}[/{style}] {path}")
            if "zip" in files:
                console.print(
                    f"\n[bold magenta]One-click download:[/bold magenta] "
                    f"open the file above to share/download the full run."
                )
        except KeyboardInterrupt:
            console.print("\n[yellow]Scan interrupted.[/yellow]")
        except Exception as e:
            console.print(f"[bold red]Scan failed:[/bold red] {e}")

        pending = None  # force prompt for next target


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/yellow]")
        sys.exit(130)
