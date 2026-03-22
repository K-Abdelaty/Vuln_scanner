import click
from rich.console import Console
from rich.table import Table

console = Console()

@click.group()
def cli():
    """VulnScan - A modular vulnerability assessment tool."""
    pass

from modules.network.port_scanner import run_port_scan
from modules.network.banner_grabber import grab_banner
from modules.network.host_discovery import run_host_discovery
from modules.web.header_scanner import analyze_headers
from modules.web.dir_bruteforce import brute_force_directories
from utils.exporter import export_json

@cli.command()
@click.argument('target')
@click.option('--export', is_flag=True, help='Export results to a JSON file in the reports directory')
def discover(target, export):
    """Discover live hosts on a network CIDR (e.g., 192.168.1.0/24) via Ping Sweep."""
    console.print(f"[bold blue]Starting host discovery against {target}...[/bold blue]")
    
    live_hosts = run_host_discovery(target)
    
    if not live_hosts:
        console.print("[bold red]No live hosts found or permission denied (try running as Administrator for scapy).[/bold red]")
    else:
        console.print(f"\n[bold green]Discovery Complete! Found {len(live_hosts)} live hosts:[/bold green]")
        for host in live_hosts:
            console.print(f"[bold green]+ {host}[/bold green]")
            
        if export:
            filepath = export_json({"live_hosts": live_hosts}, target, scan_type="discovery")
            console.print(f"\n[bold yellow]Results saved to:[/bold yellow] {filepath}")

@cli.command()
@click.argument('target')
@click.option('--ports', '-p', default='1-1024', help='Port range to scan (e.g., 80,443 or 1-1000)')
@click.option('--export', is_flag=True, help='Export results to a JSON file in the reports directory')
def network(target, ports, export):
    """Scan a target IP or domain for open ports and services."""
    console.print(f"[bold blue]Starting network scan against {target} on ports {ports}...[/bold blue]")
    
    port_list = []
    if '-' in ports:
        try:
            start, end = map(int, ports.split('-'))
            port_list = list(range(start, end + 1))
        except ValueError:
            console.print("[bold red]Invalid port range format.[/bold red]")
            return
    elif ',' in ports:
        port_list = [int(p) for p in ports.split(',')]
    else:
        port_list = [int(ports)]
        
    console.print(f"[*] Targeting IP: [bold yellow]{target}[/bold yellow]")
    
    open_ports = run_port_scan(target, port_list)
    results_data = []
    
    if not open_ports:
        console.print("[bold red]No open ports found.[/bold red]")
    else:
        console.print(f"\n[bold green]Scan Complete! Found {len(open_ports)} open ports:[/bold green]")
        
        table = Table(title=f"Scan Results for {target}")
        table.add_column("Port", justify="right", style="cyan", no_wrap=True)
        table.add_column("State", style="green")
        table.add_column("Service Banner", style="magenta")
        
        with console.status("[bold yellow]Grabbing service banners...[/bold yellow]"):
            for port in open_ports:
                banner = grab_banner(target, port)
                table.add_row(str(port), "OPEN", banner)
                
                # Append for JSON export
                results_data.append({
                    "port": port,
                    "state": "OPEN",
                    "banner": banner
                })
                
        console.print(table)
        
        if export:
            filepath = export_json(results_data, target, scan_type="network")
            console.print(f"\n[bold yellow]Results saved to:[/bold yellow] {filepath}")

@cli.command()
@click.argument('url')
@click.option('--wordlist', '-w', default='wordlists/common_dirs.txt', help='Path to wordlist for directory brute-forcing')
@click.option('--threads', '-t', default=10, type=int, help='Number of concurrent threads for directory scanning')
@click.option('--export', is_flag=True, help='Export results to a JSON file in the reports directory')
def web(url, wordlist, threads, export):
    """Scan a target URL for basic web vulnerabilities."""
    console.print(f"[bold green]Starting web scan against {url}...[/bold green]")
    
    # 1. Header Scanning
    console.print("\n[bold yellow]Analyzing Security Headers...[/bold yellow]")
    header_results = analyze_headers(url)
    
    if "error" in header_results:
        console.print(f"[bold red]Failed to scan headers:[/bold red] {header_results['error']}")
    else:
        # Print present headers
        console.print("[bold green]Present Security Headers:[/bold green]")
        for header, value in header_results.get('present', {}).items():
            console.print(f"  [cyan]{header}[/cyan]: {value}")
            
        # Print missing headers
        console.print("\n[bold red]Missing Security Headers:[/bold red]")
        for item in header_results.get('missing', []):
            console.print(f"  [red]- {item['header']}[/red]: {item['description']}")
            
    # 2. Directory Brute Forcing
    console.print(f"\n[bold yellow]Starting Directory Brute-Forcing using {threads} threads...[/bold yellow]")
    dir_results = brute_force_directories(url, wordlist, num_threads=threads)
    
    if isinstance(dir_results, dict) and "error" in dir_results:
         console.print(f"[bold red]Directory brute-forcing error:[/bold red] {dir_results['error']}")
    elif not dir_results:
         console.print("[bold red]No directories or files found.[/bold red]")
    else:
        console.print(f"\n[bold green]Found {len(dir_results)} accessible paths:[/bold green]")
        
        table = Table(title=f"Directory Scan Results for {url}")
        table.add_column("Status Code", justify="right", style="cyan", no_wrap=True)
        table.add_column("URL", style="green")
        
        for entry in dir_results:
            # Color code based on status code
            status_style = "green" if entry['status'] in [200, 301, 302] else "magenta"
            table.add_row(f"[{status_style}]{entry['status']}[/]", entry['url'])
            
        console.print(table)
        
    if export:
        results_to_export = {
            "headers": header_results,
            "directories": dir_results
        }
        # Clean URL for filename
        clean_target = url.replace('https://', '').replace('http://', '').split('/')[0]
        filepath = export_json(results_to_export, clean_target, scan_type="web")
        console.print(f"\n[bold yellow]Results saved to:[/bold yellow] {filepath}")

if __name__ == '__main__':
    cli()
