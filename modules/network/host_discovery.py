import ipaddress
import concurrent.futures
from rich.progress import Progress
import platform
import subprocess
import os
import ctypes

def is_admin():
    try:
        if platform.system().lower() == 'windows':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except Exception:
        return False

# We wrap scapy import in a try-except to handle environments where it might not be installed properly
try:
    from scapy.all import IP, ICMP, sr1, conf
    import logging
    # Suppress scapy warnings
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def ping_host_scapy(ip, timeout=1):
    """
    Sends an ICMP Echo Request using Scapy. Requires Admin privileges.
    """
    # Build the packet: IP layer destined for 'ip' stacked with an ICMP layer
    packet = IP(dst=ip)/ICMP()
    # sr1 = Send 1 packet, Receive 1 response
    reply = sr1(packet, timeout=timeout, verbose=0)
    
    if reply is not None:
        return True
    
    return False


def ping_host_os(ip, timeout=1):
    """
    Fallback method using the operating system's native ping command.
    """
    try:
        # Determine the ping argument based on the OS
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        timeout_param = '-w'
        
        # Windows ping timeout is in milliseconds, Linux is seconds
        timeout_val = str(timeout * 1000) if platform.system().lower() == 'windows' else str(timeout)
        
        command = ['ping', param, '1', timeout_param, timeout_val, str(ip)]
        
        # Run the command silently
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return result.returncode == 0
    except Exception:
        return False


def ping_host(ip, timeout=1):
    """
    Attempts to ping a host using Scapy first, ONLY if running as admin. 
    Falls back to OS ping otherwise.
    """
    if SCAPY_AVAILABLE and is_admin():
        try:
            return ping_host_scapy(ip, timeout)
        except Exception:
            pass
            
    # Fallback to standard OS ping
    return ping_host_os(ip, timeout)


def run_host_discovery(network_cidr, max_threads=50):
    """
    Performs a ping sweep over a given network CIDR or single IP.
    """
    live_hosts = []
    
    try:
        # Parse the input as an IPv4 network
        network = ipaddress.ip_network(network_cidr, strict=False)
        # Get all usable hosts in the CIDR (e.g., /24 provides 254 hosts)
        hosts_to_scan = [str(ip) for ip in network.hosts()]
    except ValueError:
        # If the user just provided a single IP "192.168.1.5" instead of CIDR
        hosts_to_scan = [network_cidr]
        
    with Progress() as progress:
        task = progress.add_task(f"[green]Discovering live hosts in {network_cidr}...", total=len(hosts_to_scan))
        
        # Use ThreadPoolExecutor for concurrent pinging
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_ip = {executor.submit(ping_host, ip): ip for ip in hosts_to_scan}
            
            for future in concurrent.futures.as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    is_up = future.result()
                    if is_up:
                        live_hosts.append(ip)
                except Exception:
                    pass
                finally:
                    progress.advance(task)
                    
    # Sort IPs properly
    return sorted(live_hosts, key=lambda ip: ipaddress.IPv4Address(ip))
