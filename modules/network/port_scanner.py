import socket
import concurrent.futures
from rich.progress import Progress

def scan_port(ip, port, timeout=1.0):
    """
    Attempts to connect to a specific port on the target IP.
    Returns the port number if open, otherwise None.
    """
    # Create a new socket object (IPv4, TCP)
    # socket.AF_INET = IPv4 (e.g., 192.168.1.1)
    # socket.SOCK_STREAM = TCP (Reliable, connection-oriented)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    # Set a timeout so we don't wait forever if a port is filtered/firewalled
    s.settimeout(timeout)
    
    try:
        # The connect_ex() function returns 0 if the connection was successful
        # It's essentially attempting the TCP 3-way handshake (SYN, SYN-ACK, ACK)
        result = s.connect_ex((ip, port))
        if result == 0:
            return port
    except Exception:
        pass
    finally:
        # ALWAYS close the connection so we don't leave raw sockets hanging open on our machine
        s.close()
        
    return None

def run_port_scan(target_ip, ports_to_scan, max_threads=100):
    """
    Manages the multi-threaded scanning of multiple ports.
    """
    open_ports = []
    
    # Threadpoolexecutor to scan multiple ports at once 
    with Progress() as progress:
        task = progress.add_task("[green]Scanning ports...", total=len(ports_to_scan))
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            # Create a dictionary mapping the "future" (the thread) to the port it's checking
            future_to_port = {executor.submit(scan_port, target_ip, port): port for port in ports_to_scan}
            
            # As each thread finishes checking its port, process the result
            for future in concurrent.futures.as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    is_open = future.result()
                    if is_open:
                        open_ports.append(is_open)
                except Exception as exc:
                    pass
                finally:
                    #update the progress bar 
                    progress.advance(task)
    # output the list of ports starting with the lowest port number
    return sorted(open_ports)
