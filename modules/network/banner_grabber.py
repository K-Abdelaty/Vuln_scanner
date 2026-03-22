import socket

def grab_banner(ip, port, timeout=2.0):
    """
    Connects to an open port and attempts to read its welcome banner.
    This helps identify the service running on the port (e.g., SSH, FTP, HTTP).
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        
        # some ports don't greet when connected so a message must be sent first to receive something
        if port in [80, 443, 8080]:
            s.send(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
            
        # Receive a max of 1024 bytes of the banner
        banner = s.recv(1024).decode(errors='ignore').strip()
        s.close()
        
        if banner:
            # Clean up the banner display and take only the first line
            return banner.split('\n')[0].strip()
            
    except Exception:
        pass
        
    return "Unknown Service"
