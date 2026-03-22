import requests
import urllib3

# Suppress warnings for insecure requests (e.g., self-signed certificates)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def analyze_headers(url):
    """
    Fetches the HTTP headers from a URL and checks for common security headers.
    Returns a dictionary of present and missing headers.
    """
    # Define a list of important security headers we want to check
    security_headers = {
        'Strict-Transport-Security': 'Enforces HTTPS (HSTS)',
        'Content-Security-Policy': 'Prevents Cross-Site Scripting (XSS) and data injection',
        'X-Frame-Options': 'Protects against clickjacking',
        'X-Content-Type-Options': 'Prevents MIME-sniffing',
        'Referrer-Policy': 'Controls how much referrer information is included with requests'
    }
    
    # Ensure URL has a scheme protocol (HTTP/HTTPS)
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'http://' + url
        
    results = {
        'present': {},
        'missing': []
    }
    
    try:
        # Send a GET request to the target URL
        response = requests.get(url, timeout=5, verify=False)
        headers = response.headers
        
        # Check the received headers against our security_headers list
        for header, description in security_headers.items():
            if header in headers:
                results['present'][header] = headers[header] # Found it!
            elif header.lower() in [h.lower() for h in headers.keys()]:
                # Sometimes headers are lowercase (e.g., x-frame-options)
                # We need to find the exact key in the headers dictionary 
                actual_header_key = next(h for h in headers.keys() if h.lower() == header.lower())
                results['present'][header] = headers[actual_header_key]
            else:
                results['missing'].append({
                    'header': header,
                    'description': description
                })
                
        return results
        
    except requests.RequestException as e:
        # If the connection fails, return the error
        return {"error": str(e)}
