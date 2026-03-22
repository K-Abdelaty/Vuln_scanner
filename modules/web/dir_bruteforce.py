import requests
import concurrent.futures
from urllib.parse import urljoin
import urllib3

# Suppress warnings for insecure requests (e.g., self-signed certificates)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def brute_force_directories(url, wordlist_path, num_threads=10):
    """
    Brute-forces directories and files on a web server using a wordlist.
    Returns a list of discovered URLs and their HTTP status codes.
    """
    # Ensure URL has a scheme protocol (HTTP/HTTPS)
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'http://' + url
        
    # Ensure URL has a trailing slash for proper urljoin
    if not url.endswith('/'):
        url += '/'
        
    try:
        # Load the wordlist
        with open(wordlist_path, 'r', encoding='utf-8') as f:
            words = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except FileNotFoundError:
        return {"error": f"Wordlist not found at '{wordlist_path}'"}
    except Exception as e:
        return {"error": f"Failed to read wordlist: {e}"}
        
    results = []
    
    # Define the worker function that tests each word
    def check_url(word):
        target_url = urljoin(url, word)
        try:
            # Send GET request. timeout=5 prevents hanging. 
            # verify=False ignores SSL errors.
            # allow_redirects=False lets us capture 301/302 codes properly without following them blindly.
            response = requests.get(
                target_url, 
                timeout=5, 
                verify=False, 
                allow_redirects=False
            )
            
            # Common status codes that indicate the directory/file might exist or is interesting:
            # 200 (OK), 301/302 (Redirect), 401 (Unauthorized), 403 (Forbidden), 500 (Server Error)
            # 404 (Not Found) means it does not exist, so we skip it.
            if response.status_code != 404:
                return {
                    "url": target_url, 
                    "status": response.status_code
                }
        except requests.RequestException:
            pass # Ignore connection timeouts or errors for individual requests
            
        return None
        
    # Use ThreadPoolExecutor to run tasks concurrently
    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
        # Submit all tasks
        future_to_word = {executor.submit(check_url, word): word for word in words}
        
        # Collect results as they complete
        for future in concurrent.futures.as_completed(future_to_word):
            result = future.result()
            if result:
                results.append(result)
                
    # Sort results by status code and then alphabetically for a cleaner output
    results.sort(key=lambda x: (x['status'], x['url']))
                
    return results

if __name__ == "__main__":
    # A quick local test if the script is run directly
    test_url = "http://example.com"
    # Using a dummy wordlist for testing
    import tempfile
    import os
    
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as temp:
        temp.write("admin\nlogin\nhidden_dir")
        temp_path = temp.name
        
    print(f"Testing {test_url} with a sample wordlist...")
    found = brute_force_directories(test_url, temp_path, num_threads=5)
    for entry in found:
        print(f"[{entry['status']}] {entry['url']}")
        
    os.remove(temp_path)
