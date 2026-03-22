import json
from datetime import datetime
import os

def export_json(data, target, scan_type="network"):
    """
    Exports scan results to a JSON file in the 'reports' directory.
    """
    # Create reports directory if it doesn't exist
    reports_dir = os.path.join(os.getcwd(), 'reports')
    os.makedirs(reports_dir, exist_ok=True)
    
    # Generate timestamp for the filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Sanitize target name for filename
    safe_target = target.replace('/', '_').replace(':', '_')
    filename = f"{scan_type}_scan_{safe_target}_{timestamp}.json"
    filepath = os.path.join(reports_dir, filename)
    
    # Format the report wrapper
    report = {
        "metadata": {
            "target": target,
            "scan_type": scan_type,
            "timestamp": datetime.now().isoformat()
        },
        "results": data
    }
    
    # Write to file
    with open(filepath, 'w') as f:
        json.dump(report, f, indent=4)
        
    return filepath
