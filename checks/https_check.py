"""
HTTPS Check
Detects URLs using insecure HTTP instead of HTTPS.
"""

from urllib.parse import urlparse

def check_https(url):
    """
    Check if URL uses HTTPS or insecure HTTP.
    
    Args:
        url (str): The URL to check
        
    Returns:
        dict: Result with status and message
    """
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        
        if scheme == 'https':
            return {
                'status': 'OK',
                'message': 'HTTPS detected',
                'score': 0
            }
        elif scheme == 'http':
            return {
                'status': 'SUSPICIOUS',
                'message': 'Insecure HTTP detected',
                'score': 1
            }
        else:
            return {
                'status': 'SUSPICIOUS',
                'message': f'Unknown scheme: {scheme}',
                'score': 1
            }
            
    except Exception as e:
        return {
            'status': 'SUSPICIOUS',
            'message': f'Error checking HTTPS: {str(e)}',
            'score': 1
        }