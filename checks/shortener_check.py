"""
URL Shortener Detection
Identifies known URL shortening services that could hide malicious destinations.
"""

from urllib.parse import urlparse

# Common URL shortening services
URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 't.co', 
    'short.link', 'is.gd', 'buff.ly', 'adf.ly', 'bl.ink',
    'cutt.ly', 'lnkd.in', 'rebrand.ly', 'tiny.cc', 'x.co',
    'smarturl.it', 'hide.me', 'clicky.me', 'bc.vc', 'chilp.it'
}

def check_shortener(url):
    """
    Check if URL uses a known URL shortening service.
    
    Args:
        url (str): The URL to check
        
    Returns:
        dict: Result with status and message
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        if not hostname:
            return {
                'status': 'SUSPICIOUS',
                'message': 'No hostname detected',
                'score': 1
            }
        
        # Check against known shorteners
        hostname = hostname.lower()
        for shortener in URL_SHORTENERS:
            if hostname == shortener or hostname.endswith('.' + shortener):
                return {
                    'status': 'SUSPICIOUS',
                    'message': f'URL shortener detected: {shortener}',
                    'score': 1
                }
        
        return {
            'status': 'OK',
            'message': 'No URL shortener detected',
            'score': 0
        }
        
    except Exception as e:
        return {
            'status': 'SUSPICIOUS',
            'message': f'Error checking URL shortener: {str(e)}',
            'score': 1
        }