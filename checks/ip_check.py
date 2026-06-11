"""
IP-based URL Detection
Detects URLs that use raw IP addresses instead of domain names.
"""

import re
from urllib.parse import urlparse

def check_ip_url(url):
    """
    Check if URL uses an IP address instead of a domain name.
    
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
        
        # IPv4 pattern
        ipv4_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        
        # IPv6 pattern (simplified)
        ipv6_pattern = r'^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
        
        if re.match(ipv4_pattern, hostname) or re.match(ipv6_pattern, hostname):
            return {
                'status': 'DANGEROUS',
                'message': 'IP-based URL detected',
                'score': 2
            }
        
        return {
            'status': 'OK',
            'message': 'Domain-based URL',
            'score': 0
        }
        
    except Exception as e:
        return {
            'status': 'SUSPICIOUS',
            'message': f'Error parsing URL: {str(e)}',
            'score': 1
        }