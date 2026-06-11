"""
Blacklist Check
Checks URLs against a local blacklist of known phishing domains.
"""

import os
from urllib.parse import urlparse

def load_blacklist():
    """Load blacklist from data/blacklist.txt file."""
    blacklist_file = os.path.join('data', 'blacklist.txt')
    blacklist = set()
    
    try:
        if os.path.exists(blacklist_file):
            with open(blacklist_file, 'r', encoding='utf-8') as f:
                for line in f:
                    domain = line.strip().lower()
                    if domain and not domain.startswith('#'):
                        blacklist.add(domain)
    except Exception:
        pass  # File doesn't exist or can't be read
    
    return blacklist

def check_blacklist(url):
    """
    Check if URL domain is in the blacklist.
    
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
        
        blacklist = load_blacklist()
        hostname = hostname.lower()
        
        # Check exact match and subdomain matches
        if hostname in blacklist:
            return {
                'status': 'DANGEROUS',
                'message': f'Domain found in blacklist: {hostname}',
                'score': 2
            }
        
        # Check if any parent domain is blacklisted
        parts = hostname.split('.')
        for i in range(1, len(parts)):
            parent_domain = '.'.join(parts[i:])
            if parent_domain in blacklist:
                return {
                    'status': 'DANGEROUS',
                    'message': f'Parent domain in blacklist: {parent_domain}',
                    'score': 2
                }
        
        return {
            'status': 'OK',
            'message': 'Domain not in blacklist',
            'score': 0
        }
        
    except Exception as e:
        return {
            'status': 'SUSPICIOUS',
            'message': f'Error checking blacklist: {str(e)}',
            'score': 1
        }