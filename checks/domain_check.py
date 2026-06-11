"""
Suspicious Domain Detection
Detects misspelled or lookalike domains commonly used in phishing.
"""

import re
from urllib.parse import urlparse

# Common legitimate domains that are often spoofed
LEGITIMATE_DOMAINS = {
    'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
    'apple.com', 'twitter.com', 'instagram.com', 'linkedin.com',
    'youtube.com', 'netflix.com', 'paypal.com', 'ebay.com',
    'github.com', 'stackoverflow.com', 'reddit.com', 'wikipedia.org'
}

# Suspicious patterns in domains
SUSPICIOUS_PATTERNS = [
    r'[0-9]+',  # Numbers in domain
    r'[_-]{2,}',  # Multiple consecutive hyphens or underscores
    r'(login|signin|secure|account|verify|update|confirm)',  # Phishing keywords
    r'(paypa1|g00gle|facebok|amazom|micr0soft)',  # Common typos
]

def check_domain(url):
    """
    Check for suspicious domain patterns and typosquatting.
    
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
        
        hostname = hostname.lower()
        
        # Check for suspicious patterns
        for pattern in SUSPICIOUS_PATTERNS:
            if re.search(pattern, hostname):
                return {
                    'status': 'SUSPICIOUS',
                    'message': f'Suspicious domain pattern detected',
                    'score': 1
                }
        
        # Check for potential typosquatting
        for legitimate in LEGITIMATE_DOMAINS:
            # Simple Levenshtein distance check
            if is_similar_domain(hostname, legitimate):
                return {
                    'status': 'SUSPICIOUS',
                    'message': f'Potential typosquatting of {legitimate}',
                    'score': 1
                }
        
        # Check for excessive subdomains (more than 3 levels)
        if hostname.count('.') > 3:
            return {
                'status': 'SUSPICIOUS',
                'message': 'Excessive subdomains detected',
                'score': 1
            }
        
        return {
            'status': 'OK',
            'message': 'Domain appears legitimate',
            'score': 0
        }
        
    except Exception as e:
        return {
            'status': 'SUSPICIOUS',
            'message': f'Error checking domain: {str(e)}',
            'score': 1
        }

def is_similar_domain(domain, legitimate):
    """
    Check if domain is suspiciously similar to a legitimate domain.
    Uses simple character substitution detection.
    """
    if domain == legitimate:
        return False
    
    # Remove common TLD and compare base domain
    domain_base = domain.split('.')[0] if '.' in domain else domain
    legit_base = legitimate.split('.')[0] if '.' in legitimate else legitimate
    
    # Check for common character substitutions
    substitutions = {
        'o': '0', 'i': '1', 'l': '1', 'e': '3', 'a': '@',
        '0': 'o', '1': 'i', '1': 'l', '3': 'e', '@': 'a'
    }
    
    for char, replacement in substitutions.items():
        if domain_base == legit_base.replace(char, replacement):
            return True
    
    # Check for missing characters (simple case)
    if len(domain_base) == len(legit_base) - 1:
        for i in range(len(legit_base)):
            if legit_base[:i] + legit_base[i+1:] == domain_base:
                return True
    
    return False