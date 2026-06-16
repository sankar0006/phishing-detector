"""
Suspicious Domain Detection
Detects misspelled or lookalike domains commonly used in phishing.
Enhanced to better distinguish legitimate vs suspicious domains.
"""

import re
from urllib.parse import urlparse
from difflib import SequenceMatcher

# Comprehensive list of legitimate domains
LEGITIMATE_DOMAINS = {
    # Major search engines
    'google.com', 'bing.com', 'yahoo.com', 'duckduckgo.com', 'baidu.com',
    
    # Social media
    'facebook.com', 'instagram.com', 'twitter.com', 'x.com', 'linkedin.com', 
    'tiktok.com', 'snapchat.com', 'pinterest.com', 'reddit.com', 'tumblr.com',
    
    # E-commerce
    'amazon.com', 'ebay.com', 'alibaba.com', 'shopify.com', 'etsy.com',
    'walmart.com', 'target.com', 'flipkart.com', 'myntra.com', 'ajio.com',
    
    # Technology companies
    'microsoft.com', 'apple.com', 'ibm.com', 'oracle.com', 'salesforce.com',
    'adobe.com', 'nvidia.com', 'intel.com', 'amd.com', 'hp.com', 'dell.com',
    
    # Development platforms
    'github.com', 'gitlab.com', 'stackoverflow.com', 'npmjs.com', 'pypi.org',
    
    # Streaming & Entertainment  
    'netflix.com', 'hulu.com', 'disney.com', 'primevideo.com', 'youtube.com',
    'spotify.com', 'twitch.tv', 'steam.com',
    
    # Financial services
    'paypal.com', 'stripe.com', 'visa.com', 'mastercard.com', 'amex.com',
    
    # Cloud services
    'aws.amazon.com', 'azure.microsoft.com', 'cloud.google.com', 'dropbox.com',
    
    # News & Media
    'cnn.com', 'bbc.com', 'nytimes.com', 'reuters.com', 'wikipedia.org',
    
    # Indian domains
    'paytm.com', 'phonepe.com', 'zomato.com', 'swiggy.com', 'ola.com',
    'makemytrip.com', 'bookmyshow.com', 'naukri.com', 'indiatimes.com',
    
    # Educational
    'coursera.org', 'edx.org', 'udemy.com', 'khanacademy.org'
}

# Known phishing/suspicious keywords in domains
PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'secure', 'security', 'account', 'verify', 
    'verification', 'update', 'confirm', 'confirmation', 'banking', 'bank',
    'payment', 'billing', 'suspended', 'locked', 'expired', 'urgent',
    'immediate', 'action', 'required', 'customer', 'service', 'support',
    'help', 'auth', 'authentication', 'recovery', 'reset', 'unlock'
]

# Character substitutions commonly used in typosquatting
CHAR_SUBSTITUTIONS = {
    'o': ['0', 'ο', 'о'],  # Latin o, digit 0, Greek omicron, Cyrillic o
    'a': ['@', 'а'],       # Latin a, at symbol, Cyrillic a
    'e': ['3', 'е'],       # Latin e, digit 3, Cyrillic e  
    'i': ['1', '!', 'l', 'і'], # Latin i, digit 1, exclamation, lowercase L, Cyrillic i
    'l': ['1', '!', 'i'],  # Lowercase L, digit 1, exclamation, lowercase i
    'n': ['η', 'н'],       # Latin n, Greek eta, Cyrillic n
    's': ['5', '$'],       # Latin s, digit 5, dollar sign
    'g': ['9', 'q'],       # Latin g, digit 9, lowercase q
    'u': ['υ', 'ս'],       # Latin u, Greek upsilon, Armenian small letter s
    'p': ['р'],            # Latin p, Cyrillic p
    'c': ['с'],            # Latin c, Cyrillic c
    'x': ['х'],            # Latin x, Cyrillic x
    'y': ['у'],            # Latin y, Cyrillic y
}

def check_domain(url):
    """
    Enhanced domain check for suspicious patterns and typosquatting.
    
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
        
        # 1. Check if domain is in our legitimate domains list
        if is_legitimate_domain(hostname):
            return {
                'status': 'OK',
                'message': 'Known legitimate domain',
                'score': 0
            }
        
        # 2. Check for phishing keywords in domain
        phishing_keyword_found = check_phishing_keywords(hostname)
        if phishing_keyword_found:
            return {
                'status': 'DANGEROUS',
                'message': f'Phishing keyword detected: {phishing_keyword_found}',
                'score': 2
            }
        
        # 3. Check for typosquatting against legitimate domains
        typosquat_result = check_typosquatting(hostname)
        if typosquat_result:
            return {
                'status': 'DANGEROUS',
                'message': f'Potential typosquatting of {typosquat_result}',
                'score': 2
            }
        
        # 4. Check for suspicious patterns
        suspicious_pattern = check_suspicious_patterns(hostname)
        if suspicious_pattern:
            return {
                'status': 'SUSPICIOUS',
                'message': suspicious_pattern,
                'score': 1
            }
        
        # 5. Check for excessive subdomains (more than 4 levels is suspicious)
        if hostname.count('.') > 4:
            return {
                'status': 'SUSPICIOUS',
                'message': 'Excessive subdomains detected',
                'score': 1
            }
        
        # If none of the checks flag it, it's likely safe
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

def is_legitimate_domain(hostname):
    """Check if the domain is in our list of known legitimate domains."""
    # Check exact match
    if hostname in LEGITIMATE_DOMAINS:
        return True
    
    # Check if it's a subdomain of a legitimate domain
    parts = hostname.split('.')
    for i in range(len(parts)):
        potential_domain = '.'.join(parts[i:])
        if potential_domain in LEGITIMATE_DOMAINS:
            return True
    
    return False

def check_phishing_keywords(hostname):
    """Check for phishing keywords in the domain."""
    domain_without_tld = hostname.split('.')[0]
    
    for keyword in PHISHING_KEYWORDS:
        if keyword in domain_without_tld:
            return keyword
    
    return None

def check_typosquatting(hostname):
    """Enhanced typosquatting detection using multiple techniques."""
    domain_parts = hostname.split('.')
    domain_base = domain_parts[0]
    
    for legitimate in LEGITIMATE_DOMAINS:
        legit_base = legitimate.split('.')[0]
        
        # Check character substitution attacks
        if check_character_substitution(domain_base, legit_base):
            return legitimate
        
        # Check homograph attacks (similar looking characters)
        if check_homograph_attack(domain_base, legit_base):
            return legitimate
        
        # Check insertion/deletion attacks
        if check_insertion_deletion(domain_base, legit_base):
            return legitimate
        
        # Check similarity ratio (catches many variations)
        similarity = SequenceMatcher(None, domain_base, legit_base).ratio()
        if 0.7 <= similarity < 1.0 and len(domain_base) >= 4:
            return legitimate
    
    return None

def check_character_substitution(domain, legitimate):
    """Check for character substitution attacks."""
    if len(domain) != len(legitimate):
        return False
    
    differences = 0
    for i in range(len(domain)):
        if domain[i] != legitimate[i]:
            differences += 1
            # Check if it's a known substitution
            if legitimate[i] in CHAR_SUBSTITUTIONS:
                if domain[i] not in CHAR_SUBSTITUTIONS[legitimate[i]]:
                    return False
            else:
                return False
    
    return 1 <= differences <= 2  # Allow 1-2 character substitutions

def check_homograph_attack(domain, legitimate):
    """Check for homograph attacks using visually similar characters."""
    # This is a simplified version - in practice, you'd want a comprehensive
    # mapping of visually similar Unicode characters
    homographs = {
        'a': ['а', 'α'], 'e': ['е', 'ε'], 'o': ['о', 'ο'], 'p': ['р', 'ρ'],
        'c': ['с'], 'x': ['х', 'χ'], 'y': ['у', 'γ'], 'i': ['і', 'ι'],
        'j': ['ј'], 'n': ['η'], 's': ['ѕ'], 'h': ['һ']
    }
    
    if len(domain) != len(legitimate):
        return False
    
    for i in range(len(domain)):
        if domain[i] != legitimate[i]:
            if legitimate[i] in homographs:
                if domain[i] not in homographs[legitimate[i]]:
                    return False
            else:
                return False
    
    return True

def check_insertion_deletion(domain, legitimate):
    """Check for character insertion or deletion attacks."""
    # Check deletion (legitimate domain with one character removed)
    if len(domain) == len(legitimate) - 1:
        for i in range(len(legitimate)):
            if legitimate[:i] + legitimate[i+1:] == domain:
                return True
    
    # Check insertion (domain with one extra character)
    if len(domain) == len(legitimate) + 1:
        for i in range(len(domain)):
            if domain[:i] + domain[i+1:] == legitimate:
                return True
    
    return False

def check_suspicious_patterns(hostname):
    """Check for various suspicious patterns in the domain."""
    domain_without_tld = hostname.split('.')[0]
    
    # Check for excessive numbers
    if len(re.findall(r'\d', domain_without_tld)) > len(domain_without_tld) * 0.3:
        return "Excessive numbers in domain"
    
    # Check for multiple consecutive hyphens or underscores
    if re.search(r'[-_]{2,}', domain_without_tld):
        return "Multiple consecutive separators"
    
    # Check for mixed case randomness (though this won't catch it in lowercase)
    # Check for random-looking strings (simplified heuristic)
    if len(domain_without_tld) > 15 and not any(word in domain_without_tld for word in ['secure', 'login', 'bank']):
        vowels = len(re.findall(r'[aeiou]', domain_without_tld))
        consonants = len(re.findall(r'[bcdfghjklmnpqrstvwxyz]', domain_without_tld))
        if vowels > 0 and consonants / vowels > 4:  # Too many consonants relative to vowels
            return "Random-looking domain structure"
    
    # Check for suspicious TLD combinations
    if '.' in hostname:
        tld = hostname.split('.')[-1]
        suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'click', 'download', 'stream']
        if tld in suspicious_tlds:
            return f"Suspicious TLD: .{tld}"
    
    return None