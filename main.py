#!/usr/bin/env python3
"""
Phishing Detection System - CLI Tool
Analyzes URLs for phishing indicators and provides risk assessment.
"""

import argparse
import sys
from urllib.parse import urlparse
from colorama import init, Fore, Style

from checks import (
    ip_check,
    length_check, 
    https_check,
    shortener_check,
    blacklist_check,
    domain_check
)

# Initialize colorama for colored terminal output
init()

def validate_url(url):
    """Validate if the input is a properly formatted URL."""
    try:
        parsed = urlparse(url)
        return parsed.scheme and parsed.netloc
    except Exception:
        return False

def analyze_url(url):
    """Run all phishing detection checks on the URL."""
    checks = [
        ("IP-based URL check", ip_check.check_ip_url),
        ("HTTPS check", https_check.check_https),
        ("URL length check", length_check.check_length),
        ("URL shortener check", shortener_check.check_shortener),
        ("Blacklist check", blacklist_check.check_blacklist),
        ("Suspicious domain check", domain_check.check_domain)
    ]
    
    results = []
    total_risk_score = 0
    
    print(f"\n{Fore.CYAN}Analyzing URL: {url}{Style.RESET_ALL}")
    print("-" * 50)
    
    for check_name, check_func in checks:
        try:
            result = check_func(url)
            results.append(result)
            
            # Display result with color coding
            if result['status'] == 'OK':
                print(f"{Fore.GREEN}[✓] {result['message']:<30} → OK{Style.RESET_ALL}")
            elif result['status'] == 'SUSPICIOUS':
                print(f"{Fore.YELLOW}[!] {result['message']:<30} → SUSPICIOUS{Style.RESET_ALL}")
                total_risk_score += result.get('score', 1)
            elif result['status'] == 'DANGEROUS':
                print(f"{Fore.RED}[!] {result['message']:<30} → DANGEROUS{Style.RESET_ALL}")
                total_risk_score += result.get('score', 2)
                
        except Exception as e:
            print(f"{Fore.RED}[✗] Error in {check_name}: {str(e)}{Style.RESET_ALL}")
    
    # Calculate final verdict
    if total_risk_score >= 4:
        verdict = "DANGEROUS"
        color = Fore.RED
    elif total_risk_score >= 2:
        verdict = "SUSPICIOUS"  
        color = Fore.YELLOW
    else:
        verdict = "SAFE"
        color = Fore.GREEN
    
    print("-" * 50)
    print(f"\n{color}Final Verdict: {verdict}{Style.RESET_ALL}")
    print(f"Risk Score: {total_risk_score}")
    
    return verdict, total_risk_score

def main():
    parser = argparse.ArgumentParser(
        description="Phishing Detection System - Analyze URLs for phishing indicators"
    )
    parser.add_argument(
        "--url", 
        required=True,
        help="URL to analyze for phishing indicators"
    )
    
    args = parser.parse_args()
    
    # Validate URL format
    if not validate_url(args.url):
        print(f"{Fore.RED}Error: Invalid URL format. Please provide a valid URL.{Style.RESET_ALL}")
        sys.exit(1)
    
    try:
        analyze_url(args.url)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}Analysis interrupted by user.{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}Error analyzing URL: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)

if __name__ == "__main__":
    main()