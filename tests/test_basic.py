#!/usr/bin/env python3
"""
Basic tests for the phishing detection system.
"""

import unittest
import sys
import os

# Add parent directory to path to import modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import ip_check, length_check, https_check, shortener_check, blacklist_check, domain_check

class TestPhishingDetection(unittest.TestCase):
    
    def test_ip_check(self):
        """Test IP-based URL detection."""
        # Test IP URL - should be dangerous
        result = ip_check.check_ip_url("http://192.168.1.1/login")
        self.assertEqual(result['status'], 'DANGEROUS')
        
        # Test domain URL - should be OK
        result = ip_check.check_ip_url("https://google.com")
        self.assertEqual(result['status'], 'OK')
    
    def test_length_check(self):
        """Test URL length detection."""
        # Short URL - should be OK
        result = length_check.check_length("https://google.com")
        self.assertEqual(result['status'], 'OK')
        
        # Very long URL - should be dangerous
        long_url = "https://example.com/" + "a" * 200
        result = length_check.check_length(long_url)
        self.assertEqual(result['status'], 'DANGEROUS')
    
    def test_https_check(self):
        """Test HTTPS vs HTTP detection."""
        # HTTPS URL - should be OK
        result = https_check.check_https("https://google.com")
        self.assertEqual(result['status'], 'OK')
        
        # HTTP URL - should be suspicious
        result = https_check.check_https("http://example.com")
        self.assertEqual(result['status'], 'SUSPICIOUS')
    
    def test_shortener_check(self):
        """Test URL shortener detection."""
        # Regular URL - should be OK
        result = shortener_check.check_shortener("https://google.com")
        self.assertEqual(result['status'], 'OK')
        
        # Shortener URL - should be suspicious
        result = shortener_check.check_shortener("https://bit.ly/abc123")
        self.assertEqual(result['status'], 'SUSPICIOUS')
    
    def test_blacklist_check(self):
        """Test blacklist detection."""
        # Regular domain - should be OK (assuming not in blacklist)
        result = blacklist_check.check_blacklist("https://google.com")
        self.assertEqual(result['status'], 'OK')
        
        # Test with known blacklisted domain
        result = blacklist_check.check_blacklist("https://paypa1.com")
        self.assertEqual(result['status'], 'DANGEROUS')
    
    def test_domain_check(self):
        """Test suspicious domain detection."""
        # Regular domain - should be OK
        result = domain_check.check_domain("https://google.com")
        self.assertEqual(result['status'], 'OK')
        
        # Domain with suspicious pattern - should be flagged
        result = domain_check.check_domain("https://secure-login123.com")
        self.assertEqual(result['status'], 'SUSPICIOUS')

if __name__ == '__main__':
    unittest.main()