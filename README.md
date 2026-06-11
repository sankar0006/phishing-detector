# Phishing Detection System

A command-line tool that analyzes URLs for common phishing indicators and provides risk assessments.

## Features

- **IP-based URL Detection**: Flags URLs using raw IP addresses
- **HTTPS Check**: Detects insecure HTTP connections
- **URL Length Analysis**: Identifies abnormally long URLs
- **URL Shortener Detection**: Flags known URL shortening services
- **Blacklist Check**: Compares against known phishing domains
- **Domain Analysis**: Detects suspicious domain patterns and typosquatting
- **Color-coded Output**: Easy-to-read terminal results

## Installation

1. Clone or download this repository
2. Install required dependencies:
   ```
   pip install -r requirements.txt
   ```

## Usage

Run the tool with a URL to analyze:

```bash
python main.py --url <URL_TO_ANALYZE>
```

### Examples

```bash
# Analyze a legitimate website
python main.py --url https://google.com

# Analyze a suspicious URL
python main.py --url http://192.168.1.1/login

# Analyze a URL with shortener
python main.py --url https://bit.ly/xyz123
```

## Sample Output

```
Analyzing URL: http://192.168.1.1/login
--------------------------------------------------
[!] IP-based URL detected              → DANGEROUS
[!] Insecure HTTP detected             → SUSPICIOUS  
[✓] URL length is normal (27 chars)   → OK
[✓] No URL shortener detected          → OK
[✓] Domain not in blacklist            → OK
[✓] Domain appears legitimate          → OK
--------------------------------------------------

Final Verdict: DANGEROUS
Risk Score: 3
```

## Risk Assessment

- **SAFE**: Low risk, likely legitimate
- **SUSPICIOUS**: Medium risk, proceed with caution  
- **DANGEROUS**: High risk, likely phishing attempt

## Customization

### Adding Domains to Blacklist

Edit `data/blacklist.txt` to add known phishing domains:

```
# Add one domain per line
malicious-site.com
phishing-domain.org
```

### Modifying Detection Rules

Each check is implemented as a separate module in the `checks/` directory:

- `ip_check.py` - IP address detection
- `https_check.py` - HTTPS validation  
- `length_check.py` - URL length analysis
- `shortener_check.py` - URL shortener detection
- `blacklist_check.py` - Blacklist comparison
- `domain_check.py` - Domain pattern analysis

## Requirements

- Python 3.8 or higher
- colorama (for colored terminal output)
- requests (for HTTP functionality)

## Limitations

This tool uses rule-based detection and may produce false positives/negatives. It should be used as one factor in assessing URL safety, not the sole determinant.

## Future Enhancements

- Machine learning-based detection
- Real-time threat intelligence integration  
- Browser extension
- API endpoint
- Enhanced domain similarity detection