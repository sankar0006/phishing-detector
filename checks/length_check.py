"""
URL Length Check
Detects abnormally long URLs which are often used in phishing attacks.
"""

def check_length(url):
    """
    Check if URL length exceeds normal thresholds.
    
    Args:
        url (str): The URL to check
        
    Returns:
        dict: Result with status and message
    """
    try:
        url_length = len(url)
        
        # Thresholds based on common phishing patterns
        if url_length > 150:
            return {
                'status': 'DANGEROUS',
                'message': f'URL very long ({url_length} chars)',
                'score': 2
            }
        elif url_length > 75:
            return {
                'status': 'SUSPICIOUS',
                'message': f'URL longer than normal ({url_length} chars)',
                'score': 1
            }
        else:
            return {
                'status': 'OK',
                'message': f'URL length is normal ({url_length} chars)',
                'score': 0
            }
            
    except Exception as e:
        return {
            'status': 'SUSPICIOUS',
            'message': f'Error checking URL length: {str(e)}',
            'score': 1
        }