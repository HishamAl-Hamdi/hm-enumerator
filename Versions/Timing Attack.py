import requests
import time
import statistics
from bs4 import BeautifulSoup
from urllib.parse import urljoin

# Configuration
TARGET_URL = "https://bonus.computing.institute/login"
TEST_EMAILS = [
    "known_valid@example.com",
    "known_invalid@example.com",
    "admin@example.com",
    "user123@example.com"
]
REQUEST_DELAY = 1  # Seconds between requests
NUM_ATTEMPTS = 5
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"

def get_csrf_token(soup):
    """Extract CSRF token from page using common field names"""
    token_fields = ['csrf_token', '_token', 'authenticity_token', 'csrfmiddlewaretoken']
    for field in token_fields:
        token = soup.find('input', {'name': field})
        if token:
            return token['value']
    return None

def test_response_content():
    print("\n[+] Testing response content differences...")
    
    differences_found = False
    session = requests.Session()
    session.headers.update({'User-Agent': USER_AGENT})
    
    try:
        # Initial request to establish session
        login_page = session.get(TARGET_URL)
        if login_page.status_code != 200:
            print(f"[-] Failed to load login page. Status: {login_page.status_code}")
            return
        
        soup = BeautifulSoup(login_page.text, 'html.parser')
        baseline = None
        
        for email in TEST_EMAILS:
            print(f"\nTesting email: {email}")
            
            # Refresh CSRF token for each attempt
            login_page = session.get(TARGET_URL)
            soup = BeautifulSoup(login_page.text, 'html.parser')
            csrf_token = get_csrf_token(soup)
            
            form_data = {
                'useremail': email,
                'userpassword': 'wrongpassword123!',
            }
            if csrf_token:
                form_data['csrf_token'] = csrf_token
            
            try:
                response = session.post(TARGET_URL, data=form_data)
                print(f"Status code: {response.status_code}")
                
                # Parse error message more robustly
                soup_resp = BeautifulSoup(response.text, 'html.parser')
                error_message = (soup_resp.find(class_='error') or 
                               soup_resp.find(id_='error') or
                               soup_resp.find('label', {'for': 'promter'}))
                error_text = error_message.text.strip() if error_message else "No error message found"
                
                print(f"Response length: {len(response.text)} bytes")
                print(f"Error message: '{error_text[:100]}'")  # Truncate long messages
                
                # Check for security headers
                security_headers = ['x-frame-options', 'content-security-policy']
                for header in security_headers:
                    if header in response.headers:
                        print(f"Security header found: {header}")
                
                # Establish baseline or compare
                if email == TEST_EMAILS[0]:
                    baseline = {
                        'length': len(response.text),
                        'message': error_text,
                        'status': response.status_code
                    }
                elif baseline:
                    if (len(response.text) != baseline['length'] or 
                        error_text != baseline['message'] or 
                        response.status_code != baseline['status']):
                        differences_found = True
                        print("!!! Difference detected compared to baseline !!!")
            
            except requests.exceptions.RequestException as e:
                print(f"[-] Request failed: {str(e)}")
                continue
                
            time.sleep(REQUEST_DELAY)
    
    except Exception as e:
        print(f"[-] Test failed: {str(e)}")
    
    if not differences_found:
        print("\n[+] No content differences detected - protection working")
    else:
        print("\n[-] Content differences detected - enumeration possible")

def test_timing_attack():
    print("\n[+] Testing timing differences...")
    
    timings = {email: [] for email in TEST_EMAILS}
    
    for _ in range(NUM_ATTEMPTS):
        for email in TEST_EMAILS:
            session = requests.Session()
            session.headers.update({'User-Agent': USER_AGENT})
            
            try:
                # Get fresh session and CSRF token
                login_page = session.get(TARGET_URL)
                soup = BeautifulSoup(login_page.text, 'html.parser')
                csrf_token = get_csrf_token(soup)
                
                form_data = {
                    'useremail': email,
                    'userpassword': 'wrongpassword123!',
                }
                if csrf_token:
                    form_data['csrf_token'] = csrf_token
                
                start_time = time.time()
                response = session.post(TARGET_URL, data=form_data)
                elapsed = time.time() - start_time
                
                if response.status_code == 200:
                    timings[email].append(elapsed)
                else:
                    print(f"[-] Failed attempt for {email}: Status {response.status_code}")
                
            except Exception as e:
                print(f"[-] Timing test failed for {email}: {str(e)}")
            
            time.sleep(REQUEST_DELAY)
    
    # Analysis with more statistical rigor
    print("\nTiming results (in seconds):")
    valid_times = timings.get(TEST_EMAILS[0], [])
    invalid_times = timings.get(TEST_EMAILS[1], [])
    
    if valid_times and invalid_times:
        valid_avg = statistics.mean(valid_times)
        invalid_avg = statistics.mean(invalid_times)
        threshold = max(valid_avg, invalid_avg) * 0.2  # 20% of larger value
        
        print(f"{'Email':<30} {'Avg':<10} {'Stdev':<10} {'Min':<10} {'Max':<10}")
        for email, times in timings.items():
            if times:
                print(f"{email:<30} {statistics.mean(times):<10.4f} {statistics.stdev(times) if len(times) > 1 else 0:<10.4f} {min(times):<10.4f} {max(times):<10.4f}")
        
        if abs(valid_avg - invalid_avg) > threshold:
            print(f"\n[-] Significant timing difference detected (~{(valid_avg/invalid_avg):.1f}x difference)")
        else:
            print("\n[+] No significant timing differences detected")
    else:
        print("[-] Insufficient data for timing analysis")

if __name__ == "__main__":
    print(f"[*] Starting security tests against {TARGET_URL}")
    
    try:
        test_response_content()
        test_timing_attack()
        # test_rate_limiting()  # Uncomment if needed
        
        print("\n[*] Testing complete")
    except KeyboardInterrupt:
        print("\n[!] Testing interrupted by user")
    except Exception as e:
        print(f"\n[!] Critical error: {str(e)}")
