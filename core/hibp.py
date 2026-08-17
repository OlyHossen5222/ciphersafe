"""
CipherSafe — HIBP Password Breach Checker
=========================================
Checks password hashes against HaveIBeenPwned's k-Anonymity API.
"""

import hashlib
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

def check_password_breach(password: str) -> int:
    """
    Check if a password has been breached using HIBP k-Anonymity API.
    Returns the number of times it was seen in breaches, or 0 if safe.
    """
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]
    
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    req = Request(url, headers={"User-Agent": "CipherSafe-Local-Client"})
    
    try:
        with urlopen(req, timeout=5) as response:
            lines = response.read().decode("utf-8").splitlines()
            for line in lines:
                h, count = line.split(":")
                if h == suffix:
                    return int(count)
        return 0
    except (HTTPError, URLError):
        # Fail open (assume 0) if API is unreachable
        return 0

def evaluate_password_strength(password: str) -> dict:
    """Evaluate password strength and return score (0-4) and feedback."""
    import string
    score = 0
    feedback = []
    
    if len(password) >= 12: score += 1
    elif len(password) < 8: feedback.append("Password is too short.")
    
    if any(c in string.ascii_lowercase for c in password) and any(c in string.ascii_uppercase for c in password):
        score += 1
    else: feedback.append("Mix upper and lower case letters.")
        
    if any(c.isdigit() for c in password): score += 1
    else: feedback.append("Include at least one number.")
        
    if any(c in string.punctuation for c in password): score += 1
    else: feedback.append("Include at least one special character.")
    
    if len(password) >= 16 and score == 4: score += 1 # Bonus for long complex passwords (max effectively 4, but we treat 4 as excellent)
    
    score = min(score, 4)
    return {"score": score, "feedback": feedback}
