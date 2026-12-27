"""Password strength checker: a small project on security basics."""
import hashlib
import math
import string
import urllib.request
from getpass import getpass
 
# A tiny sample. Real systems check against large breached-password lists.
COMMON = {"password", "123456", "12345678", "123456789", "qwerty", "abc123",
          "password1", "111111", "iloveyou", "admin", "welcome", "letmein"}
SEQUENCES = (string.ascii_lowercase, string.digits,
             "qwertyuiop", "asdfghjkl", "zxcvbnm")
 
 
def has_sequence(password, size=4):
    """True if it contains a run such as 'abcd', '4321' or 'qwer'."""
    text = password.lower()
    for i in range(len(text) - size + 1):
        chunk = text[i:i + size]
        if any(chunk in s or chunk in s[::-1] for s in SEQUENCES):
            return True
    return False
 
 
# Common swaps that attackers already try: @ for a, 0 for o, and so on.
SWAPS = str.maketrans("@4310$57", "aaeiosst")
 
 
def is_common(password):
    """Catch common words even with swaps or extra digits/symbols at the ends."""
    lower = password.lower()
    edges = string.digits + string.punctuation
    core = lower.strip(edges)
    forms = {lower, lower.translate(SWAPS), core, core.translate(SWAPS)}
    return bool(forms & COMMON)
 
 
def is_repetitive(password):
    """True if it is mostly one block repeated, or uses very few characters."""
    repeated_block = password in (password + password)[1:-1]
    return bool(password) and (repeated_block or len(set(password)) <= 3)
 
 
def breach_count(password):
    """Times the password appears in known breaches (Have I Been Pwned).
 
    Only the first 5 characters of the SHA-1 hash are sent, never the password.
    Returns None if the service cannot be reached.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "password-strength-checker"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read().decode("utf-8")
    except OSError:
        return None
    for line in body.splitlines():
        found, _, count = line.partition(":")
        if found == suffix:
            return int(count)
    return 0
 
 
def estimate_entropy(password):
    """Rough upper bound in bits. It assumes characters are chosen at random."""
    pools = (string.ascii_lowercase, string.ascii_uppercase,
             string.digits, string.punctuation + " ")
    size = sum(len(p) for p in pools if any(c in p for c in password))
    if any(not c.isascii() for c in password):
        size += 100
    return len(password) * math.log2(size) if size else 0.0
 
 
def has_repeat(password, size=3):
    """True if one character appears several times in a row."""
    return any(len(set(password[i:i + size])) == 1
               for i in range(len(password) - size + 1))
 
 
def check_password(password):
    """Return (rating, entropy_bits, list_of_tips)."""
    bits = estimate_entropy(password)
    if not password:
        return "Very weak", bits, ["Password cannot be empty."]
    if is_common(password):
        return "Very weak", bits, ["This is based on a very common password."]
    if is_repetitive(password):
        return "Very weak", bits, ["It repeats the same few characters or block."]
 
    tips = []
    if len(password) < 15:
        tips.append("Use at least 15 characters. A passphrase is easy to remember.")
    if has_repeat(password):
        tips.append("Avoid repeating one character, such as 'aaa'.")
    if has_sequence(password):
        tips.append("Avoid sequences such as '1234' or 'qwer'.")
 
    if len(password) < 8:
        rating = "Very weak"
    elif len(password) < 12 or bits < 50:
        rating = "Weak"
    elif len(password) < 15 or tips:
        rating = "Moderate"
    else:
        rating = "Strong"
    return rating, bits, tips
 
 
def main():
    try:
        password = getpass("Enter a password to check (input is hidden): ")
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return
    rating, bits, tips = check_password(password)
 
    count = breach_count(password) if password else None
    if count:
        rating = "Very weak"
        tips.insert(0, f"Found {count:,} times in data breaches. Do not use it.")
 
    print(f"\nStrength: {rating}")
    print(f"Estimated entropy: up to {bits:.0f} bits")
    if password and count is None:
        print("Breach check skipped: could not reach the service.")
    for tip in tips:
        print(f" - {tip}")
 
 
if __name__ == "__main__":
    main()