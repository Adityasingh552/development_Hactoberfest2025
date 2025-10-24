import secrets
import string

def generate_secure_password(length=16, use_special_chars=True):
    """
    Generates a cryptographically secure random password.
    
    Args:
        length (int): The length of the password (default 16).
        use_special_chars (bool): Whether to include special characters.
        
    Returns:
        str: A secure random password.
    """
    # Define the alphabet of allowed characters
    alphabet = string.ascii_letters + string.digits
    if use_special_chars:
        alphabet += "!@#$%^&*()_+-=[]{}|;:,.<>?"

    # Use secrets.choice() in a loop to build the password.
    # This is secure and allows for character repetition, increasing entropy.
    while True:
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        
        # OPTIONAL: Ensure password meets complexity requirements
        # (e.g., must have at least one digit, one uppercase, one special char)
        # This loop will re-generate until a strong password is found.
        if (any(c.islower() for c in password)
                and any(c.isupper() for c in password)
                and sum(c.isdigit() for c in password) >= 1
                and (not use_special_chars or any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password))):
            return password

def generate_api_key(nbytes=32):
    """
    Generates a URL-safe, cryptographically secure API key.
    
    Args:
        nbytes (int): The number of random bytes to use (default 32).
        
    Returns:
        str: A URL-safe string.
    """
    # token_urlsafe is perfect for API keys, session tokens, 
    # and password reset links.
    return secrets.token_urlsafe(nbytes)

def generate_hex_token(nbytes=16):
    """
    Generates a secure random hexadecimal token.
    
    Args:
        nbytes (int): The number of random bytes (default 16).
                      The resulting hex string will be twice this length.
                      
    Returns:
        str: A hexadecimal string.
    """
    # token_hex is great for things like SMS verification codes
    # or internal identifiers.
    return secrets.token_hex(nbytes)

# --- Main Execution Block ---
if __name__ == "__main__":
    print("=== Secure Secrets Generator ===\n")
    
    # 1. Generate a secure password
    print(f"Secure Password (16 chars): {generate_secure_password()}")
    print(f"Secure Password (20 chars): {generate_secure_password(length=20)}")
    print(f"Alphanumeric Only Password: {generate_secure_password(use_special_chars=False)}\n")

    # 2. Generate an API Key
    # A 32-byte token will result in a string of approx 43 characters.
    api_key = generate_api_key(32)
    print(f"Generated API Key: {api_key}\n")

    # 3. Generate a Hex Token
    # A 16-byte token results in a 32-character hex string.
    hex_token = generate_hex_token(16)
    print(f"Generated Hex Token: {hex_token}")
