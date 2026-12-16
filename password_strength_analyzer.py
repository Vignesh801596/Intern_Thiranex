"""
Password Strength Analyzer
--------------------------
A command-line Python project that evaluates a user-entered password using:
- Password length
- Character variety (lowercase, uppercase, digits, symbols, whitespace)
- Estimated entropy
- A small list of common passwords
- A rule-based score from 0 to 100

This is an educational strength estimator, not a password-cracking tool.
It does not save or transmit the password.
"""

import math
import string


COMMON_PASSWORDS = {
    "123456",
    "password",
    "123456789",
    "12345678",
    "12345",
    "qwerty",
    "abc123",
    "password1",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "iloveyou",
    "123123",
    "111111",
    "000000",
}


def calculate_entropy(password: str) -> float:
    """Estimate password entropy in bits using its character-set size."""
    if not password:
        return 0.0

    charset_size = 0

    if any(char.islower() for char in password):
        charset_size += 26

    if any(char.isupper() for char in password):
        charset_size += 26

    if any(char.isdigit() for char in password):
        charset_size += 10

    if any(char in string.punctuation for char in password):
        charset_size += len(string.punctuation)

    if any(char.isspace() for char in password):
        charset_size += 1

    if charset_size == 0:
        return 0.0

    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)


def score_password(password: str) -> dict:
    """Return the password's length, entropy, score, and strength verdict."""
    length = len(password)
    entropy = calculate_entropy(password)
    score = 0

    # Rule-based scoring
    if length >= 8:
        score += 20

    if length >= 12:
        score += 10

    if any(char.islower() for char in password):
        score += 10

    if any(char.isupper() for char in password):
        score += 10

    if any(char.isdigit() for char in password):
        score += 10

    if any(char in string.punctuation for char in password):
        score += 10

    if entropy > 50:
        score += 20

    # Penalize passwords that appear in the common-password list.
    if password.lower() in COMMON_PASSWORDS:
        score = max(0, score - 40)

    # Keep the score within the range 0–100.
    score = min(score, 100)

    if score < 40:
        strength = "Weak"
    elif score < 60:
        strength = "Moderate"
    elif score < 80:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return {
        "length": length,
        "entropy": entropy,
        "score": score,
        "verdict": strength,
    }


def main() -> None:
    print("🔐 Password Strength Checker 🔐")
    print("--------------------------------")

    password = input("Enter a password to check: ")

    if not password:
        print("\nPassword cannot be empty. Please run the program again.")
        return

    result = score_password(password)

    print("\n--- Password Analysis ---")
    print(f"Length:  {result['length']}")
    print(f"Entropy: {result['entropy']} bits")
    print(f"Score:   {result['score']} / 100")
    print(f"Verdict: {result['verdict']}")

    print("\nTips:")
    if result["length"] < 12:
        print("- Use at least 12 characters.")
    if not any(char.islower() for char in password):
        print("- Include lowercase letters.")
    if not any(char.isupper() for char in password):
        print("- Include uppercase letters.")
    if not any(char.isdigit() for char in password):
        print("- Include numbers.")
    if not any(char in string.punctuation for char in password):
        print("- Include special characters such as !, @, #, or $.")
    if password.lower() in COMMON_PASSWORDS:
        print("- Avoid common passwords; choose a unique passphrase.")

    if (
        result["length"] >= 12
        and any(char.islower() for char in password)
        and any(char.isupper() for char in password)
        and any(char.isdigit() for char in password)
        and any(char in string.punctuation for char in password)
        and password.lower() not in COMMON_PASSWORDS
    ):
        print("- Good character variety. Keep your password private.")

    print("\nNote: This is a basic educational estimate. Do not enter a real password "
          "that you currently use on an important account.")


if __name__ == "__main__":
    main()
