"""A small, local password strength checker for learning and personal use."""

import getpass
import re


COMMON_PASSWORDS = {
    "password", "password1", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "admin", "letmein", "welcome", "iloveyou",
    "abc123", "monkey", "dragon", "football", "111111", "000000",
}
SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def assess_password(password: str) -> dict:
    """Return a heuristic assessment. This does not test breach databases."""
    length = len(password)
    lower = bool(re.search(r"[a-z]", password))
    upper = bool(re.search(r"[A-Z]", password))
    digit = bool(re.search(r"\d", password))
    symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    variety = sum((lower, upper, digit, symbol))
    normalized = password.lower()
    findings = []
    suggestions = []

    if normalized in COMMON_PASSWORDS:
        findings.append("This matches a commonly used password.")
        suggestions.append("Replace it with a unique passphrase that is not based on a common phrase.")
    if length < 12:
        findings.append(f"It is {length} characters long; longer passwords are harder to guess.")
        suggestions.append("Aim for at least 16 characters, or use four or more unrelated words.")
    if not lower:
        suggestions.append("Include lowercase letters to add variety.")
    if not upper:
        suggestions.append("Include uppercase letters, or use a longer passphrase.")
    if not digit:
        suggestions.append("Add digits if they fit naturally; length matters more than forced substitutions.")
    if not symbol:
        suggestions.append("Consider a symbol if the service allows it.")

    if re.search(r"(.)\1{2,}", password):
        findings.append("It contains a character repeated three or more times in a row.")
        suggestions.append("Avoid repeated characters such as 'aaa' or '111'.")
    if re.search(r"(012|123|234|345|456|567|678|789|987|876|765|654|543|432|321|210)", normalized):
        findings.append("It contains a predictable number sequence.")
        suggestions.append("Avoid consecutive numbers and other predictable sequences.")
    for sequence in SEQUENCES:
        if any(sequence[i:i + 4] in normalized or sequence[i:i + 4][::-1] in normalized
               for i in range(len(sequence) - 3)):
            findings.append("It contains a predictable keyboard or alphabet sequence.")
            suggestions.append("Avoid keyboard runs such as 'qwer' and alphabet runs such as 'abcd'.")
            break
    if re.search(r"(19|20)\d{2}", password):
        findings.append("It contains a year-like number, which is often guessed.")
        suggestions.append("Avoid birth years and other dates that could be connected to you.")

    # A simple, transparent score based on length and variety, reduced by patterns.
    score = min(4, length // 4) + variety
    if findings:
        score -= sum(2 if "commonly" in item else 1 for item in findings)
    score = max(0, min(8, score))
    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Fair"
    elif score <= 6:
        rating = "Good"
    else:
        rating = "Strong"

    if not findings:
        findings.append("No obvious common patterns were detected by these basic checks.")
    if not suggestions:
        suggestions.append("Keep it unique to this account and store it in a reputable password manager.")
    return {"rating": rating, "length": length, "character_types": variety,
            "findings": findings, "suggestions": list(dict.fromkeys(suggestions))}


def main() -> None:
    print("Personal Password Security Checker")
    print("Your password is checked locally and is not saved.\n")
    password = getpass.getpass("Enter a password to assess (input is hidden): ")
    if not password:
        print("No password entered.")
        return

    result = assess_password(password)
    print(f"\nAssessment: {result['rating']}")
    print(f"Length: {result['length']} characters")
    print(f"Character types present: {result['character_types']} of 4")
    print("\nFindings:")
    for item in result["findings"]:
        print(f"  - {item}")
    print("\nSuggestions:")
    for item in result["suggestions"]:
        print(f"  - {item}")
    print("\nThis is a basic heuristic, not a guarantee of security or a breach check.")


if __name__ == "__main__":
    main()
