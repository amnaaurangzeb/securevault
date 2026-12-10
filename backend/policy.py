"""Password rules enforced by the server (the frontend meter is only a hint)."""
COMMON = {"password", "password1", "password123", "123456", "12345678", "123456789", "1234567890",
          "qwerty", "qwerty123", "qwertyuiop", "abc123", "abcd1234", "iloveyou", "admin", "admin123",
          "welcome", "welcome1", "letmein", "monkey", "dragon", "football", "pakistan", "pakistan123",
          "islamabad", "lahore123", "karachi123", "allah123", "bismillah", "comsats", "comsats123",
          "changeme", "master", "login", "princess", "sunshine", "00000000", "11111111", "asdfghjkl"}


def check(username, password):
    """Return an error message, or None if the password is acceptable."""
    if not isinstance(password, str) or len(password) < 10 or len(password) > 128:
        return "Password must be 10-128 characters"
    low = password.lower()
    if low in COMMON or low.rstrip("0123456789!@#") in COMMON:
        return "That password is in common cracking lists"
    if username and username.lower() in low:
        return "Password must not contain the username"
    classes = [any(c.islower() for c in password), any(c.isupper() for c in password),
               any(c.isdigit() for c in password), any(not c.isalnum() for c in password)]
    if sum(classes) < 3:
        return "Use at least 3 of: lowercase, uppercase, digits, symbols"
    return None
def classify(password):
    """Estimate strength from the password alone; nothing is stored or logged.
    Rough guesses/second for an attacker with the stolen Argon2id hashes, used only
    to produce a demo crack-time estimate -- not a real benchmark."""
    import math
    guesses_per_second = 50_000  # Argon2id is slow to try, unlike a bare SHA-256 hash
    pool = 0
    pool += 26 if any(c.islower() for c in password) else 0
    pool += 26 if any(c.isupper() for c in password) else 0
    pool += 10 if any(c.isdigit() for c in password) else 0
    pool += 33 if any(not c.isalnum() for c in password) else 0
    pool = pool or 1
    bits = len(password) * math.log2(pool)
    seconds = (2 ** bits) / 2 / guesses_per_second
    if password.lower() in COMMON or bits < 35:
        return "Low", "seconds (found in common password lists)" if password.lower() in COMMON else "minutes to hours"
    if bits < 60:
        return "Medium", _human(seconds)
    return "Hard", _human(seconds)


def _human(seconds):
    for n, unit in ((60, "minutes"), (60, "hours"), (24, "days"), (365, "years")):
        seconds /= n
        if seconds < n:
            return f"about {seconds:,.0f} {unit}"
    return f"about {seconds:,.0f} centuries"
