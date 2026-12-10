"""A small, explainable risk score for login attempts.
A device cookie is only a signal; it never grants trust by itself."""

LOW, MEDIUM, HIGH = "low", "medium", "high"


def score(unknown_device, recent_fails):
    """Both inputs are booleans/ints already known to the login route."""
    points = 0
    if unknown_device:
        points += 40
    if recent_fails >= 3:
        points += 30
    elif recent_fails >= 1:
        points += 10
    return min(points, 100)


def level(points):
    if points >= 60:
        return HIGH
    if points >= 30:
        return MEDIUM
    return LOW