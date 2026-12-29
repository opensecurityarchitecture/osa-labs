"""Version 1.1: a stay of a week or more costs a tenth less."""


def price(nights):
    return round(90 * nights * (0.9 if nights >= 7 else 1))
