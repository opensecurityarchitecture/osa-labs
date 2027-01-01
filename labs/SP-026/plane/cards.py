"""How this lab knows a card number. The services use it, and so does the search through every file."""

import re

# The first digits of the card schemes that this lab's test numbers belong to, and the ways to write a card: in one piece, in fours, or as 4-6-5 for a card that starts with 34 or 37.
# Numbers that only stand in a row, such as a version and a date, are no card. Neither is part of a UUID, such as 26528788-9870-5542-a04f-..., or the serial number of a certificate
CARD = re.compile(r"(?<![0-9A-Za-z.])(?<![0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-)(?<!serial )(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011)([ -]?)\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|3[47]\d{2}([ -]?)\d{6}\2\d{5})(?![0-9A-Za-z]|-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})")


def luhn(number):
    """The check digit that every card number ends in."""
    digits = [int(d) for d in reversed(number)]
    return (sum(digits[::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])) % 10 == 0


def card_numbers(text):
    """Every card number in a text, as digits alone."""
    found, at = [], 0
    while m := CARD.search(text, at):
        digits = re.sub(r"\D", "", m[0])
        got = next((n for n in (digits, digits[:16]) if luhn(n) and (len(n) == len(digits) or m[1])), None)   # three digits after a card in fours can be its security code
        found += [got] if got else []
        at = m.end() if got else m.start() + 1   # a card can begin right behind a number that isn't one
    return found
