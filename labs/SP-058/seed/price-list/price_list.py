"""A small program with one component from outside."""
from greeting import greeting

PRICES = {"tea": 2.40, "coffee": 3.10, "cake": 3.75}


def show():
    return f"{greeting('customer')}. " + ", ".join(f"{name} {price:.2f}" for name, price in PRICES.items())
