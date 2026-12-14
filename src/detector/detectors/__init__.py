"""Detectors — YOURS TO WRITE (M2: allowlist, brand_words, subdomain; M3: typos, unicode).

Every detector has the same signature:

    def detect(n: Normalized, brands: dict) -> list[Match]

`brands` is the "brands" object from config/brands.json.
"""
