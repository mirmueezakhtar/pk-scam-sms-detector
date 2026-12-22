"""Preprocessing shared by training and prediction."""
from __future__ import annotations

import re
import unicodedata

URL = re.compile(
    r"(https?://\S+|www\.\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\."
    r"(?:com|net|org|pk|info|xyz|top|site|online|shop|live|click|help|co|ly|me|io)(?:/\S*)?)")
PHONE = re.compile(r"(?:\+92|0092|0)3[0-9]{2}[- ]?(?:[0-9]{7}|x+[0-9]+)")
NGRAMS = (3, 4, 5)
# Urdu keyboards produce Arabic forms of the same letters
ARABIC = str.maketrans("يىكةۀ٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "ییکہہ01234567890123456789")


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(ARABIC)
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\u064b-\u0652]", "", text)  # invisible characters and vowel marks
    return " ".join(text.split())


def preprocess(text: str) -> str:
    """Numbers and links become placeholders, so the model learns 'there is a phone number' and not one number."""
    t = normalize(text).lower()
    t = URL.sub(" _url_ ", t)
    t = PHONE.sub(" _phone_ ", t)
    return re.sub(r"[0-9]", "0", t)


def ngrams(text: str) -> set[str]:
    """Character n-grams inside words, with a space at both ends. Roman Urdu has no fixed spelling and this copes with it."""
    out = set()
    for w in preprocess(text).split():
        w = f" {w} "
        for n in NGRAMS:
            out.update(w[i:i + n] for i in range(max(1, len(w) - n + 1)))
    return out


def language(text: str) -> str:
    letters = [c for c in text if c.isalpha()]
    if letters and sum("\u0600" <= c <= "\u06ff" for c in letters) > 0.3 * len(letters):
        return "urdu"
    words = set(re.findall(r"[a-z]+", text.lower()))
    roman = {"hai", "hain", "ka", "ki", "ke", "ko", "se", "aap", "ap", "ne", "par", "pe", "mein", "me", "nahi", "karein", "kar", "raha", "rahi", "gaya", "gayi", "aur",
             "bhai", "yeh", "ye", "kya", "ho", "hoga", "liye", "apna", "apni", "bhejein", "bhej", "abhi", "kal", "tak", "wapis", "mubarak"}
    return "roman-urdu" if len(words & roman) >= 2 else "english"
