"""Red flags. They explain the result and can raise the score, never lower it."""
from __future__ import annotations

import re


def rx(p):
    return re.compile(p, re.I)


WARNING = rx(r"(do not|don't|never|kabhi|mat)\s+(share|disclose|batayen|bataen|bata)|share na kar|kisi (ko|ke sath) (na|share na)|kisi ko mat|کسی (کو|کے ساتھ).{0,15}(نہ|مت)|شیئر نہ|مت بتائیں|nahi poochta|never asks?|never call|will never")
SECRET = rx(r"\b(otp|m-?pin|pin|cvv|password|passcode|verification code|code|kod)\b|کوڈ|پاس ورڈ|ایم پن|اے ٹی ایم پن")
SHARE = rx(r"\b(share|send|reply|forward|tell|bata|batayen|bata dein|bataen|bhej|bhejein|bhejen|bhej dein|confirm|enter)\b|بتائیں|بتا دیں|بھیجیں|بھیج دیں|درج کریں")
PRIZE = rx(r"\b(prize|won|winner|lucky draw|lucky customer|jeet|jeeta|jeete|inaam|inam|qura|qurra|mega draw|selected for)\b|انعام|جیت|قرعہ")
FEE = rx(r"\b(fee|fees|charges|tax|deposit|load|processing|registration|advance|jama|bhejein)\b|فیس|جمع کرائیں|لوڈ")
AID = rx(r"\b(bisp|8171|ehsaas|benazir|kafalat|relief|imdad|subsidy|sehat card|rashan)\b|احساس|بینظیر|ریلیف|امداد")
THREAT = rx(r"\b(block|blocked|suspend|suspended|deactivat\w*|freeze|frozen|band|cancel\w*|arrest|fir|legal action|penalty)\b|بند|بلاک|غیر فعال|جرمانہ")
MISTAKE = rx(r"\b(by mistake|mistake|ghalti|galti|wrong transfer|accidentally)\b|غلطی")
RETURN = rx(r"\b(send (it )?back|return|wapas|wapis|forward)\b|واپس")
NEW_NUMBER = rx(r"\b(new number|naye number|naya number|temporary number|friend'?s phone|phone (kho|broke|is broken|dropped))\b|نیا نمبر|نئے نمبر")
MONEY = rx(r"\b(send|bhej|bhejo|transfer|easypaisa|jazzcash|chahiye|need)\b")
JOB = rx(r"\b(job|naukri|naukriyan|bharti|hiring|earn|kamay\w*|work from home|part.?time|online work|task)\b|کمائیں|بھرتی|نوکری")
INVEST = rx(r"\b(invest\w*|returns?|profit|double your|guarantee\w*|crypto|bitcoin|usdt|trading)\b|منافع")
LINK = rx(r"https?://\S+|www\.\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|pk|info|xyz|top|site|online|shop|live|click|help|co|ly|me|io)(?:/\S*)?")
CHEAP = rx(r"\.(xyz|top|site|online|shop|live|click|help|info)\b")
FAKE_BRAND = rx(r"\b(hbl|ubl|mcb|meezan|alfalah|jazz|jazzcash|easypaisa|telenor|zong|ufone|bisp|ehsaas|daraz|tcs|leopards|pakpost|fbr|pta|nadra|sbp|sadapay|nayapay|dhl|mnp)[a-z0-9]*-[a-z0-9-]+\.[a-z]{2,}")
OFFICIAL = rx(r"\b(tcs\.com\.pk|daraz\.pk|jazzcash\.com\.pk|easypaisa\.com\.pk|hbl\.com|bisp\.gov\.pk|nadra\.gov\.pk|fbr\.gov\.pk)\b")
CONTACT = rx(r"call|rabta|contact|whatsapp|claim|رابطہ")

# (id, weight, test, explanation)
RULES = [
    ("asks-secret", 0.92, lambda t: SECRET.search(t) and SHARE.search(t) and not WARNING.search(t),
     "asks for a code, PIN or password. Banks, wallets and telcos never do that"),
    ("aid-program", 0.88, lambda t: AID.search(t) and not WARNING.search(t) and (SHARE.search(t) or FEE.search(t) or LINK.search(t) or re.search("cnic|shanakhti|شناختی", t, re.I)),
     "uses BISP, Ehsaas or another aid program and wants details, a fee or a click"),
    ("prize-fee", 0.90, lambda t: PRIZE.search(t) and (FEE.search(t) or SECRET.search(t) or CONTACT.search(t)),
     "you won something but must pay, call or share details first"),
    ("lookalike-link", 0.90, lambda t: FAKE_BRAND.search(t) and not OFFICIAL.search(t),
     "the link imitates a bank or company but is not its real address"),
    ("wrong-transfer", 0.86, lambda t: MISTAKE.search(t) and RETURN.search(t) and not re.search("i will return|wapis kar doon", t, re.I),
     "claims money or a code reached you by mistake and wants it back"),
    ("new-number", 0.86, lambda t: NEW_NUMBER.search(t) and MONEY.search(t) and re.search(r"\d{3,}|rs|rupay|روپے|money", t, re.I),
     "somebody on a 'new number' asks for money"),
    ("job-fee", 0.86, lambda t: JOB.search(t) and FEE.search(t), "a job offer that wants a fee first"),
    ("high-returns", 0.85, lambda t: INVEST.search(t) and re.search(r"\d{2,3}\s?%|double|guarantee|no risk|daily", t, re.I), "promises guaranteed or very high returns"),
    ("threat", 0.70, lambda t: THREAT.search(t) and re.search("account|sim|card|wallet|number|cnic|imei|اکاؤنٹ|سم|کارڈ", t, re.I)
     and (SHARE.search(t) or LINK.search(t) or re.search("call|rabta|رابطہ|pay|jama", t, re.I)), "threatens to block your account, SIM or card"),
    ("cheap-link", 0.75, lambda t: CHEAP.search(t) and LINK.search(t) and not OFFICIAL.search(t), "link on a cheap domain that banks and government sites do not use"),
]
MOBILE = re.compile(r"^(?:\+?92|0092|0)?3\d{9}$")
CLAIMS = rx(r"\b(hbl|ubl|mcb|meezan|alfalah|jazzcash|easypaisa|sadapay|nayapay|bisp|benazir|ehsaas|nadra|fbr|pta|state bank|sbp|jeeto pakistan)\b|بینظیر|احساس|نادرا|اسٹیٹ بینک")


def check_rules(text: str, sender: str = "") -> list[tuple[str, float, str]]:
    hits = [(i, w, why) for i, w, test, why in RULES if test(text)]
    number = re.sub(r"[\s-]", "", sender)
    if number and MOBILE.match(number) and CLAIMS.search(text) and not WARNING.search(text):
        hits.append(("private-sender", 0.90, "a bank or government message sent from a private mobile number"))
    if number and AID.search(text) and re.search(r"bisp|8171|benazir|بینظیر", text, re.I) and number != "8171" and not MOBILE.match(number):
        hits.append(("not-8171", 0.60, "BISP only sends messages from 8171"))
    return sorted(hits, key=lambda h: -h[1])


# the kind of scam is clear from some rules, the model only guesses when none of them fires
KIND = {"aid-program": "aid", "prize-fee": "prize", "wrong-transfer": "transfer", "new-number": "family", "job-fee": "job", "high-returns": "investment"}


def kind_from_rules(hits) -> str:
    return next((KIND[i] for i, _, _ in hits if i in KIND), "")
