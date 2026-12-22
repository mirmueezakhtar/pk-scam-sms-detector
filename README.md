# pk-scam-sms-detector

![tests](https://github.com/mirmueezakhtar/pk-scam-sms-detector/actions/workflows/tests.yml/badge.svg)

Python library, command line tool and HTTP API that recognises scam SMS going around in Pakistan: fake BISP payments, "Jeeto Pakistan" prizes, blocked JazzCash accounts, OTP requests, wrong transfers, job fees. It reads English, Urdu script and Roman Urdu.

This is the version for developers. If you only want to check one message on your phone, use the web page: [pk-sms-scam-detector](https://github.com/mirmueezakhtar/pk-sms-scam-detector).

```
$ pk-scam-sms-detector check "HBL: your account will be closed today, visit http://hbl-verify.top" --sender 0345-1234567
SCAM  90%  (looks like: bank)
  - the link imitates a bank or company but is not its real address
  - a bank or government message sent from a private mobile number
  - link on a cheap domain that banks and government sites do not use
  Tip: Open your bank or wallet app yourself, or call the number on the back of the card.
```

## What this version adds to the web page

- the sender number is part of the check: a "bank" writing from 03xx is a strong sign, BISP only writes from 8171
- a guess of the scam type
- batch mode for CSV files
- an API you can put behind your own app or bot
- text clean-up for Arabic letter forms, Urdu digits and invisible characters

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/pk-scam-sms-detector
```

No dependencies at run time. scikit-learn is only needed to train.

## Library

```python
from pk_scam_sms_detector import check

r = check("BISP ki qist aa gayi hai, 300 fee bhejein", sender="03001234567")
r.label      # "scam", "suspicious" or "normal"
r.score      # 0.9
r.kind       # "aid"
r.language   # "roman-urdu"
r.reasons    # [{"rule": "private-sender", "text": "..."}, ...]
```

## Batch and API

```bash
pk-scam-sms-detector file messages.csv -o result.csv     # needs a "text" column, "sender" is optional
pk-scam-sms-detector serve --port 8000
curl -s localhost:8000/check -d '{"text": "Share your OTP now", "sender": "03001234567"}'
curl -s localhost:8000/check -d '{"messages": [{"text": "..."}, {"text": "..."}]}'
```

Messages are never written to a log. The server has no login, so keep it on localhost or behind your own backend.

## How it works

Two checks run on every message and the higher score wins.

1. **A model.** Logistic regression on groups of 3 to 5 letters. Roman Urdu has no fixed spelling (`bhejein`, `bhejen`, `bhej dain`), and letter groups do not care much. Phone numbers, links and digits are replaced by placeholders first.
2. **Rules** for clear signs, for example a prize together with a fee. "Do not share this code" is recognised as a real bank warning and not as a request. The rules also give the reasons.

0.75 and above is scam, 0.5 to 0.75 suspicious.

## Results

240 messages for training (120 scam, 120 normal) and 60 others that were never used for training. They are written examples that follow real patterns, not real messages, with difficult normal ones: true OTPs, bank alerts, friends joking about prizes.

| | precision | recall | F1 |
|---|---:|---:|---:|
| model, 5-fold cross-validation | 0.913 | 0.930 | 0.922 |
| model, 60 held-out messages | 0.871 | 0.900 | 0.885 |
| model and rules, 60 held-out messages | 0.853 | 0.967 | 0.906 |

On the held-out set it misses 1 of 30 scams and gives 5 false alarms on 30 normal messages. The scam type is right in 74% of the cases in cross-validation, so treat it as a hint.

These are small, hand written sets. Real messages will be different, and a new kind of scam is not known to the model. Do not delete messages automatically based on this.

## Train again

```bash
pip install -e ".[dev]"
python training/train.py
```

Add messages to `data/messages.tsv` (label `scam` or `ham`). The script prints the scores and every wrong held-out message. Pull requests with real scam messages are welcome, please remove names and numbers.

## Limitations

- Very short messages ("call me", "ok sir") have too little text.
- Punjabi, Pashto and Sindhi are not covered.
- Someone who knows the rules can write around them.

## License

MIT
