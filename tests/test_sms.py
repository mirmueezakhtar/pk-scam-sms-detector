import csv
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from pk_scam_sms_detector import check, language, probability
from pk_scam_sms_detector.cli import main
from pk_scam_sms_detector.server import make_server
from pk_scam_sms_detector.text import ngrams, normalize, preprocess

DATA = Path(__file__).parent.parent / "data"


@pytest.mark.parametrize("text", [
    "BISP 8171: aap ki 13500 qist aa gayi hai, 300 fee bhejein aur CNIC number reply karein",
    "Your JazzCash account is blocked. Share the OTP code to verify now",
    "آپ کا انعام نکلا ہے، رقم حاصل کرنے کے لیے ابھی رابطہ کریں 03001234567",
    "Ghalti se 5000 aap ke number par chale gaye hain, please wapis bhej dein",
    "Ghar baithe kamayen 50000 monthly, registration fee 500 jama karwayen",
])
def test_scams(text):
    r = check(text)
    assert r.label == "scam" and r.reasons and r.kind


@pytest.mark.parametrize("text", [
    "Kal class 9 baje hai, notes le aana", "Your OTP is 445566. Do not share it with anyone.", "Ammi ne kaha hai doodh le aana",
    "Meeting moved to 3 pm tomorrow, room 204", "امی کہہ رہی ہیں کہ آتے ہوئے روٹی لے آنا",
])
def test_normal(text):
    assert check(text).label == "normal", check(text)


def test_sender_changes_the_result():
    text = "HBL: please visit your branch to update your record."
    assert check(text, "8425").score < check(text, "0345-1234567").score
    assert check(text, "+923451234567").reasons[0]["rule"] == "private-sender"
    assert check("Kal milte hain", "03451234567").label == "normal"


def test_otp_warning_is_not_a_request():
    assert not any(r["rule"] == "asks-secret" for r in check("Your code is 1234. Never share this code.").reasons)


def test_normalize():
    assert normalize("كيا  حال\u200f ۱۲") == "کیا حال 12"
    assert preprocess("Visit http://a.pk or 0300-1234567, Rs 500").split() == ["visit", "_url_", "or", "_phone_", ",", "rs", "000"]
    assert " ab" in ngrams("abc") and "abc " in ngrams("abc")


def test_language():
    assert [language(t) for t in ("Hello my friend", "aap kahan ho bhai", "آپ کہاں ہیں")] == ["english", "roman-urdu", "urdu"]


def test_quality_on_holdout():
    with open(DATA / "holdout.tsv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t", quoting=csv.QUOTE_NONE))
    right = sum((check(r["text"]).score >= 0.5) == (r["label"] == "scam") for r in rows)
    saved = json.loads((DATA / "metrics.json").read_text())["holdout_model_and_rules"]
    assert right == saved["tn"] + saved["tp"]  # the exported model gives exactly the published numbers


def test_no_holdout_text_in_training():
    train, hold = ({r.split("\t")[4] for r in (DATA / n).read_text(encoding="utf-8").splitlines()[1:]} for n in ("messages.tsv", "holdout.tsv"))
    assert not train & hold


def test_bad_input():
    for bad in ("", "   ", None, 5):
        with pytest.raises(ValueError):
            check(bad)
    assert 0 <= probability("??? !!!") <= 1


def test_cli(tmp_path, capsys):
    assert main(["check", "BISP ki qist ke liye 500 fee bhejein"]) == 1
    assert "8171" in capsys.readouterr().out
    assert main(["check", "Kal milte hain", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["label"] == "normal"
    f, out = tmp_path / "in.csv", tmp_path / "out.csv"
    f.write_text("id,text\n1,Kal milte hain\n2,\"Share your OTP code now, account blocked\"\n3,\n")
    assert main(["file", str(f), "-o", str(out)]) == 0
    rows = list(csv.DictReader(out.open()))
    assert [r["scam_label"] for r in rows] == ["normal", "scam", ""]
    assert main(["file", str(f), "--text-column", "nope"]) == 2


def test_api():
    srv = make_server(port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(data):
        return json.load(opener.open(urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/check", json.dumps(data).encode())))
    assert post({"text": "Share your OTP now"})["label"] == "scam"
    assert len(post({"messages": [{"text": "hi there"}, {"text": "aap ka code bhejein"}]})["results"]) == 2
    for bad in ({}, {"text": ""}, {"messages": [{}]}):
        with pytest.raises(urllib.error.HTTPError) as e:
            post(bad)
        assert e.value.code == 400
    srv.shutdown()
