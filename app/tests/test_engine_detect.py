# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Pattern detectors and check-digit validators. Known-valid examples are public test values
(documentation examples) or were produced by the independent generators in bench/idgen.py."""
import pytest

from extratunnel.engine.detect import patterns, secrets, structure
from extratunnel.engine.detect import validators as V
from extratunnel.engine.sealer import Policy, Sealer

VALID = [
    (V.luhn, "4539 1488 0343 6467"), (V.card, "4111111111111111"), (V.card, "3714 496353 98431"),
    (V.iban, "GB82 WEST 1234 5698 7654 32"), (V.iban, "DE89370400440532013000"), (V.iban, "IT78C0033907579383470174681"),
    (V.bic, "DEUTDEFF"), (V.bic, "EHWDGB2L772"),
    (V.aba, "021000021"), (V.aba, "100326998"),
    (V.us_ssn, "573-25-7331"), (V.us_itin, "982-80-6287"),
    (V.uk_nino, "AB123456C"), (V.uk_nino, "ZN 46 11 13 B"), (V.uk_nhs, "943 476 5919"), (V.uk_nhs, "6791601108"),
    (V.ca_sin, "046 454 286"), (V.au_tfn, "123 456 782"), (V.au_abn, "51 824 753 556"), (V.au_medicare, "2123 45670 1"),
    (V.in_aadhaar, "3672 0550 1565"), (V.in_pan, "JJLFH9670G"), (V.in_gstin, "27AAPFU0939F1ZV"), (V.in_gstin, "10SQFBT9160H3Z1"),
    (V.de_steuerid, "86095742719"), (V.fr_nir, "1 84 12 76 451 089 46"), (V.fr_nir, "283034977645916"),
    (V.es_dni, "12345678Z"), (V.es_nie, "X1234567L"), (V.it_cf, "RSSMRA85T10A562S"),
    (V.eu_vat, "ATU56986799"), (V.eu_vat, "NL123456789B01"), (V.eu_vat, "IT00743110157"),
    (V.br_cpf, "529.982.247-25"), (V.br_cnpj, "11.222.333/0001-81"), (V.sg_nric, "S1234567D"), (V.sg_nric, "F8205928T"),
    (V.ipv4, "192.168.201.40"), (V.ipv6, "2001:db8:85a3::8a2e:370:7334"), (V.ipv6, "9c1e:581c:1eee:29c2:c3d0:30ac:951c:2b1d"),
    (V.btc_base58, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), (V.btc_base58, "3CTjShn1eLWR2iWmU2PhR7cH6TXSzQk2NP"),
]
INVALID = [
    (V.card, "4539 1488 0343 6468"), (V.card, "1111111111111111"), (V.iban, "GB82 WEST 1234 5698 7654 33"),
    (V.aba, "021000022"), (V.us_ssn, "000-12-3456"), (V.us_ssn, "666-12-3456"), (V.us_ssn, "912-12-3456"),
    (V.uk_nino, "QQ123456C"), (V.uk_nhs, "943 476 5918"), (V.ca_sin, "046 454 287"), (V.au_tfn, "123 456 783"),
    (V.au_abn, "51 824 753 557"), (V.in_aadhaar, "3672 0550 1566"), (V.in_aadhaar, "1672 0550 1565"),
    (V.in_gstin, "27AAPFU0939F1ZW"), (V.de_steuerid, "86095742710"), (V.fr_nir, "1 84 12 76 451 089 47"),
    (V.es_dni, "12345678A"), (V.es_nie, "X1234567A"), (V.it_cf, "RSSMRA85T10A562T"), (V.br_cpf, "529.982.247-26"),
    (V.br_cpf, "111.111.111-11"), (V.br_cnpj, "11.222.333/0001-82"), (V.sg_nric, "S1234567A"), (V.ipv4, "256.1.1.1"),
    (V.ipv6, "12:30:45"), (V.btc_base58, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
]


@pytest.mark.parametrize("fn,value", VALID, ids=lambda x: getattr(x, "__name__", str(x)))
def test_validators_accept_valid(fn, value):
    assert fn(value)


@pytest.mark.parametrize("fn,value", INVALID, ids=lambda x: getattr(x, "__name__", str(x)))
def test_validators_reject_invalid(fn, value):
    assert not fn(value)


def kinds(text, smart=False):
    return {(text[s:e], kind) for s, e, typ, kind in patterns.scan(text, smart)}


def types(text, smart=False):
    return {(text[s:e], typ) for s, e, typ, kind in patterns.scan(text, smart)}


DETECT = [
    ("card 4539 1488 0343 6467 on file", "4539 1488 0343 6467", "card"),
    ("amex 3714 496353 98431 ok", "3714 496353 98431", "card"),
    ("pay to GB82 WEST 1234 5698 7654 32 today", "GB82 WEST 1234 5698 7654 32", "iban"),
    ("pay to DE89370400440532013000 today", "DE89370400440532013000", "iban"),
    ("SWIFT code DEUTDEFF please", "DEUTDEFF", "bic"),
    ("my social is 573-25-7331 ok", "573-25-7331", "us_ssn"),
    ("ITIN 982-80-6287", "982-80-6287", "us_itin"),
    ("EIN 36-0007900 for the firm", "36-0007900", "us_ein"),
    ("routing number 021000021", "021000021", "aba"),
    ("NI number ZN 46 11 13 B", "ZN 46 11 13 B", "uk_nino"),
    ("her NHS number is 943 476 5919", "943 476 5919", "uk_nhs"),
    ("SIN 046-454-286", "046-454-286", "ca_sin"),
    ("ABN 51 824 753 556", "51 824 753 556", "au_abn"),
    ("Medicare 2123 45670 1", "2123 45670 1", "au_medicare"),
    ("Aadhaar 3672 0550 1565 verified", "3672 0550 1565", "in_aadhaar"),
    ("PAN JJLFH9670G", "JJLFH9670G", "in_pan"),
    ("GSTIN 27AAPFU0939F1ZV", "27AAPFU0939F1ZV", "in_gstin"),
    ("IFSC IDFB0480664", "IDFB0480664", "in_ifsc"),
    ("pay rajesh88@okaxis now", "rajesh88@okaxis", "in_upi"),
    ("Steuer-ID 86095742719", "86095742719", "de_steuerid"),
    ("NIR 1 84 12 76 451 089 46", "1 84 12 76 451 089 46", "fr_nir"),
    ("DNI 12345678Z", "12345678Z", "es_dni"),
    ("NIE X1234567L", "X1234567L", "es_nie"),
    ("codice fiscale RSSMRA85T10A562S", "RSSMRA85T10A562S", "it_cf"),
    ("VAT number ATU56986799", "ATU56986799", "eu_vat"),
    ("CPF 529.982.247-25", "529.982.247-25", "br_cpf"),
    ("CNPJ 11.222.333/0001-81", "11.222.333/0001-81", "br_cnpj"),
    ("NRIC S1234567D", "S1234567D", "sg_nric"),
    ("passport number K1234567 expires soon", "K1234567", "passport"),
    ("I entered MZ8245901 as the passport number", "MZ8245901", "passport"),
    ("driver's license number D1234567", "D1234567", "licence"),
    ("call +44 20 7946 0958 today", "+44 20 7946 0958", "phone_intl"),
    ("call (415) 555-0132 today", "(415) 555-0132", "phone"),
    ("reach us at +1-626-213-0319x14495 please", "+1-626-213-0319x14495", "phone_intl"),
    ("host 10.20.30.40 is down", "10.20.30.40", "ipv4"),
    ("from 2001:db8:85a3::8a2e:370:7334 port 22", "2001:db8:85a3::8a2e:370:7334", "ipv6"),
    ("mac 87-38-7f-b7-0a-58 seen", "87-38-7f-b7-0a-58", "mac"),
    ("send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "btc_wallet"),
    ("send to 0xd52bf63d4f62f02498a7844d0fa525133990d145", "0xd52bf63d4f62f02498a7844d0fa525133990d145", "eth_wallet"),
    ("send to bc1qyn4dz0990udz6ghkyycg6w4dcjy7qrlzcym2fy", "bc1qyn4dz0990udz6ghkyycg6w4dcjy7qrlzcym2fy", "btc_wallet"),
    ("lives at 221B Baker Street, London NW1 6XE", "221B Baker Street, London NW1 6XE", "address"),
    ("ship to 742 Evergreen Terrace, Springfield, IL 62704", "742 Evergreen Terrace, Springfield, IL 62704", "address"),
    ("Büro: Hauptstraße 12, 10115 Berlin", "Hauptstraße 12, 10115 Berlin", "address"),
    ("adresse: 8 rue de la Paix, 75002 Paris", "8 rue de la Paix, 75002 Paris", "address"),
    ("postcode SW1A 1AA", "SW1A 1AA", "postcode"),
    ("my card is 4 5 3 9 1 4 8 8 0 3 4 3 6 4 6 7 ok", "4 5 3 9 1 4 8 8 0 3 4 3 6 4 6 7", "card"),
    ("card ４５３９１４８８０３４３６４６７ declined", "４５３９１４８８０３４３６４６７", "card"),
    ("reach me at priya dot sharma at gmail dot com after six", "priya dot sharma at gmail dot com", "email_spelled"),
    ("send it to priya.sharma [at] gmail [dot] com", "priya.sharma [at] gmail [dot] com", "email_obfuscated"),
    ("call me on nine eight seven six five four three two one zero tonight", "nine eight seven six five four three two one zero", "digit_words"),
]


@pytest.mark.parametrize("text,value,kind", DETECT, ids=[d[2] + ":" + d[1][:18] for d in DETECT])
def test_pattern_detected(text, value, kind):
    assert (value, kind) in kinds(text), sorted(kinds(text))
    # and it never survives sealing, in either mode
    for mode in ("strict", "smart"):
        out = Sealer(Policy(mode=mode, detector="off")).seal(text).text
        assert value not in out, (mode, out)


def test_checksums_prevent_false_positives():
    assert not any(k == "card" for _, k in kinds("order 4539 1488 0343 6468 shipped"))      # Luhn fails
    assert not any(k == "in_aadhaar" for _, k in kinds("batch 3672 0550 1566"))
    assert not any(k == "iban" for _, k in kinds("ref GB82WEST12345698765433"))
    assert kinds("version 1.2.3 released on port 8080 with 1024 workers", smart=True) == set()
    assert not any(t == "IP" for _, t in types("listen on 127.0.0.1 and 0.0.0.0"))


SECRETS = [
    ('STRIPE_KEY = "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"', "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"),
    ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("token: ghp_16C7e42F292c6912E7710c838347Ae178B4a", "ghp_16C7e42F292c6912E7710c838347Ae178B4a"),
    ("GITLAB=glpat-AbCdEfGhIjKlMnOpQrSt", "glpat-AbCdEfGhIjKlMnOpQrSt"),
    ("slack xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx", "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
    ("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD", "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD"),
    ("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"),
    ("maps key AIzaSyA1234567890abcdefghijklmnopqrstuvw", "AIzaSyA1234567890abcdefghijklmnopqrstuvw"),
    ("jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
    ('DB = "postgres://billing_admin:Zx9!kQ2mVp@db.internal.fernhill-logistics.com:5432/billing"', "Zx9!kQ2mVp"),
    ("curl -H 'Authorization: Bearer abcdEFGH1234ijklMNOP5678qrst' https://api.example.com", "abcdEFGH1234ijklMNOP5678qrst"),
    ("# password hint: Sakura2019!", "Sakura2019!"),
    ("password: sunshine", "sunshine"),
    ("pwd = hunter2", "hunter2"),
    ("my password is correct-horse-battery", "correct-horse-battery"),
    ('"client_secret": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"', "9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
    ("AccountKey=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmn==;EndpointSuffix=core.windows.net",
     "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmn=="),
    ("the temp credential is Ocean99$ for now", "Ocean99$"),
]


@pytest.mark.parametrize("text,value", SECRETS, ids=[s[1][:16] for s in SECRETS])
def test_secret_never_survives(text, value):
    for mode in ("strict", "smart"):
        out = Sealer(Policy(mode=mode, detector="off")).seal(text).text
        assert value not in out, (mode, out)


def test_private_key_block_is_one_handle():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7x\nabcDEF123+/=\n-----END RSA PRIVATE KEY-----"
    for mode in ("strict", "smart"):
        s = Sealer(Policy(mode=mode, detector="off"))
        out = s.seal("key:\n" + pem + "\ndone").text
        assert "MIIEow" not in out and "PRIVATE KEY" not in out
        assert any(e.type == "SECRET" and e.text == pem for e in s.vault.entries.values())


def test_code_references_are_not_secrets():
    text = 'token = get_token()\napi_key = os.environ["API_KEY"]\npassword = None\nkey = "name"\n'
    out = Sealer(Policy(mode="smart", detector="off")).seal(text).text
    assert out == text
    assert secrets.scan("integrity sha512-" + "A1b2" * 22) == []


def test_classify_key():
    c = structure.classify_key
    assert c("full_name")[0] == "NAME" and c("customerName")[0] == "NAME" and c("name")[0] == "NAME?"
    assert c("balance_usd") == ("AMT", "USD") and c("salary_eur") == ("AMT", "EUR") and c("amount")[0] == "AMT"
    assert c("card_number")[0] == "CARD" and c("ssn")[0] == "ID" and c("Date of Birth")[0] == "DATE"
    assert c("phone")[0] == "PHONE" and c("e_mail")[0] == "EMAIL" and c("password")[0] == "SECRET"
    for benign in ("file_name", "hostname", "table_name", "customer_id", "status", "notes", "rate", "payment_method", "count"):
        assert c(benign)[0] is None, benign
