# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
Differential test of the identifier validators (src/curblane/pii_ids.cpp) against python-stdnum, an independent implementation of the
same published rules. It is a test oracle only: nothing from it is shipped or linked.

  pip install python-stdnum
  python tests/ids_oracle.py build/tests/Release/curblane-ids-probe[.exe] [--n 20000] [--seed 1]

For each identifier type it makes random candidates of the right shape (with plausible dates where the number embeds one, so the
check digits are what is being tested), asks both implementations whether each is valid, and reports where they disagree:
  looser   we accept what the reference rejects: a possible false positive, always a bug to look at
  stricter we reject what the reference accepts: sometimes deliberate (a month or department the reference does not check), and
           listed in EXPECTED_STRICTER with the reason
Exit status is non-zero on any looser disagreement or an unexplained stricter one.
"""
import argparse
import os
import datetime
import random
import subprocess
import sys

from stdnum.br import cnpj as br_cnpj, cpf as br_cpf
from stdnum.ca import sin as ca_sin
from stdnum.cn import ric as cn_ric
from stdnum.de import idnr as de_idnr
from stdnum.es import dni as es_dni, nie as es_nie
from stdnum.eu import vat as eu_vat
from stdnum.fr import nir as fr_nir
from stdnum.gb import utr as gb_utr
from stdnum.ie import pps as ie_pps
from stdnum.in_ import aadhaar as in_aadhaar, pan as in_pan
from stdnum.it import codicefiscale as it_cf
from stdnum.jp import cn as jp_cn, in_ as jp_in
from stdnum.nl import bsn as nl_bsn
from stdnum.nz import ird as nz_ird
from stdnum.pl import pesel as pl_pesel
from stdnum.pt import nif as pt_nif
from stdnum.th import pin as th_pin
from stdnum.us import itin as us_itin
from stdnum.za import idnr as za_idnr
from stdnum.au import abn as au_abn, tfn as au_tfn
from stdnum.be import nn as be_nn
from stdnum.mx import curp as mx_curp, rfc as mx_rfc
from stdnum.au import acn as au_acn
from stdnum.it import iva as it_iva
from stdnum.de import vat as de_vat
from stdnum.se import orgnr as se_orgnr
from stdnum.sg import uen as sg_uen
from stdnum.in_ import gstin as in_gstin
from stdnum.kr import brn as kr_brn
from stdnum import luhn as std_luhn
from stdnum.cl import rut as cl_rut
from stdnum.ar import cuit as ar_cuit
from stdnum.il import idnr as il_idnr
from stdnum.my import nric as my_nric
from stdnum.tr import tckimlik as tr_tckn
from stdnum.ch import ssn as ch_ssn
from stdnum.id import nik as id_nik
from stdnum.bg import egn as bg_egn
from stdnum.cz import rc as cz_rc
from stdnum.ee import ik as ee_ik
from stdnum.lt import asmens as lt_asmens
from stdnum.gr import amka as gr_amka
from stdnum.hr import oib as hr_oib
from stdnum.ro import cnp as ro_cnp
from stdnum.si import emso as si_emso
from stdnum.at import vnr as at_vnr
from stdnum.is_ import kennitala as is_kennitala
from stdnum.gr import vat as gr_vat
from stdnum.pl import nip as pl_nip
from stdnum.si import ddv as si_ddv
from stdnum.dk import cvr as dk_cvr
from stdnum.no import orgnr as no_orgnr
from stdnum.fi import ytunnus as fi_ytunnus
from stdnum.fr import siren as fr_siren, siret as fr_siret
from stdnum.pt import cc as pt_cc
from stdnum.lv import pvn as lv_pvn

EXPECTED_STRICTER = {
    "EuVat": "a Czech or Slovak birth number with a month that is never issued (41 to 49, 91 to 99): the reference does not look at it",
    "FrNir": "we also require a plausible sex digit, month and department, which the reference does not look at",
    "BeNationalNumber": "we accept month 1-12 only; the reference also accepts the 'bis' months (21-32) used for foreigners",
    "ItFiscalCode": "we do not accept the omocodia forms (letters in place of digits)",
    "CnResidentId": "region codes are not checked on either side here (the oracle below ignores them too)",
    "ZaId": "we also require a plausible citizenship digit",
    "InPan": "the reference accepts the 4th letter K only for some holders; we accept the documented set",
    "UsItin": "we require the documented group ranges only",
}


def digits(n):
    return "".join(random.choice("0123456789") for _ in range(n))


def letters(n):
    return "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(n))


def date(lo=1940, hi=2010):
    d = datetime.date(random.randint(lo, hi), random.randint(1, 12), random.randint(1, 28))
    return d


def rnd_ric():
    d = date()
    return random.choice(["11", "31", "44", "51", "61"]) + digits(4) + d.strftime("%Y%m%d") + digits(3) + random.choice(digits(10) + "X")


def rnd_pesel():
    d = date()
    month = d.month + (20 if d.year >= 2000 else 0)
    return f"{d.year % 100:02d}{month:02d}{d.day:02d}" + digits(5)


def rnd_nir():
    return random.choice("12") + f"{random.randint(40, 99):02d}{random.randint(1, 12):02d}{random.randint(1, 95):02d}" + digits(6) + digits(2)


def rnd_be():
    d = date(1950, 1999)
    return d.strftime("%y%m%d") + digits(3) + digits(2)


def rnd_cf():
    return letters(6) + digits(2) + random.choice("ABCDEHLMPRST") + f"{random.randint(1, 28):02d}" + random.choice("ABCDEFGHILMZ") + digits(3) + random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def rnd_za():
    d = date(1950, 1999)
    return d.strftime("%y%m%d") + digits(4) + random.choice("01") + "8" + digits(1)


def rnd_pps():
    return digits(7) + random.choice("ABCDEFGHIJKLMNOPQRSTUVW") + random.choice(["", "", "A", "B", "H", "W", "X"])


def rnd_ird():
    return str(random.randint(10000000, 149999999))


def rnd_nie():
    return random.choice("XYZ") + digits(7) + random.choice("ABCDEFGHJKLMNPQRSTVWXYZ")


def rnd_pan():
    return letters(3) + random.choice("ABCFGHLJPTK") + letters(1) + digits(4) + letters(1)


def rnd_itin():
    return "9" + digits(2) + f"{random.randint(50, 99):02d}" + digits(4)


def rnd_utr():
    return digits(10)


def _yymmdd(extra_month=0):
    return f"{random.randint(0, 99):02d}{random.randint(1, 12) + extra_month:02d}{random.randint(1, 31):02d}"


def rnd_curp():
    state = random.choice(sorted(mx_curp._valid_states) + ["XX", "ZZ"])
    return letters(4) + _yymmdd() + random.choice("HMX") + state + letters(3) + random.choice("0123456789" + "ABCDEFGHIJ") + digits(1)


def rnd_rut():
    return digits(random.choice([7, 8])) + random.choice("0123456789K")


def rnd_cuit():
    return random.choice(["20", "23", "24", "27", "30", "33", "34", "50", "51", "55", "10", "99"]) + digits(9)


def rnd_my_nric():
    return _yymmdd() + f"{random.randint(0, 99):02d}" + digits(4)


def rnd_nik():
    from stdnum import numdb
    region = f"{random.randint(11, 99):02d}{random.randint(0, 99):02d}"
    return region + f"{random.randint(1, 99):02d}" + f"{random.randint(1, 31) + random.choice([0, 40]):02d}" + f"{random.randint(1, 12):02d}" + digits(2) + digits(4)


def rnd_egn():
    return f"{random.randint(0, 99):02d}{random.randint(1, 12) + random.choice([0, 20, 40]):02d}{random.randint(1, 31):02d}" + digits(4)


def rnd_cz_rc():
    n = random.choice([9, 10])
    return f"{random.randint(0, 99):02d}{random.randint(1, 12) + random.choice([0, 20, 50, 70]):02d}{random.randint(1, 31):02d}" + digits(n - 6)


def rnd_personal_code():
    return random.choice("0123456789") + _yymmdd()[0:2] + f"{random.randint(1, 12):02d}{random.randint(1, 31):02d}" + digits(4)


def rnd_amka():
    return f"{random.randint(1, 31):02d}{random.randint(1, 12):02d}{random.randint(0, 99):02d}" + digits(5)


def rnd_cnp():
    return random.choice("0123456789") + _yymmdd() + f"{random.randint(0, 99):02d}" + digits(4)


def rnd_emso():
    return f"{random.randint(1, 31):02d}{random.randint(1, 12):02d}{random.randint(0, 999):03d}" + digits(6)


def rnd_rfc():
    """3 or 4 name characters (& and the N-tilde included), a date, a homoclave; the check character is right half of the time."""
    person = random.random() < 0.6
    name = "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 3 + "&\u00d1") for _ in range(4 if person else 3))
    body = name + _yymmdd() + random.choice("123456789ABCDEFGHIJKLMNOPQRSTUV") + random.choice("123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    try:
        check = mx_rfc.calc_check_digit(body)
    except Exception:
        check = "0"
    return body + (check if random.random() < 0.5 else random.choice("0123456789A"))


def rnd_it_vat():
    n = digits(7) + random.choice([f"{random.randint(0, 130):03d}", "888", "999"]) + digits(1)
    return ("IT" if random.random() < 0.3 else "") + n


def rnd_de_vat():
    return ("DE" if random.random() < 0.3 else "") + random.choice("0123456789") + digits(8)


def rnd_uen():
    k = random.random()
    if k < 0.34:
        return digits(8) + random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    if k < 0.67:
        return f"{random.randint(1990, 2030)}" + digits(5) + random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    return random.choice("RST") + f"{random.randint(0, 99):02d}" + random.choice(sorted(sg_uen.OTHER_UEN_ENTITY_TYPES + ("ZZ",))) + digits(4) + random.choice("ABCDEFGHJKLMNPQRSTUVWX")


def rnd_gstin():
    state = f"{random.randint(0, 38):02d}"
    pan = letters(3) + random.choice("ABCFGHLJPTK") + letters(1) + digits(4) + letters(1)
    body = state + pan + random.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") + "Z"
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    try:
        check = std_luhn.calc_check_digit(body, alphabet)
    except Exception:
        check = "0"
    return body + (check if random.random() < 0.5 else random.choice(alphabet))


def rnd_se_orgnr():
    return digits(10)


def rnd_kr_brn():
    return f"{random.randint(90, 999):03d}" + digits(2) + digits(4) + digits(1)


def npi_ref(v):
    """The NPI check, written from the CMS description: Luhn over the number with the prefix 80840."""
    return len(v) == 10 and v.isdigit() and v[0] in "12" and std_luhn.is_valid("80840" + v)


def rvnr_ref(v):
    """Pension insurance number: area(2) birth date(6) letter serial(2) check(1); the letter is its alphabet position."""
    if len(v) != 12 or not (v[:8].isdigit() and v[8].isalpha() and v[8].isupper() and v[9:].isdigit()):
        return False
    d, m, y = int(v[2:4]), int(v[4:6]), int(v[6:8])
    ok = False
    for century in (1900, 2000):
        try:
            datetime.date(century + y, m, d)
            ok = True
        except ValueError:
            pass
    if not ok:
        return False
    digits12 = v[:8] + f"{ord(v[8]) - 64:02d}" + v[9:11]
    total = sum(sum(divmod(int(c) * w, 10)) for c, w in zip(digits12, (2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1)))
    return total % 10 == int(v[11])


def kvnr_ref(v):
    if len(v) != 10 or not (v[0].isalpha() and v[0].isupper() and v[1:].isdigit()):
        return False
    digits10 = f"{ord(v[0]) - 64:02d}" + v[1:9]
    total = sum(sum(divmod(int(c) * (1 + i % 2), 10)) for i, c in enumerate(digits10))
    return total % 10 == int(v[9])


def mbi_ref(v):
    """Medicare beneficiary identifier: position 1 digit 1-9, 2 letter, 3 letter or digit, 4 digit, 5 letter, 6 letter or digit, 7 digit,
    8-9 letters, 10-11 digits; the letters S L O I B Z are never used."""
    import re
    return bool(re.fullmatch(r"[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9][AC-HJKMNP-RT-Y]{2}[0-9]{2}", v))


def rnd_mbi():
    letters_ok = "ABCDEFGHJKMNPQRSTUVWXYZ"   # includes some the standard excludes, so the letter rule is what is tested
    pick = lambda: random.choice(letters_ok + "SLOIBZ")
    either = lambda: random.choice(letters_ok + "0123456789")
    return random.choice("0123456789") + pick() + either() + digits(1) + pick() + either() + digits(1) + pick() + pick() + digits(2)


def rnd_cnpj_mixed():
    if random.random() < 0.5:
        return digits(14)
    return "".join(random.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(12)) + digits(2)


def date6():
    return f"{random.randint(1, 28):02d}{random.randint(1, 12):02d}{random.randint(0, 99):02d}"


def rnd_lv_pk():
    if random.random() < 0.3:
        return "32" + digits(9)
    return date6() + random.choice("012") + digits(4)


def _luhn_ok(v):
    total = 0
    for i, c in enumerate(reversed(v)):
        n = int(c) * (2 if i % 2 == 1 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
       [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
       [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
       [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def _verhoeff_ok(v):
    c = 0
    for i, ch in enumerate(reversed(v)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def rdate_digits():
    return f"{random.randint(1940, 2005)}{random.randint(1, 12):02d}{random.randint(1, 28):02d}"


def lu_matricule_ref(v):
    """The matricule: a real birth date, a Luhn digit over the first eleven digits and a Verhoeff digit over the first twelve."""
    try:
        datetime.date(int(v[:4]), int(v[4:6]), int(v[6:8]))
    except ValueError:
        return False
    return _luhn_ok(v[:12]) and _verhoeff_ok(v)


EU_VAT_FORMS = {"AT": lambda: "U" + digits(8), "BE": lambda: random.choice("01") + digits(9), "BG": lambda: digits(9),
                "CY": lambda: digits(8) + random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), "CZ": lambda: random.choice([digits(8), "6" + digits(8), digits(9), digits(10)]),
                "DK": lambda: digits(8), "EE": lambda: digits(9), "EL": lambda: digits(9), "FI": lambda: digits(8),
                "FR": lambda: random.choice([digits(2), random.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") + digits(1), digits(1) + random.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")]) + digits(9),
                "HR": lambda: digits(11), "HU": lambda: digits(8),
                "IE": lambda: random.choice([digits(7) + random.choice("WABCDEFGHIJKLMNOPQRSTUV"), digits(7) + random.choice("WABCDEFGHIJKLMNOPQRSTUV") + random.choice("AHW"),
                                             digits(1) + random.choice("ABCDEF+*") + digits(5) + random.choice("WABCDEFGHIJKLMNOPQRSTUV")]),
                "LT": lambda: random.choice([digits(7) + "1" + digits(1), digits(10) + "1" + digits(1)]), "LU": lambda: digits(8),
                "LV": lambda: random.choice([random.choice("456789") + digits(10), "32" + digits(9), f"{random.randint(1, 28):02d}{random.randint(1, 12):02d}{random.randint(0, 99):02d}{random.randint(0, 2)}" + digits(4)]), "MT": lambda: digits(8), "NL": lambda: digits(9) + "B" + digits(2),
                "PL": lambda: digits(10), "PT": lambda: digits(9), "RO": lambda: digits(random.randint(2, 10)), "SE": lambda: digits(10) + "01",
                "SI": lambda: digits(8), "SK": lambda: digits(10)}


def rnd_eu_vat():
    country = random.choice(list(EU_VAT_FORMS))
    return country + EU_VAT_FORMS[country]()


def eu_vat_ref(v):
    return eu_vat.is_valid(v)


def hu_taxid_ref(v):
    """adoazonosito jel: 8, five digits of days since 1867-01-01, three of counter, a check digit (the weighted sum modulo 11)."""
    if v[0] != "8" or int(v[1:6]) > 60000:
        return False
    total = sum(i * int(d) for i, d in enumerate(v[:9], start=1))
    return total % 11 == int(v[9])


def alnum(n):
    return "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(n))


# type -> (candidate generator, the reference's verdict)
ORACLE = {
    "AtSvnr": (lambda: digits(4) + date6(), at_vnr.is_valid),
    "IsKennitala": (lambda: date6() + digits(3) + random.choice("09"), is_kennitala.is_valid),
    "GrAfm": (lambda: digits(9), lambda v: gr_vat.is_valid(v) and len(set(v)) > 1),   # the reference accepts 000000000; we do not
    "PlNip": (lambda: digits(10), lambda v: pl_nip.is_valid(v) and len(set(v)) > 1),
    "SiDavcna": (lambda: digits(8), si_ddv.is_valid),
    "DkCvr": (lambda: digits(8), dk_cvr.is_valid),
    "NoOrgNr": (lambda: digits(9), lambda v: no_orgnr.is_valid(v) and v[0] != "0"),   # the reference does not know a number cannot start with 0
    "FiYtunnus": (lambda: digits(8), fi_ytunnus.is_valid),
    "FrSiren": (lambda: digits(9), lambda v: fr_siren.is_valid(v) and len(set(v)) > 1),
    "FrSiret": (lambda: digits(14), fr_siret.is_valid),
    "PtCc": (lambda: digits(9) + alnum(2) + digits(1), pt_cc.is_valid),
    "LvPersonasKods": (rnd_lv_pk, lambda v: lv_pvn.is_valid(v) and v[0] <= "3"),   # the reference also takes the 11-digit VAT numbers of legal entities
    # no module in the reference library: the published rules, written out again from the Hungarian authorities' descriptions
    "LuMatricule": (lambda: rdate_digits() + digits(5), lu_matricule_ref),
    "MtIdCard": (lambda: digits(7) + random.choice("MGAPLHBZXQ"), lambda v: v[0] != "0" and v[7] in "MGAPLHBZ"),
    "EuVat": (rnd_eu_vat, eu_vat_ref),
    "HuTaj": (lambda: digits(9), lambda v: sum(int(d) * w for d, w in zip(v[:8], (3, 7, 3, 7, 3, 7, 3, 7))) % 10 == int(v[8])),
    "HuTaxId": (lambda: "8" + f"{random.randint(0, 99999):05d}" + digits(4), hu_taxid_ref),
    "MxCurp": (rnd_curp, lambda v: mx_curp.is_valid(v)),
    "ClRut": (rnd_rut, cl_rut.is_valid),
    "ArCuit": (rnd_cuit, ar_cuit.is_valid),
    "IlId": (lambda: digits(9), il_idnr.is_valid),
    "MyNric": (rnd_my_nric, my_nric.is_valid),
    "TrTckn": (lambda: random.choice("123456789") + digits(10), tr_tckn.is_valid),
    "ChAhv": (lambda: "756" + digits(10), ch_ssn.is_valid),
    "IdNik": (rnd_nik, id_nik.is_valid),
    "BgEgn": (rnd_egn, bg_egn.is_valid),
    "CzRc": (rnd_cz_rc, cz_rc.is_valid),
    "EeIk": (rnd_personal_code, ee_ik.is_valid),
    "LtAsmens": (rnd_personal_code, lt_asmens.is_valid),
    "GrAmka": (rnd_amka, gr_amka.is_valid),
    "HrOib": (lambda: digits(11), hr_oib.is_valid),
    "RoCnp": (rnd_cnp, ro_cnp.is_valid),
    "SiEmso": (rnd_emso, si_emso.is_valid),
    "AuAcn": (lambda: digits(9), au_acn.is_valid),
    "ItVat": (rnd_it_vat, it_iva.is_valid),
    "DeVatId": (rnd_de_vat, de_vat.is_valid),
    "SeOrgNr": (rnd_se_orgnr, lambda v: se_orgnr.is_valid(v) and v[2] >= "2"),   # the reference does not know the third digit is 2 or more
    "SgUen": (rnd_uen, sg_uen.is_valid),
    "InGstin": (rnd_gstin, in_gstin.is_valid),
    "KrBrn": (rnd_kr_brn, kr_brn.is_valid),
    "UsNpi": (lambda: random.choice("012") + digits(9), npi_ref),
    "DeRvnr": (lambda: digits(2) + f"{random.randint(0, 33):02d}{random.randint(0, 14):02d}{random.randint(0, 99):02d}" + letters(1) + digits(3), rvnr_ref),
    "DeKvnr": (lambda: letters(1) + digits(9), kvnr_ref),
    "UsMbi": (rnd_mbi, mbi_ref),
    "MxRfc": (rnd_rfc, lambda v: mx_rfc.is_valid(v, validate_check_digits=True)),
    "BrCpf": (lambda: digits(11), br_cpf.is_valid),
    "BrCnpj": (rnd_cnpj_mixed, br_cnpj.is_valid),
    "CnResidentId": (rnd_ric, lambda v: (v[-1] == cn_ric.calc_check_digit(v)) and _ric_date_ok(v)),
    "JpMyNumber": (lambda: digits(12), jp_in.is_valid),
    "JpCorporateNumber": (lambda: digits(13), jp_cn.is_valid),
    "UsItin": (rnd_itin, lambda v: us_itin.is_valid(v) or 50 <= int(v[3:5]) <= 65),   # the IRS added groups 50-65 in 2013; the reference predates it
    "EsNif": (lambda: digits(8) + random.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"), es_dni.is_valid),
    "EsNie": (rnd_nie, es_nie.is_valid),
    "FrNir": (rnd_nir, fr_nir.is_valid),
    "DeTaxId": (lambda: str(random.randint(1, 9)) + digits(10), de_idnr.is_valid),
    "ItFiscalCode": (rnd_cf, it_cf.is_valid),
    "NlBsn": (lambda: digits(9), nl_bsn.is_valid),
    "IePps": (rnd_pps, ie_pps.is_valid),
    "PlPesel": (rnd_pesel, pl_pesel.is_valid),
    "BeNationalNumber": (rnd_be, lambda v: be_nn.is_valid(v) and _be_check_ok(v)),
    "PtNif": (lambda: digits(9), pt_nif.is_valid),
    "UkUtr": (rnd_utr, gb_utr.is_valid),
    "AuTfn": (lambda: digits(9), au_tfn.is_valid),
    # the reference only makes the check numbers 11-99; the ATO rule (a weighted sum divisible by 89) also allows 10 where it makes 99
    "AuAbn": (lambda: digits(11), lambda v: au_abn.is_valid(v) or (v.startswith("10") and au_abn.is_valid("99" + v[2:]))),
    "CaSin": (lambda: digits(9), ca_sin.is_valid),
    "NzIrd": (rnd_ird, nz_ird.is_valid),
    "InAadhaar": (lambda: random.choice("23456789") + digits(11), in_aadhaar.is_valid),
    "InPan": (rnd_pan, in_pan.is_valid),
    "ZaId": (rnd_za, za_idnr.is_valid),
    "ThTnin": (lambda: random.choice("12345678") + digits(12), th_pin.is_valid),
}


def _ric_date_ok(v):
    try:
        datetime.date(int(v[6:10]), int(v[10:12]), int(v[12:14]))
        return 1900 <= int(v[6:10]) <= 2100
    except ValueError:
        return False


def _be_check_ok(v):
    n = int(v[:9])
    key = int(v[9:])
    return 97 - n % 97 == key or 97 - (n + 2000000000) % 97 == key


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("probe")
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    random.seed(args.seed)
    cases = []
    for t, (gen, _) in ORACLE.items():
        for _ in range(args.n):
            cases.append((t, gen()))
    inp = "\n".join(f"{t}\t{v}" for t, v in cases) + "\n"
    out = subprocess.run([os.path.abspath(args.probe)], input=inp, capture_output=True, text=True, encoding="utf-8", check=True).stdout.split()
    assert len(out) == len(cases), (len(out), len(cases))
    stats = {t: {"both_valid": 0, "both_invalid": 0, "looser": [], "stricter": []} for t in ORACLE}
    for (t, v), mine in zip(cases, out):
        ref = bool(ORACLE[t][1](v)) if not _raises(ORACLE[t][1], v) else False
        mine = mine == "1"
        s = stats[t]
        if mine and ref: s["both_valid"] += 1
        elif not mine and not ref: s["both_invalid"] += 1
        elif mine: s["looser"].append(v)
        else: s["stricter"].append(v)
    bad = 0
    print(f"{'type':20s} {'valid':>7s} {'invalid':>8s} {'looser':>7s} {'stricter':>9s}")
    for t, s in stats.items():
        print(f"{t:20s} {s['both_valid']:7d} {s['both_invalid']:8d} {len(s['looser']):7d} {len(s['stricter']):9d}")
        if s["both_valid"] == 0:
            print(f"    !! no value was valid for both: the generator or the validator never produced one")
            bad += 1
        if s["looser"]:
            print(f"    !! LOOSER than the reference, e.g. {s['looser'][:4]}")
            bad += 1
        if s["stricter"] and t not in EXPECTED_STRICTER:
            print(f"    !! stricter than the reference, e.g. {s['stricter'][:4]}")
            bad += 1
        elif s["stricter"]:
            print(f"    (stricter, expected: {EXPECTED_STRICTER[t]}) e.g. {s['stricter'][:3]}")
    sys.exit(1 if bad else 0)


def _raises(f, v):
    try:
        f(v)
        return False
    except Exception:  # noqa: BLE001
        return True


if __name__ == "__main__":
    main()
