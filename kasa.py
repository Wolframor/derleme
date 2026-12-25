#!/usr/bin/env python3
"""Şifreli kutu: AES-256-CTR (openssl) ve HMAC-SHA256 (önce şifrele, sonra imzala).

  KASA=<64 onaltılık hane> python3 kasa.py kapat <dosya> <kutu> <etiket>
  KASA=<64 onaltılık hane> python3 kasa.py ac    <kutu> <dosya> <etiket>

Kutu: "KASA2" + 32 bayt imza + openssl çıktısı (tuzu içindedir). Etiket (ör. "gunluk:123") imzaya girer: bir kutu başkasının yerine açılmaz.
İmza tutmadan tek bayt çözülmez. Anahtar yalnız ortamdan okunur, ekrana yazılmaz.
"""
import hashlib
import hmac
import os
import shutil
import subprocess
import sys

BAS = b"KASA2"
PARCA = 1 << 20


def _anahtarlar():
    a = os.environ.get("KASA", "").strip()
    try:
        ham = bytes.fromhex(a)
    except ValueError:
        ham = b""
    if len(ham) != 32:
        sys.exit("HATA: anahtar yok ya da biçimi yanlış")
    return (hmac.new(ham, b"sifre", hashlib.sha256).hexdigest(), hmac.new(ham, b"imza", hashlib.sha256).digest())


def _openssl(coz, sifre, giren, cikan):
    yol = shutil.which("openssl")
    if not yol:
        sys.exit("HATA: openssl bulunamadı")
    k = [yol, "enc"] + (["-d"] if coz else []) + ["-aes-256-ctr", "-salt", "-pbkdf2", "-iter", "10000", "-md", "sha256", "-pass", "env:KASA_SIFRE"]
    o = {q: v for q, v in os.environ.items() if q != "KASA"}
    return subprocess.Popen(k, stdin=giren, stdout=cikan, env={**o, "KASA_SIFRE": sifre})


def _imza(anahtar, etiket):
    e = etiket.encode()
    return hmac.new(anahtar, BAS + len(e).to_bytes(4, "big") + e, hashlib.sha256)


def kapat(kaynak, kutu, etiket):
    sifre, imza = _anahtarlar()
    h = _imza(imza, etiket)
    with open(kaynak, "rb") as g, open(kutu, "wb") as c:
        c.write(BAS + bytes(32))
        p = _openssl(False, sifre, g, subprocess.PIPE)
        for b in iter(lambda: p.stdout.read(PARCA), b""):
            h.update(b)
            c.write(b)
        if p.wait() != 0:
            sys.exit("HATA: şifrelenemedi")
        c.seek(len(BAS))
        c.write(h.digest())


def ac(kutu, hedef, etiket):
    sifre, imza = _anahtarlar()
    h = _imza(imza, etiket)
    with open(kutu, "rb") as g:
        if g.read(len(BAS)) != BAS:
            sys.exit("HATA: kutu değil")
        beklenen = g.read(32)
        for b in iter(lambda: g.read(PARCA), b""):
            h.update(b)
        if not hmac.compare_digest(beklenen, h.digest()):
            sys.exit("HATA: imza tutmuyor")
        g.seek(len(BAS) + 32)
        with open(hedef, "wb") as c:
            p = _openssl(True, sifre, subprocess.PIPE, c)
            for b in iter(lambda: g.read(PARCA), b""):
                p.stdin.write(b)
            p.stdin.close()
            if p.wait() != 0:
                sys.exit("HATA: çözülemedi")


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in ("kapat", "ac"):
        sys.exit(__doc__)
    {"kapat": kapat, "ac": ac}[sys.argv[1]](*sys.argv[2:])
