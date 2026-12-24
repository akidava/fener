#!/usr/bin/env python3
"""AFK Lantern Fighters - imzalı iade listesi.

Google Play Developer API'nin "voided purchases" listesinden (son 30 gün) iade edilen ödemeleri alır,
her satın alma jetonunun yalnızca SHA-256 özetini ve iade anını listeye ekler (90 gün saklanır),
listeyi Akidava'nın iade anahtarıyla RSA-SHA256 olarak imzalar: iade/v1/list.json ve list.json.sig.
Oyun listeyi GitHub Pages'ten indirir, imzayı gömülü açık anahtarla doğrular ve ödeme kaydındaki
özetlerle eşleşen ödemelere Kullanım Koşulları'ndaki iade kuralını uygular.

Gizler (ortam değişkeni):
  PLAY_SERVICE_ACCOUNT_JSON  Play Console'da yalnızca "Finansal verileri görüntüle" izni olan hizmet hesabı
  IADE_IMZA_KEY              iade listesi gizli imza anahtarı (PEM)

Yalnızca Python standart kütüphanesi ve openssl komutu kullanılır.
Deneme: --voided-file örnek.json (API yerine dosyadan okur).
"""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

PACKAGE = "com.akidava.lantern"
# Oyun iadeyi görünce oyuncunun kendi kaydına yazar; liste yalnızca ona ulaşacak kadar tutulur.
KEEP_DAYS = 90
WINDOW_DAYS = 29
REWRITE_DAYS = 7
SCOPE = "https://www.googleapis.com/auth/androidpublisher"
API = "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/{package}/purchases/voidedpurchases"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def rsa_sha256(key_pem: str, data: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "anahtar.pem")
        with open(key_path, "w", encoding="ascii") as handle:
            handle.write(key_pem)
        os.chmod(key_path, 0o600)
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_path], input=data, capture_output=True, check=True
        )
        return result.stdout


def access_token(account: dict) -> str:
    now = int(time.time())
    token_uri = account.get("token_uri", "https://oauth2.googleapis.com/token")
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    claims = b64url(
        json.dumps(
            {"iss": account["client_email"], "scope": SCOPE, "aud": token_uri, "iat": now, "exp": now + 3600}
        ).encode()
    )
    unsigned = f"{header}.{claims}".encode()
    assertion = unsigned.decode() + "." + b64url(rsa_sha256(account["private_key"], unsigned))
    body = urllib.parse.urlencode(
        {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}
    ).encode()
    with urllib.request.urlopen(urllib.request.Request(token_uri, data=body), timeout=30) as response:
        return json.load(response)["access_token"]


def fetch_voided(token: str) -> list:
    params = {"startTime": str(int((time.time() - WINDOW_DAYS * 86400) * 1000)), "maxResults": "1000"}
    voided = []
    while True:
        url = API.format(package=PACKAGE) + "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.load(response)
        voided.extend(data.get("voidedPurchases", []))
        next_page = data.get("tokenPagination", {}).get("nextPageToken")
        if not next_page:
            return voided
        params["token"] = next_page


def merge(existing: list, voided: list, now: int) -> list:
    by_id = {str(e["id"]): int(e["at"]) for e in existing if "id" in e and "at" in e}
    for item in voided:
        purchase_token = item.get("purchaseToken")
        if not purchase_token:
            continue
        digest = hashlib.sha256(purchase_token.encode("utf-8")).hexdigest()
        at = int(item.get("voidedTimeMillis", now * 1000)) // 1000
        by_id[digest] = min(by_id.get(digest, at), at)
    cutoff = now - KEEP_DAYS * 86400
    return sorted(
        ({"id": key, "at": at} for key, at in by_id.items() if at >= cutoff), key=lambda e: (e["at"], e["id"])
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="iade/v1")
    parser.add_argument("--voided-file", help="API yerine bu JSON dosyasındaki voidedPurchases listesi")
    parser.add_argument("--now", type=int, default=None)
    args = parser.parse_args()

    sign_key = os.environ.get("IADE_IMZA_KEY", "").strip()
    account_json = os.environ.get("PLAY_SERVICE_ACCOUNT_JSON", "").strip()
    if not sign_key:
        print("IADE_IMZA_KEY gizi yok; liste üretilmedi.")
        return 0
    now = args.now or int(time.time())
    if args.voided_file:
        with open(args.voided_file, encoding="utf-8") as handle:
            voided = json.load(handle).get("voidedPurchases", [])
    elif account_json:
        voided = fetch_voided(access_token(json.loads(account_json)))
    else:
        print("PLAY_SERVICE_ACCOUNT_JSON gizi yok; Google'a sorulmadı, liste yalnızca tazelenir.")
        voided = []

    list_path = os.path.join(args.out, "list.json")
    existing, generated = [], 0
    if os.path.exists(list_path):
        with open(list_path, encoding="utf-8") as handle:
            old = json.load(handle)
        existing, generated = old.get("voided", []), int(old.get("generated", 0))
    entries = merge(existing, voided, now)
    if entries == existing and now - generated < REWRITE_DAYS * 86400:
        print(f"Değişiklik yok ({len(entries)} kayıt).")
        return 0
    body = (
        json.dumps({"format": 1, "package": PACKAGE, "generated": now, "voided": entries}, indent="\t") + "\n"
    ).encode("utf-8")
    os.makedirs(args.out, exist_ok=True)
    with open(list_path, "wb") as handle:
        handle.write(body)
    with open(list_path + ".sig", "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(rsa_sha256(sign_key, body)).decode() + "\n")
    print(f"Liste yazıldı: {len(entries)} iade ({len(voided)} yeni sorgu sonucu).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
