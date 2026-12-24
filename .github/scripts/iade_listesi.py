#!/usr/bin/env python3
"""AFK Lantern Fighters - imzalı iade listesi.

Google Play Developer API'nin "voided purchases" listesinden (son 30 gün) iade edilen ödemeleri alır,
her satın alma jetonunun yalnızca SHA-256 özetini ve iade anını listeye ekler (90 gün saklanır),
listeyi Akidava'nın iade anahtarıyla RSA-SHA256 olarak imzalar: iade/v2/list.json ve list.json.sig.
Oyun listeyi GitHub Pages'ten indirir, imzayı gömülü açık anahtarla doğrular ve ödeme kaydındaki
özetlerle eşleşen ödemelere Kullanım Koşulları'ndaki iade kuralını uygular.

Yalnızca oyuncunun geri aldığı ödemeler sayılır (Kullanım Koşulları, 1. bölüm). Bizim yaptığımız iade, teslim
edilmemiş ya da ayıplı içerik, izinsiz ödeme ve teslimi onaylanmadığı için Google'ın geri verdiği ödeme
listeye girmez. Yanlış sayılan bir iade IADE_DUZELTME gizine sipariş numarası yazılarak düzeltilir; listede
iade anı 0 olur ve oyun onu sayımdan çıkarır. Google iadeyi 30 gün gösterir; daha eskisi için sipariş numarası
yerine listedeki özet yazılır (Play Console'daki iade anıyla bulunur; 90 günden eskisi deponun geçmişindedir).

Karar (--karar, yayıncının yönetim uygulamasından): listenin "actions" bölümüne yalnızca satın alma özetiyle girer ve
orada 12 ay kalır:
  uyari   oyuncuya okundu onaylı uyarı gösterilir
  geri    ilerleme iade edilen alımdan önceki ana döner; uyarıdan en az 14 gün sonra verilebilir
  durdur  itiraz inceleniyor: henüz uygulanmamış "geri" kararı kaldırılır, sonra yeniden verilebilir
  iptal   itiraz haklı: iade sayımdan çıkar, bekleyen kararlar silinir, yapılmış geri dönüş geri alınır

Gizler (ortam değişkeni):
  PLAY_SERVICE_ACCOUNT_JSON  Play Console'da yalnızca "Finansal verileri görüntüle" izni olan hizmet hesabı
  IADE_IMZA_KEY              iade listesi gizli imza anahtarı (PEM)
  IADE_DUZELTME              isteğe bağlı: sayımdan çıkarılacak sipariş numaraları ya da özetler (boşlukla ayrılır)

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
ACTION_DAYS = 365
OBJECTION_DAYS = 14
DECISIONS = ("uyari", "geri", "durdur", "iptal")
# voidedSource 1: geliştirici. voidedReason 2: teslim edilmedi, 3: ayıplı, 5: hile, 8: teslimi onaylanmadı.
DEVELOPER = 1
UNCOUNTED_REASONS = {2, 3, 5, 8}
SCOPE = "https://www.googleapis.com/auth/androidpublisher"
BASE = f"https://androidpublisher.googleapis.com/androidpublisher/v3/applications/{PACKAGE}/purchases/"
API = BASE + "voidedpurchases"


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
        url = API + "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.load(response)
        voided.extend(data.get("voidedPurchases", []))
        next_page = data.get("tokenPagination", {}).get("nextPageToken")
        if not next_page:
            return voided
        params["token"] = next_page


def counts(item: dict) -> bool:
    return item.get("voidedSource") != DEVELOPER and item.get("voidedReason") not in UNCOUNTED_REASONS


def decide(actions: list, entries: list, decision: str, digest: str, now: int) -> list:
    """Kararı ekler; kurala uymayan karar ValueError verir."""
    if decision not in DECISIONS or len(digest) != 64 or not set(digest) <= set("0123456789abcdef"):
        raise ValueError("Karar ya da satın alma özeti geçersiz.")
    mine = {a["kind"]: a for a in actions if a["id"] == digest}
    if decision == "uyari" and any(e["id"] == digest and int(e["at"]) == 0 for e in entries):
        raise ValueError("Bu iade sayımdan çıkarılmış.")
    if decision == "geri":
        if "uyari" not in mine:
            raise ValueError("Önce uyarı gönderilmeli.")
        if now - mine["uyari"]["at"] < OBJECTION_DAYS * 86400:
            raise ValueError(f"Uyarının üzerinden {OBJECTION_DAYS} gün geçmedi.")
    if decision == "durdur":
        if "geri" not in mine:
            raise ValueError("Durdurulacak bir geri döndürme kararı yok.")
        return [a for a in actions if a != mine["geri"]]
    if decision in mine:
        raise ValueError("Bu karar zaten verilmiş.")
    kept = [a for a in actions if decision != "iptal" or a["id"] != digest]
    return kept + [{"id": digest, "kind": decision, "at": now}]


def merge(
    existing: list, voided: list, now: int, corrections: frozenset = frozenset(), pinned: frozenset = frozenset()
) -> list:
    by_id = {str(e["id"]): dict(e) for e in existing if "id" in e and "at" in e}
    for digest in corrections:
        if len(digest) == 64 and int(by_id.get(digest, {"at": 1})["at"]) > 0:
            by_id[digest] = {"id": digest, "at": 0, "fixed": now}
    for item in voided:
        purchase_token = item.get("purchaseToken")
        if not purchase_token:
            continue
        digest = hashlib.sha256(purchase_token.encode("utf-8")).hexdigest()
        old = by_id.get(digest)
        if item.get("orderId") in corrections:
            if old is None or int(old["at"]) > 0:
                by_id[digest] = {"id": digest, "at": 0, "fixed": now}
            continue
        if not counts(item):
            continue
        if old is not None and int(old["at"]) == 0:
            continue
        at = int(item.get("voidedTimeMillis", now * 1000)) // 1000
        by_id[digest] = {"id": digest, "at": min(int(old["at"]) if old else at, at)}
    cutoff = now - KEEP_DAYS * 86400
    kept = [e for e in by_id.values() if int(e["at"] or e.get("fixed", 0)) >= cutoff or e["id"] in pinned]
    return sorted(kept, key=lambda e: (int(e["at"]), e["id"]))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="iade/v2")
    parser.add_argument("--voided-file", help="API yerine bu JSON dosyasındaki voidedPurchases listesi")
    parser.add_argument("--karar", choices=DECISIONS, help="yalnızca bir inceleme kararı ekler")
    parser.add_argument("--alim", default="", help="kararın satın alma özeti")
    parser.add_argument("--iade", type=int, default=0, help="iade anı; 90 günü geçip listeden düşmüş iade için")
    parser.add_argument("--now", type=int, default=None)
    args = parser.parse_args()

    sign_key = os.environ.get("IADE_IMZA_KEY", "").strip()
    account_json = os.environ.get("PLAY_SERVICE_ACCOUNT_JSON", "").strip()
    if not sign_key:
        print("IADE_IMZA_KEY gizi yok; liste üretilmedi.")
        return 0
    now = args.now or int(time.time())
    if args.karar:
        voided = []
    elif args.voided_file:
        with open(args.voided_file, encoding="utf-8") as handle:
            voided = json.load(handle).get("voidedPurchases", [])
    elif account_json:
        voided = fetch_voided(access_token(json.loads(account_json)))
    else:
        print("PLAY_SERVICE_ACCOUNT_JSON gizi yok; Google'a sorulmadı, liste yalnızca tazelenir.")
        voided = []

    list_path = os.path.join(args.out, "list.json")
    existing, actions, generated = [], [], 0
    if os.path.exists(list_path):
        with open(list_path, encoding="utf-8") as handle:
            old = json.load(handle)
        existing, generated = old.get("voided", []), int(old.get("generated", 0))
        actions = old.get("actions", [])
    corrections = frozenset(os.environ.get("IADE_DUZELTME", "").split())
    old_actions = actions
    actions = [a for a in actions if a["at"] >= now - ACTION_DAYS * 86400]
    if args.karar:
        try:
            actions = decide(actions, existing, args.karar, args.alim.strip(), now)
        except ValueError as error:
            print(f"KARAR UYGULANMADI: {error}")
            return 1
        if args.karar == "uyari" and args.iade > 0 and all(e["id"] != args.alim.strip() for e in existing):
            existing = existing + [{"id": args.alim.strip(), "at": args.iade}]
    corrections |= {a["id"] for a in actions if a["kind"] == "iptal"}
    entries = merge(existing, voided, now, corrections, frozenset(a["id"] for a in actions))
    if entries == existing and actions == old_actions and now - generated < REWRITE_DAYS * 86400:
        print(f"Değişiklik yok ({len(entries)} kayıt).")
        return 0
    body = (
        json.dumps(
            {"format": 1, "package": PACKAGE, "generated": now, "voided": entries, "actions": actions}, indent="\t"
        )
        + "\n"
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
