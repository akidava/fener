# AFK Lantern Fighters (Proje FENER) — web sitesi ve dil paketleri

Bu depo [akidava.github.io/fener](https://akidava.github.io/fener/) adresinde yayınlanan sabit siteyi içerir:

- Tanıtım sayfası (İngilizce ve Türkçe) ve gizlilik politikası.
- `dil/v1/`: oyunun indirilebilir dil paketleri ve imzalı listesi (`manifest.json` + `manifest.json.sig`).
  Oyun yalnızca Akidava'nın dil imza anahtarıyla imzalanmış listeye güvenir ve her paketin boyutunu
  ve SHA-256 özetini doğrular.

- `iade/v1/`: imzalı iade listesi (`list.json` + `list.json.sig`). `.github/workflows/iade-listesi.yml`
  günde bir kez Google Play'den iade edilen ödemeleri alır ve yalnızca satın alma jetonlarının SHA-256
  özetlerini yazar; kimseyi tanımlayan bilgi içermez. Oyun yalnızca Akidava'nın iade anahtarıyla
  imzalanmış listeye güvenir.

Bu depodaki dosyalar üretilmiş çıktıdır; elle değiştirilmez. Kaynak, Akidava'nın özel oyun deposundadır
ve `tools/publish_site.sh` ile buraya yayınlanır.

© 2026 Akidava Danışmanlık A.Ş. Tüm hakları saklıdır.
