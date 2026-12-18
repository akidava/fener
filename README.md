# AFK Lantern Fighters (Proje FENER) — web sitesi ve dil paketleri

Bu depo [akidava.github.io/fener](https://akidava.github.io/fener/) adresinde yayınlanan sabit siteyi içerir:

- Tanıtım sayfası (İngilizce ve Türkçe) ve gizlilik politikası.
- `dil/v1/`: oyunun indirilebilir dil paketleri ve imzalı listesi (`manifest.json` + `manifest.json.sig`).
  Oyun yalnızca Akidava'nın dil imza anahtarıyla imzalanmış listeye güvenir ve her paketin boyutunu
  ve SHA-256 özetini doğrular.

Bu depodaki dosyalar üretilmiş çıktıdır; elle değiştirilmez. Kaynak, Akidava'nın özel oyun deposundadır
ve `tools/publish_site.sh` ile buraya yayınlanır.

© 2026 Akidava Danışmanlık A.Ş. Tüm hakları saklıdır.
