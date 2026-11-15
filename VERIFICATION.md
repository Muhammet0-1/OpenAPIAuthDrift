# Doğrulama özeti

15 Kasım 2026. Kontroller sentetik yerel belgelerle yapıldı; gerçek API, müşteri verisi veya kimlik bilgisi kullanılmadı. Şema farkı canlı zafiyet kanıtı değildir.

Kamu kopyasından `python3 -B -m unittest discover -s tests -v` komutu çalıştırıldı: **22 test, 8.725 saniye, OK, exit 0**. Python 3.14.10, Linux/POSIX ve PyYAML 6.0.3 kullanıldı. Testler public CLI'ı alt süreç olarak çalıştırır; kaynak kodun iç yardımcılarından beklenen sonuç üretmez.

JSON/YAML girdi × JSON/metin çıktı × policy açık/kapalı sekiz örnek kontrolünün tamamı kaydedilmiş `examples/expected*` raporlarıyla eşleşti. Policysiz 4 bulgu / 4 actionable; policy ile 4 ham bulgu / 3 actionable / 1 acknowledged görüldü. Karşılaştırmaların exit kodu `1` idi.

Kontrollü CI davranışı ayrıca doğrulandı: aynı belgeyle karşılaştırma **exit 0**, örnek auth drift **exit 1**, olmayan sentetik girdi **error-only rapor ve exit 2** üretti. `1` inceleme sinyalidir; `2` geçerli karşılaştırma yapılamadığını bildirir. `0` API'nin güvenli olduğu anlamına gelmez.

Belge temizliği öncesinde aynı uygulama çekirdeği üzerinde ayrı yazarlı **150/150 bağımsız CLI vakası** geçmişti: 92 semantik/parser/ref, 13 policy/çıktı ve 45 sınır vakası. Bu kopyanın üç çekirdek modülü o koşumların ön/son SHA-256 kayıtlarıyla aynıdır. Bu önceki kanıt yeni bir 150-vaka koşumu olarak sunulmaz; kamu kopyasında yeniden çalıştırılan suite yukarıdaki 22 testtir. Kod, kalıcı test ve örnek dosyaları yayıma hazırlık sırasında değiştirilmedi.

| Dosya | SHA-256 |
| --- | --- |
| `openapi_auth_drift.py` | `5cfd2cfbcaadb9a864d13739b1da92615be5664182ac75d3ef1113fd60105d82` |
| `auth_model.py` | `edbe91e844c759a7f08c8d7946f81046fccffdf9f20c1aed04dc10385b4884b8` |
| `safe_input.py` | `efce643d222503fbc92832500785702ba23fd74f87d556f8da5656642164dd2d` |

Destek profili: OpenAPI 3.0.x/3.1.x etkin `security`, root mirası/operation override, AND/OR, OAuth scope ve 3.1 non-OAuth rol koşulları. Aynı dosya auth JSON Pointer'ları desteklenir. Dış auth ref, callback/webhook ve referans sibling durumları bu dar profilde kontrollü hata verir. YAML altkümesi, ordinary-file sınırı ve hesap bütçeleri [LIMITS.md](LIMITS.md) içindedir.

Bu kontroller tam OpenAPI doğrulaması, canlı auth enforcement veya bütün işletim sistemi/Python sürümleri için güvence değildir. Diğer ortamlar ve gerçek API davranışı test edilmedi; süre gözlemi performans/SLA taahhüdü değildir.
