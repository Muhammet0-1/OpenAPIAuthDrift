# Destek profili ve sınırlar

Bu sürüm, OpenAPI'nin tamamını doğrulayan bir validator değildir. Root/operation etkin `security` ve ilgili security scheme/Path Item yapıları denetlenir. Request/response, parameters, JSON Schema, örnekler, sunucu iş mantığı ve deployment configuration için güvenlik kararı verilmez. `info`, responses ve diğer auth dışı alanların standart uyumluluğu ayrıca doğrulanmalıdır.

## Yerel ve sınırlı okuma

- Linux/POSIX ordinary local file gerekir. Son path bileşeni symlink olan girdiler, FIFO, device, directory, URL ve eksik dosya reddedilir. Parent directory symlink'leri için ayrı bir çözümleme yapılmaz. File descriptor açıldıktan sonra ordinary-file kontrolü yapılır; FIFO açılışı nonblocking'dir. Bu bir kernel/OS sandbox garantisi değildir.
- Her spec/policy en fazla **2 MiB**, nesting **64**, belge ağacı **50.000 node**. Node sayımı mapping anahtarlarını, değerleri, listeleri ve nesneleri içerir. JSON derinliği deserialize öncesi, YAML derinliği/node sayısı event akışında sınırlanır; son ağaç ayrıca denetlenir.
- Strict UTF-8; duplicate JSON/YAML key, JSON `NaN`/`Infinity`, YAML non-finite ve JSON uyumsuz scalar/key hata verir. Hata mesajları parser exception metnini, dosya yolunu, key/value içeriğini veya örnek payload'ını basmaz.
- PyYAML SafeLoader tabanlı sınırlı altküme kullanılır; arbitrary Python tag/nesne çalıştırılmaz. Bütün YAML **anchor/alias** ve `<<` anahtarları (merge kullanımı dışında quoted yazım da) reddedilir. Bu, paylaşılan/cyclic node ve expansion riskini dar tutmak için profil tercihidir; geçerli bütün YAML dosyalarını kabul etme iddiası yoktur. Tarih, binary, set gibi JSON uyumsuz scalar yapıları reddedilir. `on/off/yes/no` boolean yapılmaz; yalnız küçük harfli `true/false` implicit bool'dur. Diğer sayı/tarih çözümleyicileri SafeLoader davranışındadır; bu tam YAML 1.2 parser değildir. Belirsiz scalarlarda JSON veya quoted YAML kullanın.
- `.json` uzantısı, `{`/`[` ile başlayan içerik ve policy strict JSON olarak okunur; diğer girdiler sınırlı YAML olarak okunur. Bu nedenle JSON olmayan flow-style YAML'ı `{...}` ile başlatmak desteklenmez. YAML dosyalarında block mapping kullanın. JSON içine literal kontrol karakterleri konamaz; JSON escape dizileri kabul edilir.

## Auth hesabı sınırları

| Sınır | Değer |
| --- | ---: |
| Operation / belge | 1.000 |
| Tanımlı security scheme / belge | 64 |
| Raw security alternatifi / security alanı | 128 |
| Scope veya rol değeri / scheme requirement | 128 |
| Benzersiz scheme + scope/rol atomu / requirement | 256 |
| Ortak normalization + implication karşılaştırma işi | 200.000 |
| Auth referans zinciri | 64 |
| Policy kuralı | 1.000 |
| Policy gerekçe uzunluğu | 1–1.000 karakter; whitespace-only kabul edilmez |

Bir subset karşılaştırması `1 + sol atom sayısı + sağ atom sayısı` iş birimi tüketir. Eski/yeni normalization, her iki implication yönü ve azaltım detayı aynı bütçeyi paylaşır. Alternatifler deterministik sıraya alınır. Sınır aşılması exit `2` verir; dosyanın bir kısmını temiz sayarak devam etmez. Bunlar hizmet ölçeği veya adversarial input için resmi bir zaman/bellek garantisi değildir.

## Referanslar ve eksik yüzeyler

Aynı dosyadaki `#/...` JSON Pointer, Path Item ve security scheme nesnelerinde desteklenir. Percent decoding strict UTF-8 ile önce yapılır; ardından `~1` ve `~0` çözülür. Array indeksleri yalnız canonical unsigned decimal biçimdedir; dönüşüm öncesi uzunluk denetlenir. Eksik hedef, yanlış auth hedef türü, geçersiz escape/encoding ve döngü hata verir. Scheme referansları, kullanılmayan tanımlarda da doğrulanır.

Başka yerel dosya, HTTP(S), `file:` veya diğer dış auth referansları **çözülmez, açılmaz ve indirilmez**; exit `2` verir. Path Item/Security Scheme `$ref` yanında **bütün sibling alanlar** bu dar profilde unsupported/ambiguous kabul edilir. Geçerli OAS annotation veya çakışmayan sibling durumları da bu yüzden reddedilebilir. Bu, standardın bütün bu biçimleri yasakladığı iddiası değildir. Operation `$ref`, security requirement `$ref` ve Path Item `security` alanı reddedilir.

Nonempty root `webhooks`, operation `callbacks` ve `components.callbacks` tanımları desteklenmez; varlıklarında exit `2` döner. Çözülmüş Path Item'daki operation callback'i de denetlenir. Empty object kabul edilir. `components.schemas` içindeki `properties.callbacks` gibi veri adları callback sayılmaz. Genel Schema referansları çözülmez; oradaki uzak veya cyclic `$ref` kabul edilebilir. Bu alanların kontrol edildiği veya tüm API yüzeyinin tarandığı iddia edilmez. Kullanılmayan `components.pathItems` nesneleri operasyon envanterine eklenmez.

## Sonucun pratik anlamı

Model pozitif AND/OR koşullarına dayanır. Kimlik geçerliliği, scope/rol hiyerarşisi, issuer/audience, tenant/veri yetkileri, bir tokenın birden çok scheme'i karşılama ilişkisi veya runtime enforcement bilinmez. `security` eksikliği bu paket sözleşmesinde anonim modeldir; eksik ya da filtrelenmiş dokümandan gerçek sunucunun anonim olduğuna hükmedilemez.

Scheme fingerprint'i standart auth yapı alanlarını ve OAuth flow URL/scope adlarını karşılaştırır. Yalnız literal alanlar kıyaslanır; URL çözümü, server/base URL değişimleri, özel `x-*` uzantıları ve auth dışı konfigurasyon kıyaslanmaz. Açıklama, `summary`, `bearerFormat` ve scope açıklaması değişimleri yetki drift'i sayılmaz. Bu alanların gerçek uygulamayı etkilediği özel sistemlerde ek inceleme gerekir. Requirement isimleri ve değerleri büyük/küçük harf veya anlamsal benzerlikle birleştirilmez.

Public policy bir risk onayı veya canlı istisna yönetimi sistemi değildir; yalnız bu CLI'ın iki anonim bulgu türünün CI etkisini gerekçeli acknowledged yapar. `0` bütün güvenlik koşullarının doğru veya API'nin güvenli olduğunu söylemez.
