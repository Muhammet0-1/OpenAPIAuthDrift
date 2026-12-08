# OpenAPI Auth Drift

[![CI](https://github.com/Muhammet0-1/OpenAPIAuthDrift/actions/workflows/ci.yml/badge.svg)](https://github.com/Muhammet0-1/OpenAPIAuthDrift/actions/workflows/ci.yml)

İki yerel OpenAPI 3.0.x/3.1.x JSON veya YAML belgesindeki **etkin kimlik doğrulama koşullarını** karşılaştıran küçük Python CLI. Root mirasını, operation override'ını, alternatiflerin AND/OR anlamını ve scope/rol şartlarını birlikte değerlendirir. Genel OpenAPI diff, tarayıcı veya canlı API test aracı değildir.

**Şemadaki değişiklik, canlı zafiyet kanıtı değildir.** Sonuç, belgeye dayanan bir inceleme sinyalidir. Örnekler sentetiktir; hiçbir hedefe istek gönderilmez.

## Çalıştırma

Python 3.10+ ve PyYAML 6.0.3 gerekir. Doğrulanan yerel ortam: Linux/POSIX, Python 3.14.10, PyYAML 6.0.3. Bağımlılık listesi `requirements.txt` içindedir; komutlar paket klasöründen çalıştırılır.

```bash
python3 -c 'import yaml; print(yaml.__version__)'
python3 openapi_auth_drift.py examples/before.json examples/after.json
python3 openapi_auth_drift.py examples/before.yaml examples/after.yaml --format json
python3 openapi_auth_drift.py examples/before.json examples/after.json --format text --policy examples/policy.json
python3 -m unittest discover -s tests -v
```

Arayüz:

```text
python openapi_auth_drift.py BEFORE AFTER [--format text|json] [--policy policy.json]
```

Varsayılan çıktı terminal metnidir. `--help` yerel kullanım bilgisini gösterir. Dosya adları veya tam yerel yollar sonuç raporuna yazılmaz. JSON anahtarları, canonical security alternatifleri ve method/path sırası deterministiktir; timestamp yoktur. JSON Unicode/kontrol karakterlerini kaçırır; terminal metni dinamik girdilerde kontrol, bidi ve satır ayırıcı karakterlerini de kaçırır.

| Exit | Anlamı |
| --- | --- |
| `0` | Desteklenen yüzeyde CI etkili auth drift yok. Gerekçeyle acknowledged edilmiş public bulgu veya bilgi bulgusu bulunabilir. |
| `1` | İnceleme gereken, acknowledged edilmemiş auth drift var. Güçlendirme ve incomparable değişiklikler de incelemeye girer. |
| `2` | Okuma, biçim, auth modeli, referans, kapsam, policy veya kaynak sınırı hatası. Temiz ya da kısmi karşılaştırma sonucu verilmez. |

CI'da `1` bir process çökmesi değildir; review kapısıdır. `2` giderilmeden karşılaştırma sonucu kullanılamaz. Gerçek parser/semantik sınırları için [LIMITS.md](LIMITS.md) dosyasını okuyun.

## Örneği okuma

`examples/before.*` dört operation içerir; `after.*` beş operation içerir. JSON ve YAML aynı modeli taşır. Scheme tanımları değişmez.

| Operation | Önce → sonra | Bulgu |
| --- | --- | --- |
| `GET /invoices` | Global bearer mirası → operation `security: []` | `anonymous_opened` |
| `GET /export` | `oauth: [read]` → `oauth: []` | `authentication_weakened`, `scope_reduced`; OAuth koşulu sürer |
| `GET /dual` | `[{A: [], B: []}]` → `[{A: []}, {B: []}]` | `authentication_weakened`, `requirements_relaxed`; anonim değildir |
| `GET /health` | Yok → yeni `security: []` | `new_anonymous_operation` |
| `GET /private` | `bearerAuth: []` → aynı koşul | `equivalent`; bearer koşulu sürer |

Policysiz **4 bulgu / 4 actionable**; örnek policy ile **4 ham bulgu / 3 actionable / 1 acknowledged**. Her iki çalıştırma da exit `1` üretir. Kaydedilmiş gerçek raporlar `examples/expected.json`, `expected.txt`, `expected.with-policy.json`, `expected.with-policy.txt` dosyalarıdır. `before.json` dosyasını kendisiyle karşılaştırmak exit `0` verir.

`security: []`, `[{}]` ve anonim alternatif içeren bir liste bu modelde ek kimlik koşulu gerektirmez. `bearerAuth: []` scheme koşulunu korur; `oauth: []` scheme koşulunu koruyup belirli scope şartı istemez. OpenAPI 3.0'da non-OAuth değer listesi boş olmalıdır; 3.1'deki dolu non-OAuth listeler rol şartı olarak korunur ve azaltılması `role_reduced` olarak raporlanır.

Tek requirement içindeki scheme/qualifier koşulları AND, dış dizi OR'dur. İki yönde implication hesaplanır: `equivalent`, `weakened`, `strengthened`, `changed` (incomparable). Sıra, tekrar ve zaten daha zayıf bir alternatifin kapsadığı güçlü alternatifler sonucu değiştirmez. Önce bütün requirement'lar doğrulanır; `{}` yanındaki tanımsız scheme gizlenemez. Scope/rol isimleri bağımsız kabul edilir; `write` değerinin `read` içerdiği varsayılmaz.

## Public istisna

```json
{
  "allow_public": [
    {
      "method": "GET",
      "path": "/health",
      "reason": "Kasıtlı public liveness endpoint"
    }
  ]
}
```

Kurallar tam, büyük harfli HTTP method/path eşleşmesidir; wildcard veya toplu ignore yoktur. Gerekçe zorunludur. Yalnız `anonymous_opened` ve `new_anonymous_operation` bulgularının CI etkisi acknowledged olur; ham kod ve gerekçe görünür kalır. Scope, rol, AND/OR, scheme değişimi ve diğer bulgular susturulmaz. Aynı operation'daki ayrı scheme değişimi incelemeye devam eder. Policy hedefi eski/yeni operation birleşiminde yoksa veya yineleniyorsa exit `2` döner. Var olan authenticated bir operation'a yazılmış public kural o operation'ın scope değişimini susturmaz.

## Rapor sözleşmesi

JSON `format_version: 1`, `status`, `operations`, `findings`, `summary`, `caveat` alanlarını taşır. Hata raporu yalnız `format_version`, `status: error`, `errors` içerir. `operations` bütün method/path birleşimini ve canonical önce/sonra security değerlerini içerir. Olmayan operation için security ve anonymous değeri `null` olur. `[]` canonical çıktıda `[{}]` gösterilir; bu kaynak metnin aynen kopyası değildir.

`findings` alanındaki ana kodlar: `anonymous_opened`, `new_anonymous_operation`, `authentication_weakened`, `authentication_strengthened`, `authentication_changed`, `scheme_changed`. `new_authenticated_operation` ve `operation_removed` bilgi bulgularıdır. `summary.actionable` yalnız acknowledged edilmemiş `review` bulgularını sayar. `scheme_changed` yalnız operation'ın önce/sonra etkin politikasında kullanılan scheme adlarının standart işlevsel alanlarını karşılaştırır; unused scheme değişimi auth drift oluşturmaz. Description/summary, bearerFormat ipucu, OAuth scope açıklamaları ve özel `x-*` alanları auth koşulu sayılmaz.

Scheme kimliği değiştiğinde eşdeğer tanım bulundu diye aynı kabul edilmez; requirement ilişkisi isimlere göre değişir. Tanım değiştiğinde sembolik requirement ilişkisi aynı görünse bile ayrı `scheme_changed` bulgusu çıkar. Bu model canlı kabul kümelerinin eşdeğerliğini kanıtlamaz.

## Doğrulama ve kaynaklar

Testler yalnız public CLI üzerinden sentetik yerel dosyalar çalıştırır. Elle türetilmiş ilişki tablosu; parser hataları, referanslar, policy, CI çıkışları ve örnek eşleşmeleri kapsanır. Doğrulama özeti, tekrar çalıştırma komutları ve önceki bağımsız kontrolün kapsamı [VERIFICATION.md](VERIFICATION.md) içindedir.

Normatif okumalar: [OAS 3.0.4](https://spec.openapis.org/oas/v3.0.4.html#security-requirement-object), [OAS 3.1.2](https://spec.openapis.org/oas/v3.1.2.html#security-requirement-object), [JSON Pointer RFC 6901](https://www.rfc-editor.org/rfc/rfc6901.html). DNF algoritması ve CI/policy sözleşmesi bu paketin tasarım kararıdır.

[oasdiff](https://github.com/oasdiff/oasdiff) ve [OpenAPITools/openapi-diff](https://github.com/OpenAPITools/openapi-diff) genel OpenAPI değişikliği incelemesi için mevcut alternatiflerdir. Bu çalışma onların bütün davranışlarını test etmedi; onlardan kod kopyalanmadı veya daha zayıf oldukları iddia edilmedi.

## GitHub Action olarak kullanma

Pull request'te API şemasının kimlik doğrulama şartları zayıfladıysa iş akışını durdurur. Base dalındaki şemayı ayrı bir klasöre alıp karşılaştırın:

```yaml
- uses: actions/checkout@v4
- uses: actions/checkout@v4
  with:
    ref: ${{ github.base_ref }}
    path: base
- uses: Muhammet0-1/OpenAPIAuthDrift@main
  with:
    before: base/openapi.yaml
    after: openapi.yaml
    # policy: .github/auth-policy.json
```

Rapor iş özetine (job summary) de yazılır. Çıkış kodları yukarıdaki tabloyla aynıdır; `exit-code` çıktısı ile okunabilir.

## Lisans

MIT. Ayrıntı için [LICENSE](LICENSE) dosyasına bakın.
