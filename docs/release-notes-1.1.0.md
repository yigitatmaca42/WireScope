# WireScope v1.1.0 - Release Notes

**[English](#english) · [Türkçe](#türkçe)**

## English

### Features

- **JA3 / JA3S fingerprints** — client fingerprint from the ClientHello (GREASE removed, RFC 8701) and server fingerprint from the matching ServerHello
- **Negotiated TLS version** — TLS 1.3 is read from `supported_versions`, not the record header
- **TLS and HTTP on any port** — recognised by their own headers, not only 443 / 80 / 8080 / 8000
- **Cleartext credential extraction** — HTTP Basic auth and form logins, FTP / POP3 `USER`/`PASS`, IMAP `LOGIN`, SMTP / IMAP / POP3 `AUTH PLAIN`; passwords masked by default, `--reveal-credentials` for CTF work
- **Hosts to review first** — hosts ranked by the severity of their findings, at the top of the HTML report and after the findings in the terminal
- **MITRE ATT&CK pointers** — every finding lists the technique(s) it may relate to, linked to attack.mitre.org in the HTML report
- **New heuristics** — possible beaconing, possible DNS tunneling, possible DGA, web attack patterns (path traversal, SQL injection, XSS, command injection / web shell, Log4Shell), scanner and scripted-client User-Agents, executables or scripts downloaded over HTTP
- **JA3 / JA3S IOCs** — IOC files accept 32-character hashes, optionally prefixed `ja3:` / `ja3s:`
- **Grouped IOC domain matches** — 300 lookups under one bad domain are now one finding, not 300
- New `--credentials` and `--reveal-credentials` options; `tls.csv`, `credentials.csv` and `host_triage.csv` exports
- `examples/sample_iocs.txt`, and a sample capture that triggers every heuristic

### Fixes

- A port scan was missed when the scanner's IP sorted after its target's — conversations were stored with source and destination swapped
- HIGH IOC matches were appended at the bottom of the findings instead of sorted to the top
- "Traffic to an uncommon port" reported a client's ephemeral port because the server's replies went to it
- The HTML TLS table overflowed the page, and long domain names made the report scroll sideways on phones
- TLS payloads on non-443 ports were reported as "high-entropy" traffic
- TLS extension parsing could read a partial extension at the end of the block

### Installation

```bash
git clone https://github.com/yigitatmaca42/WireScope.git
cd WireScope
python3 -m venv .venv && source .venv/bin/activate
pip install .
wirescope examples/sample_capture.pcap --ioc examples/sample_iocs.txt --findings
```

### Comparison

| | v1.0.0 | v1.1.0 |
|---|---|---|
| Heuristic groups | 7 | 14 |
| Sample capture | 52 packets, 3 findings | 142 packets, 18 findings |
| TLS fields | SNI, record version | + ALPN, JA3, JA3S, negotiated version, ports |
| IOC types | IP, domain | IP, domain, JA3, JA3S |
| CSV files | 6 | 9 |
| JSON schema | 0.1.0 | 0.2.0 (adds fields only) |
| Tests | 95 | 173 |
| Known-answer scenario questions | — | 52 / 52 |
| 400k-packet (63 MB) capture | — | 90 s, ~100 MB RAM |

All 0.1.0 JSON fields keep their names and types. See `CHANGELOG.md` and `docs/report-schema.md` for details.

---

## Türkçe

### Özellikler

- **JA3 / JA3S parmak izleri** — ClientHello'dan istemci parmak izi (GREASE değerleri çıkarılır, RFC 8701), eşleşen ServerHello'dan sunucu parmak izi
- **Anlaşılan TLS sürümü** — TLS 1.3, kayıt başlığından değil `supported_versions` uzantısından okunur
- **Her portta TLS ve HTTP** — yalnızca 443 / 80 / 8080 / 8000 değil, kendi başlıklarından tanınır
- **Şifresiz parola yakalama** — HTTP Basic giriş ve form girişleri, FTP / POP3 `USER`/`PASS`, IMAP `LOGIN`, SMTP / IMAP / POP3 `AUTH PLAIN`; parolalar varsayılan olarak maskelenir, CTF için `--reveal-credentials`
- **Önce bakılacak hostlar** — hostlar bulgularının ciddiyetine göre sıralanır; HTML raporunun en üstünde, terminalde bulguların ardından gösterilir
- **MITRE ATT&CK etiketleri** — her bulgu ilişkili olabileceği teknikleri listeler, HTML raporunda attack.mitre.org'a bağlantı verir
- **Yeni tespit kuralları** — olası beaconing, olası DNS tünelleme, olası DGA, web saldırı kalıpları (path traversal, SQL injection, XSS, komut enjeksiyonu / web shell, Log4Shell), tarayıcı ve script istemcisi User-Agent'ları, HTTP üzerinden indirilen program veya script dosyaları
- **JA3 / JA3S IOC desteği** — IOC dosyaları 32 karakterlik hash kabul eder, isteğe bağlı `ja3:` / `ja3s:` önekiyle
- **Gruplanmış IOC alan adı eşleşmeleri** — kötü bir alan adı altındaki 300 sorgu artık 300 değil tek bulgu
- Yeni `--credentials` ve `--reveal-credentials` seçenekleri; `tls.csv`, `credentials.csv` ve `host_triage.csv` dışa aktarımları
- `examples/sample_iocs.txt` ve her kuralı tetikleyen örnek pcap

### Düzeltmeler

- Tarayıcının IP'si hedefinkinden "büyük" olduğunda port tarama gözden kaçıyordu — konuşmalar kaynak ve hedef ters kaydediliyordu
- HIGH önemli IOC eşleşmeleri en üste sıralanmak yerine bulguların sonuna ekleniyordu
- "Sıra dışı port" uyarısı, sunucunun cevapları gittiği için istemcinin geçici portunu da işaretliyordu
- HTML'deki TLS tablosu sayfadan taşıyordu; uzun alan adları raporu telefonda yana kaydırıyordu
- 443 dışındaki portlardaki TLS trafiği "yüksek entropili" diye işaretleniyordu
- TLS uzantı çözümleyicisi bloğun sonunda yarım bir uzantıyı okuyabiliyordu

### Kurulum

```bash
git clone https://github.com/yigitatmaca42/WireScope.git
cd WireScope
python3 -m venv .venv && source .venv/bin/activate
pip install .
wirescope examples/sample_capture.pcap --ioc examples/sample_iocs.txt --findings
```

### Karşılaştırma

| | v1.0.0 | v1.1.0 |
|---|---|---|
| Tespit kuralı grubu | 7 | 14 |
| Örnek pcap | 52 paket, 3 bulgu | 142 paket, 18 bulgu |
| TLS alanları | SNI, kayıt sürümü | + ALPN, JA3, JA3S, anlaşılan sürüm, portlar |
| IOC türleri | IP, alan adı | IP, alan adı, JA3, JA3S |
| CSV dosyası | 6 | 9 |
| JSON şeması | 0.1.0 | 0.2.0 (yalnızca alan ekler) |
| Test | 95 | 173 |
| Cevabı bilinen senaryo soruları | — | 52 / 52 |
| 400 bin paketlik (63 MB) pcap | — | 90 sn, ~100 MB RAM |

0.1.0'daki tüm JSON alanlarının adı ve türü aynı kaldı. Ayrıntılar için `CHANGELOG.md` ve `docs/report-schema.md`.
