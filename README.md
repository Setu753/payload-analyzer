<div align="center">

# ⌘ Payload Analyzer

### Rozkoduj. Prześwietl. Zrozum.

Lekki analizator payloadów i logów HTTP. Odkrywa warstwy kodowania, a następnie sprawdza je pod kątem typowych wzorców ataków.

![Python](https://img.shields.io/badge/Python-3.10%2B-8bf1c5?style=flat-square&labelColor=0b1418)
![Flask](https://img.shields.io/badge/Flask-3.x-47cdb2?style=flat-square&labelColor=0b1418)
![Status](https://img.shields.io/badge/status-local%20tool-8bf1c5?style=flat-square&labelColor=0b1418)

</div>

---

## ◈ Możliwości

- **Dekodowanie warstwowe** — URL, Base64, Base64 URL-safe, Hex, sekwencje Unicode i encje HTML.
- **Analiza każdej warstwy** — detektory sprawdzają zarówno oryginalny tekst, jak i kolejne wyniki dekodowania.
- **Wyciąganie kandydatów z logów** — wklej pojedynczy payload albo tekst zawierający wiele wartości.
- **Wykrywanie podejrzanych wzorców** — wyniki zawierają typ, poziom ważności, warstwę i operację, która odsłoniła wzorzec.
- **Czytelny raport** — główny zdekodowany wynik, dopasowania i pełny łańcuch dekodowania w jednym widoku.

### Obsługiwane detekcje

| Obszar | Przykładowe wzorce |
| --- | --- |
| SQLi | `UNION SELECT`, komentarze SQL, `SLEEP()`, `WAITFOR DELAY`, operacje `INSERT` / `UPDATE` / `DELETE` / `DROP` |
| XSS | tag `<script>`, `javascript:`, handlery zdarzeń, `iframe`, `svg` |
| Path traversal | `../`, ścieżki do `/etc/passwd` i katalogu Windows |
| Command injection | separatory powłoki, `$()` i podstawienie polecenia backtickami |
| SSRF | localhost, prywatne adresy IPv4, endpoint metadanych chmurowych |
| Template injection | wyrażenia `{{…}}`, `{%…%}` i `${…}` |
| JWT | token o formacie zbliżonym do JSON Web Token |

> Detekcje są oparte na wzorcach i służą do wstępnej analizy. Wynik wymaga weryfikacji w kontekście aplikacji.

---

## ⚡ Uruchomienie

Wymagany jest Python 3.10 lub nowszy.

```bash
cd payload-decoder
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Aplikacja będzie dostępna pod adresem **http://127.0.0.1:6767**.

Na Windows aktywuj środowisko poleceniem:

```powershell
.venv\Scripts\Activate.ps1
```

---

## ⌕ Użycie

1. Otwórz aplikację w przeglądarce.
2. Wklej payload albo fragment logu.
3. Wybierz **ANALYZE PAYLOAD** lub użyj `Ctrl+Enter` (`⌘+Enter` na macOS).
4. Przejrzyj główny wynik dekodowania, dopasowania i kolejne warstwy.

Możesz też wysłać żądanie bezpośrednio do endpointu:

```bash
curl -X POST http://127.0.0.1:6767/decode \
  -H 'Content-Type: application/json' \
  -d '{"payload":"JTNDc2NyaXB0JTNFYWxlcnQoMSklM0MlMkZzY3JpcHQlM0U="}'
```

Endpoint zwraca JSON z listą kandydatów, ich warstwami (`layers`), końcową wartością (`final`) i dopasowaniami (`findings`).

---

## 🧩 Jak działa dekodowanie

Analizator wykonuje maksymalnie **10 kolejnych kroków**. W każdym kroku testuje dostępne dekodery i wybiera wynik z najwyższym udziałem znaków drukowalnych. Łańcuch zaczyna się od warstwy `Original`; kolejne wpisy pokazują zastosowaną operację i odsłoniętą wartość.

Wklejony log jest dzielony na kandydatów na podstawie białych znaków i ukośników. Wartości krótsze niż 12 znaków nie są wyodrębniane z logu, ale pojedynczy payload zostanie przeanalizowany także wtedy, gdy jest krótszy.

## 🔒 Prywatność

Aplikacja nie wysyła payloadów do zewnętrznego API. Analiza odbywa się przez lokalny serwer Flask. Nie uruchamiaj jej na publicznie dostępnym interfejsie bez dodania uwierzytelniania i odpowiednich ograniczeń dostępu.

## 📁 Struktura

```text
payload-decoder/
├── app.py            # aplikacja Flask i endpoint /decode
├── decoder.py        # dekodowanie i wyodrębnianie kandydatów
├── detectors.py      # reguły wykrywania wzorców
├── requirements.txt  # zależności Pythona
├── static/style.css  # styl interfejsu
└── templates/index.html
```

<div align="center">

**DECODE → INSPECT → UNDERSTAND**

</div>
