# Twoja strona

[English version](../website.md) | [Wszystkie poradniki](README.md)

Jak zwykle dochodzi do włamania na stronę lub do aplikacji i co z tym zrobić. Ostatnia kolumna mówi, gdzie pomaga SableWarden.

| Atak prostymi słowami | Co robisz Ty | SableWarden |
|---|---|---|
| **Ktoś otwiera cudze dane**, zmieniając numer w adresie | Na serwerze przy każdym żądaniu sprawdzaj, czy rekord należy do zalogowanej osoby. To jeden z najczęstszych poważnych błędów. | Tego nie widzi. Tylko Twój kod wie, co do kogo należy. |
| **Ktoś zgaduje hasła** | Ogranicz próby na konto i na adres, daj logowanie dwuetapowe, a od administratorów go wymagaj. | Zgłasza 20 odrzuconych logowań w godzinę. [Jakie odpowiedzi aplikacji rozpoznaje](logins.md) |
| **Ktoś znajduje zapomniany plik**, na przykład `.env`, kopię zapasową lub `.git` | Publikuj tylko katalog z gotową wersją. Sekrety trzymaj poza nim. | Zwiadowca znajduje prawdziwe pliki. Przynęty pokazują, kto szuka. |
| **Tekst z formularza staje się poleceniem** (SQL injection, command injection) | Używaj parametrów biblioteki bazy danych, nigdy nie sklejaj zapytań z tekstu. Nie przekazuj danych użytkownika do powłoki. | Zgłasza typowe próby. Z `-block` zatrzymuje program po dwóch, ale błąd zostaje, dopóki go nie naprawisz. |
| **Tekst użytkownika uruchamia się w cudzej przeglądarce** (XSS) | Pozwól frameworkowi zabezpieczać tekst. Unikaj `dangerouslySetInnerHTML` i `v-html`. Dodaj Content Security Policy. | Zwiadowca sprawdza tę politykę. Próby w adresach są zgłaszane. |
| **Ktoś każe serwerowi pobrać adres wewnętrzny** (SSRF) | Jeśli użytkownik może podać URL, dopuść tylko znane hosty i blokuj adresy prywatne, także po przekierowaniu. | Zgłasza typowe próby. |
| **Przesłany plik uruchamia się jak program** | Trzymaj pliki poza katalogiem strony lub w magazynie obiektów, zmieniaj im nazwy, sprawdzaj typ i rozmiar. | Tego nie widzi. |
| **Ktoś fałszuje token logowania** | Używaj znanej biblioteki, sam wskaż dozwolony algorytm i sprawdzaj ważność. Odrzucaj `alg: none`. | Zgłasza tokeny bez podpisu. |
| **Przychodzi fałszywa informacja o płatności** | Sprawdzaj podpis każdego webhooka, na przykład ze Stripe. | Tego nie widzi. |
| **Ktoś zalewa stronę ruchem lub nabija rachunek** | Użyj CDN z ochroną przed zalewaniem ruchem. Ogranicz kosztowne akcje na użytkownika. | Z `-block` jeden adres dostaje 30 żądań na sekundę. Zalewu z wielu adresów to nie zatrzyma. |

## Miejsce, w którym działa aplikacja

* **Wszędzie HTTPS.** Caddy i większość hostingów robi to za Ciebie.
* **Otwarte są tylko porty 80 i 443.** Na serwer wchodź przez SSH z kluczem, nie hasłem.
* **Aplikacji nie da się otworzyć z pominięciem SableWardena lub CDN.** Inaczej atakujący wejdzie bocznymi drzwiami.
* **Aplikacja łączy się tylko z tym, czego potrzebuje.** Tak samo radzi Microsoft: „Restrict outbound connections from web servers. Allow only the destinations each server needs”.
* **Aplikacja nie działa jako root** i ma własnego użytkownika bazy z małymi uprawnieniami.
* **Wersje testowe są za logowaniem.** Często mają prawdziwe dane i stary kod.

## Pytania przed premierą

1. Co widzi niezalogowany gość pod każdym adresem API?
2. Co widzi użytkownik B, gdy otworzy adresy użytkownika A?
3. Co się dzieje po 100 błędnych hasłach?
4. Co mówią strony błędów? Nie powinny pokazywać kodu, ścieżek ani wersji.
5. Gdyby serwer dziś zniknął, po jakim czasie wrócisz?

Więcej znajdziesz w [OWASP Top 10](https://owasp.org/www-project-top-ten/) i [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/) (po angielsku).
