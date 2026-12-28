# Które odrzucone logowania są liczone

*[English version](../logins.md)*

SableWarden nie wie, czy hasło było dobre. Czyta odpowiedź Twojej aplikacji.

`POST` ze statusem 401 liczy się zawsze. Jeśli żądanie ma pole z hasłem, liczą się też:

| Odpowiedź aplikacji | Warunek |
|---|---|
| Status 400, 403, 422 lub 429 | brak |
| Przekierowanie z powrotem do logowania albo na adres z `error` lub `failed` | bez błędu w adresie tylko ze ścieżki takiej jak `/login` lub `/session` |
| Status 200 i HTML, w którym znów jest pole na hasło | tylko na ścieżce takiej jak `/login` lub `/session` |
| Status 200 i JSON z odmową, na przykład `"success": false`, `"error": "..."` lub `"message": "Invalid credentials"` | odpowiedź ma najwyżej 64 KB |

Zgłaszamy 20 takich logowań w godzinę. Same nigdy nikogo nie blokują.

## Czego nie liczymy

* Formularzy, w których hasło się ustala: ścieżek z `register`, `signup`, `join`, `reset`, `forgot`, `recover` lub `change`.
* Aplikacji, która na dobre i złe hasło odpowiada tak samo, na przykład przekierowaniem na stronę startową. Tak działa panel administratora Joomla.
* Haseł w XML, na przykład w `xmlrpc.php` z WordPressa. Wyłącz ten plik, jeśli go nie używasz.
* Odpowiedzi skompresowanych przez Brotli lub Zstandard, gdy status to 200.
* HTML pokazanego ponownie bez pola na hasło albo przez JavaScript.

Jeśli Twoja aplikacja jest na tej liście, niech odpowiada na złe hasło statusem 401.

## Prywatność

Żądanie i pierwsze 64 KB odpowiedzi sprawdzamy w pamięci. Żadne hasło ani odpowiedź nie trafiają do pliku.
