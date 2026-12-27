# Model zagrożeń

[English version](../threat-model.md) | [Wszystkie poradniki](README.md)

Co chroni SableWarden, przed kim i jak sam może zawieść. Dla osób, które decydują, czy mu zaufać.

## Do czego służy

Stoi przed aplikacją webową, wcześnie zauważa atakujących i zachowuje dowody. Nie jest WAF-em i nie naprawia aplikacji.

| Atakujący | Zauważony | Zatrzymany |
|---|---|---|
| Agent lub skaner o znanej nazwie | Tak | Agent AI, który się przedstawia i otworzy przynętę, jeśli blokowanie jest włączone |
| Agent, który ukrywa nazwę | Zwykle, przez przynęty lub zachowanie | Dopiero gdy użyje podłożonych danych |
| Złodziej podłożonych danych | Tak, także z innego adresu | Tak, jeśli blokowanie jest włączone |
| Powolne zgadywanie haseł na prawdziwym logowaniu | Tak, od 20 odrzuconych logowań w godzinę | Nie, ustaw limit w aplikacji |
| Jeden atak rozłożony na bardzo wiele adresów | Tylko przy wspólnych danych lub nazwie narzędzia | Nie |
| Człowiek lub agent z prawdziwą przeglądarką, który nie dotyka niczego podejrzanego | Nie | Nie |
| Zalanie ruchem | Nie | Nie, użyj ochrony hostingu lub CDN |
| Atak na coś innego niż strona, na przykład SSH lub skradziony laptop | Nie | Nie |

## Ataki na samego SableWardena

| Zagrożenie | Co je ogranicza | Co zostaje |
|---|---|---|
| Ktoś wysyła ofiary na przynętę, żeby je zablokować | Dane, które mógł wysłać spreparowany link, nigdy nie blokują. Sprawdzamy nagłówki przeglądarki. | Stare przeglądarki i zwykłe HTTP dają mniej informacji |
| Fałszywy adres w `X-Forwarded-For` | Przyjmujemy go tylko od `trusted_proxies` | Przy złym ustawieniu żaden adres nie jest wiarygodny |
| Wielu fałszywych gości zapełnia pamięć | Stały limit pamiętanych gości | Podczas zalania starsi goście są zapominani |
| Wiele zdarzeń zapełnia dysk | Logi mają stały rozmiar plików | Stare dowody są nadpisywane, więc skopiuj je wcześnie |
| Wrogi tekst w logach, panelu, alertach, raportach lub AI | Czyszczony, zabezpieczany i przekazywany jako dane | Człowiek nadal może uwierzyć w kłamstwo w nazwie przeglądarki |
| Ktoś otwiera panel | Adres lokalny i hasło | Każdy, kto ma dostęp do konta na serwerze |
| Ktoś czyta folder danych | Pliki może czytać tylko ich właściciel | Z sekretem ze środka można tworzyć prawdziwe hasła przynęt |
| SableWarden przestaje działać | Menedżer usług uruchamia go ponownie | W tym czasie strona jest niedostępna |

## Czego atakujący dowie się z repozytorium

Wszystkiego poza Twoim sekretem: reguł, limitów i domyślnych przynęt. Dlatego podłożone hasła zależą od sekretu utworzonego na Twoim serwerze, a Ty zmień `panel_path` i dodaj własne przynęty. Najwięcej zyskuje na tym powolny i ostrożny atakujący.

## Zaufanie

* Tylko biblioteka standardowa Go, w programie nie ma innych pakietów.
* Nie wysyła nam niczego i nie wymaga konta. Program łączy się tylko z Twoją aplikacją, z ustawionymi alertami i AI oraz z Twoją stroną, gdy uruchomisz Zwiadowcę.
* Nie było jeszcze zewnętrznego audytu. Problem zgłoś tak, jak opisuje [SECURITY.md](../../SECURITY.md#zasady-bezpieczeństwa).
