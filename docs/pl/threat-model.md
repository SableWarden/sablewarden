# Model zagrożeń

[English version](../threat-model.md) | [Wszystkie poradniki](README.md)

Co chroni SableWarden, przed kim i jak sam może zawieść. Dla osób, które decydują, czy mu zaufać.

## Do czego służy

Stoi przed aplikacją webową, wcześnie zauważa atakujących i zachowuje dowody. Nie jest WAF-em i nie naprawia aplikacji.

| Atakujący | Zauważony | Zatrzymany |
|---|---|---|
| Agent lub skaner o znanej nazwie | Tak | Zwykle po dwóch atakach na serwer lub pięciu innych, jeśli blokowanie jest włączone |
| Narzędzie do SQL injection | Tak | Po dwóch różnych próbach, jeśli blokowanie jest włączone |
| Agent, który ukrywa nazwę | Zwykle, przez przynęty lub zachowanie | Po dwóch atakach na serwer, jeśli zdradzi, że jest programem, albo gdy użyje podłożonych danych |
| Złodziej podłożonych danych | Tak, także z innego adresu | Tak, jeśli blokowanie jest włączone |
| Powolne zgadywanie haseł na prawdziwym logowaniu | Tak, od 20 odrzuconych logowań w godzinę, jeśli [rozpoznamy odpowiedź aplikacji](logins.md) | Nie, ustaw limit w aplikacji |
| Jeden atak rozłożony na bardzo wiele adresów | Tylko przy wspólnych danych lub nazwie narzędzia | Nie |
| Człowiek lub agent z prawdziwą przeglądarką, który nie dotyka niczego podejrzanego | Nie | Nie |
| Zalew z jednego adresu | Tak | Tak, jeśli blokowanie jest włączone |
| Zalew z wielu adresów albo taki, który zapycha łącze | Nie | Nie, użyj ochrony hostingu lub CDN |
| Atak na coś innego niż strona, na przykład SSH lub skradziony laptop | Nie | Nie |

## Ataki na samego SableWardena

| Zagrożenie | Co je ogranicza | Co zostaje |
|---|---|---|
| Linki, obrazki lub wroga strona każą niewinnej przeglądarce wysyłać ataki | Do blokady liczą się tylko żądania, których przeglądarka nie wyśle za kogoś obcego. Wroga strona ma osobny limit żądań, więc nie zużyje limitu ofiary. | Gość może wyglądać podejrzanie w panelu. Nieznany nam program pocztowy lub biurowy można pomylić z narzędziem ataku |
| Ktoś sprawia, że wyszukiwarka, GitHub lub bramka SMS wysyła ataki, żeby ją zablokować | Wyszukiwarki rozpoznajemy przez DNS. Tekst w wiadomościach nigdy nie blokuje. | Mniejsze usługi otwierające linki mogą zostać zablokowane na 15 minut, już po dwóch linkach z atakiem na serwer. Dodaj wyjątek dla potrzebnych |
| Atakujący ma wspólny adres z niewinnymi, na przykład w biurze, sieci komórkowej lub VPN | Blokady są krótkie i można dodać wyjątki | **Razem z nim blokowani są wszyscy za tym adresem** |
| Z przodu stoi nieznane proxy lub CDN, więc wszyscy mają jeden adres | Bez `trusted_proxies` przekazywani goście nigdy nie są blokowani, a log ostrzega | Przy niepełnej liście blokada może zamknąć stronę wielu osobom |
| Wiele adresów zużywa limit blokad | Jedna sieć dostaje piątą część miejsc, a dowód zastępuje słabsze blokady | Duży botnet nadal może je zająć |
| Wiele alertów ukrywa ten ważny | Ostatnia wiadomość mówi, że alerty na chwilę ustają | Zajrzyj wtedy do panelu |
| Kosztowne lub bardzo powolne żądania | Limity rozmiaru, tempa i otwartych wysyłek dla każdego adresu | Wiele adresów naraz |
| Fałszywy adres w `X-Forwarded-For` | Przyjmujemy go tylko od `trusted_proxies` | Przy złym ustawieniu żaden adres nie jest wiarygodny |
| Wielu fałszywych gości zapełnia pamięć | Stały limit pamiętanych gości | Podczas zalania starsi goście są zapominani |
| Wiele zdarzeń zapełnia dysk i wypycha stare dowody | Logi mają stały rozmiar plików, a jedna sieć może dodać tylko określoną liczbę zdarzeń w godzinę | Wiele sieci nadal to potrafi, więc skopiuj dowody wcześnie |
| Wrogi tekst w logach, panelu, alertach, raportach lub AI | Czyszczony, zabezpieczany i przekazywany jako dane | Człowiek nadal może uwierzyć w kłamstwo w nazwie przeglądarki |
| Ktoś otwiera panel | Adres lokalny i hasło | Każdy, kto ma dostęp do konta na serwerze |
| Ktoś czyta folder danych | Pliki może czytać tylko ich właściciel | Z sekretem ze środka można tworzyć prawdziwe hasła przynęt |
| SableWarden przestaje działać | Menedżer usług uruchamia go ponownie | W tym czasie strona jest niedostępna |

## Czego atakujący dowie się z repozytorium

Wszystkiego poza Twoim sekretem: reguł, limitów i ścieżek plików przynęt. Sekret powstaje na Twoim serwerze i decyduje, jak wyglądają podłożone hasła (długość, znaki, przedrostek) i jakie nazwy stoją obok nich, więc jeden wzorzec nie znajdzie ich na każdej stronie. Ścieżka fałszywego panelu jest losowana dla każdej nowej instalacji ze słów, które są w tym repozytorium. Instalacja z wersji 0.8 lub starszej zachowuje `/internal/legacy-admin`, dopóki nie ustawisz `panel_path`. Ścieżki plików, na przykład `/.env`, są wszędzie takie same. Atakujący, który porówna pliki pobrane z kilku adresów, nadal może zauważyć, że hasła się różnią. Najwięcej zyskuje na tym powolny i ostrożny atakujący.

## Zaufanie

* Tylko biblioteka standardowa Go, w programie nie ma innych pakietów.
* Nie wysyła nam niczego i nie wymaga konta. Program łączy się tylko z Twoją aplikacją, z ustawionymi alertami i AI oraz z Twoją stroną, gdy uruchomisz Zwiadowcę.
* Nie było jeszcze zewnętrznego audytu. Problem zgłoś tak, jak opisuje [SECURITY.md](../../SECURITY.md#zasady-bezpieczeństwa).
