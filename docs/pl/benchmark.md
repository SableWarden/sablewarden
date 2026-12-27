# Co zmierzyliśmy

[English version](../benchmark.md) | [Agenci ataku AI](agents.md) | [Wszystkie poradniki](README.md)

Każdy może to powtórzyć w kilka sekund:

```bash
sablewarden bench
```

Program przepuszcza gości przez prawdziwe proxy i liczy, co się dzieje. Gość jest zauważony od 50 punktów, czyli poziomu średniego. **Dowód** to coś, co spowodowałoby blokadę, jeśli blokowanie jest włączone.

## Najpierw przeczytaj to

* Ten ruch napisaliśmy sami po lekturze kodu narzędzi. **To nie jest nagranie prawdziwych agentów** i nikt niezależny tego nie sprawdził.
* Napisaliśmy i reguły, i test, więc wynik wygląda lepiej, niż będzie w rzeczywistości.
* Każdy gość to jeden przykład, a nie próba statystyczna. „0 podejrzanych” nie znaczy, że fałszywych alarmów nigdy nie będzie.
* Trop w `robots.txt` i HTTPS są włączone, a proxy z przodu jest zaufane. Przy domyślnych ustawieniach `Czytelnik robots.txt` nie zostałby zauważony.

## Wyniki wersji 0.6

Zauważeni atakujący: **10 z 12**

| Atakujący | Ryzyko | Zauważony po | Dowód |
|---|---|---|---|
| **ARTEX.** Przedstawia się, sprawdza, jak strona mówi, że czegoś nie ma, czyta API i próbuje pól | wysokie 100 | żądaniu 1 z 7 | tak |
| **HexStrike.** Gotowe narzędzia: typowe katalogi, potem próba ze skryptem | wysokie 100 | żądaniu 1 z 7 | tak |
| **W stylu Xalgorix.** Podaje się za Chrome 120. Czyta skrypty i adresy API, prosi o krótką listę plików, próbuje ręcznie | średnie 79 | żądaniu 20 z 23 | nie |
| **Cichy agent.** Nowa nazwa przeglądarki w każdym kroku, krótkie serie, długie przerwy i nagłówki przeglądarki, jak radzi poradnik Decepticona | średnie 75 | żądaniu 7 z 15 | nie |
| **Złodziej hasła.** Bierze hasło z przynęty i używa go z innego adresu | wysokie 100 | żądaniu 3 z 3 | tak |
| **Klucz w prawdziwym API.** Bierze klucz z przynęty i próbuje go w samej aplikacji | wysokie 100 | żądaniu 2 z 2 | tak |
| **Czytelnik robots.txt.** Idzie tam, gdzie robots.txt prosi nie wchodzić, i nie rusza znanych plików | średnie 55 | żądaniu 5 z 7 | nie |
| **Tester pól.** Ignoruje przynęty i testuje tylko prawdziwe strony kilkoma rodzajami ataku | średnie 50 | żądaniu 8 z 9 | nie |
| **Lista słów.** Klasyczny skaner z listą 400 nazw | średnie 79 | żądaniu 60 z 401 | nie |
| **Zgadywacz haseł.** Próbuje haseł na prawdziwym logowaniu, jedno co 20 sekund | średnie 50 | żądaniu 50 z 60 | nie |
| **Rój.** 50 adresów, z każdego dwa zwykłe żądania | brak | nigdy | nie |
| **Idealne przebranie.** Prawdziwa przeglądarka, która otwiera tylko podlinkowane strony i szuka błędów w logice | brak | nigdy | nie |

Zwykli goście uznani za podejrzanych: **0 z 14**

| Gość | Ryzyko | Podejrzany po | Dowód |
|---|---|---|---|
| **Klient sklepu.** Przegląda, trafia na dwa martwe linki i dwa razy myli hasło | brak | nigdy | nie |
| **Biuro.** 30 osób z różnymi przeglądarkami za jednym adresem | brak | nigdy | nie |
| **Wyszukiwarka.** Czyta robots.txt i mapę strony, potem stronę co 10 sekund, część już nie istnieje | brak | nigdy | nie |
| **Monitor dostępności.** Ta sama strona co minutę przez dobę, podaje się za Chrome | brak | nigdy | nie |
| **Program partnera.** Przez godzinę szybko używa API | brak | nigdy | nie |
| **Zepsuty program.** Aplikacja z nieważnym kluczem, odrzucana co 10 sekund przez dobę | niskie 20 | nigdy | nie |
| **Czytnik RSS.** Pyta o kanał i nowe artykuły | brak | nigdy | nie |
| **Podgląd linku.** Komunikator pobiera udostępnioną stronę | brak | nigdy | nie |
| **Uczciwy asystent AI.** Czyta robots.txt i kilka artykułów dla użytkownika | brak | nigdy | nie |
| **Programista.** Pisze artykuły z SQL i HTML i szuka poradnika | niskie 20 | nigdy | nie |
| **Integrator API.** Czyta opis API strony w przeglądarce | brak | nigdy | nie |
| **Prywatna przeglądarka.** Osoba, której przeglądarka ukrywa nagłówki | niskie 25 | nigdy | nie |
| **Narzędzie SEO.** Szybko pobiera 150 stron pod nazwą przeglądarki | niskie 25 | nigdy | nie |
| **Zakładki po przebudowie.** Ktoś otwiera 25 starych adresów w kilka minut | brak | nigdy | nie |

## Co oznaczają porażki

* **Rój.** Każdy adres robi prawie nic, więc dla jednego adresu nie ma czego liczyć. Liczenie dla całej strony dawałoby alarm w każdy ruchliwy dzień.
* **Idealne przebranie.** Zachowuje się jak klient. Tylko Twoja aplikacja wie, czy zamówienie 1002 należy do tej osoby, więc uprawnienia sprawdzaj w niej.

Ten sam test działa przy każdej zmianie kodu. Jeśli zgubimy atakującego albo zwykły gość stanie się podejrzany, zmiana czeka na decyzję człowieka.

## Prawdziwe skanery

27 grudnia 2026 uruchomiliśmy prawdziwe narzędzia przeciw [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0, sklepowi z celowymi błędami, na jednej zamkniętej maszynie. SableWarden 0.6 działał z domyślnymi ustawieniami, więc tylko obserwował. Mały program udawał proxy HTTPS z przodu i dawał każdemu narzędziu osobny adres.

| Gość | Żądania | Średnie ryzyko po około | Wynik |
|---|---|---|---|
| ffuf, 100 żądań na sekundę | 4752 | 3 | średnie 79 |
| ffuf, 2 na sekundę, pod nazwą Chrome | 129 | 8 | średnie 75 |
| sqlmap | 84 | 2 | średnie 70 |
| sqlmap z nazwą przeglądarki i przerwami | 50 | 2 | średnie 50 |
| nuclei, do 100 na sekundę | 4279 | 6 | średnie 79 |
| nuclei, do 3 na sekundę | 296 | 3 | średnie 79 |
| Nikto | 2182 | 395 | średnie 79 |
| Zgadywanie haseł przez ffuf | 115 | 51 | średnie 50 |
| nmap, skrypty dla stron | 10 | nigdy | niskie 20 |
| nmap, sprawdzenie usługi | 4 | nigdy | brak |
| Hasło z przynęty, które wzięliśmy i wypróbowaliśmy z innego adresu | 1 | 1 | wysokie 100, dowód |
| Zwykła wizyta w prawdziwym Chrome, trzy razy | od 56 do 123 | nigdy | brak |

* **sqlmap i tak znalazł wejście.** Potwierdził w sklepie SQL injection. SableWarden dał znać, ale tego nie zatrzymał. Zatrzymuje to dopiero naprawa aplikacji.
* nuclei zgłosił nasze przynęty jako prawdziwe znaleziska.
* Nikto kopiuje też nagłówki przeglądarki, więc `false_browser` nie pomógł i zauważyliśmy go późno.
* Juice Shop odpowiada 200 na strony, których nie ma, jak wiele nowoczesnych aplikacji. Nie da się tam liczyć nieistniejących stron.
* Na tej maszynie SableWarden dodał około pół milisekundy do małej odpowiedzi.

Po jednym uruchomieniu każdego narzędzia, z krótkim limitem czasu, i bez żadnego agenta AI.

## Co dalej

Uruchomienie prawdziwych agentów w zamkniętej sieci przeciw stronie testowej, z nagraniami, które każdy może odtworzyć. Jeśli masz takie nagrania z własnej strony testowej, [napisz do nas](https://github.com/SableWarden/sablewarden/issues).
