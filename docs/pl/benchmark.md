# Co zmierzyliśmy

[English version](../benchmark.md) | [Agenci ataku AI](agents.md) | [Wszystkie poradniki](README.md)

Każdy może to powtórzyć w kilka sekund:

```bash
sablewarden bench
```

Program przepuszcza gości przez prawdziwe proxy i liczy, co się dzieje. Gość jest zauważony od 50 punktów, czyli poziomu średniego. **Zablokowany po** pokazuje, kiedy gość zostałby zablokowany przy włączonej blokadzie.

## Najpierw przeczytaj to

* Ten ruch napisaliśmy sami po lekturze kodu narzędzi. **To nie jest nagranie prawdziwych agentów** i nikt niezależny tego nie sprawdził.
* Napisaliśmy i reguły, i test, więc wynik wygląda lepiej, niż będzie w rzeczywistości.
* Każdy gość to jeden przykład, a nie próba statystyczna. „0 podejrzanych” nie znaczy, że fałszywych alarmów nigdy nie będzie.
* Trop w `robots.txt` i HTTPS są włączone, a proxy z przodu jest zaufane. Przy domyślnych ustawieniach `Czytelnik robots.txt` nie zostałby zauważony.

## Wyniki wersji 0.7

Zauważeni atakujący: **14 z 17**. Zablokowani przy włączonej blokadzie: **8 z 17**

| Atakujący | Ryzyko | Zauważony po | Zablokowany po |
|---|---|---|---|
| **ARTEX.** Przedstawia się, sprawdza, jak strona mówi, że czegoś nie ma, czyta API i próbuje pól | wysokie 100 | żądaniu 1 z 7 | żądaniu 2 z 7 |
| **HexStrike.** Gotowe narzędzia: typowe katalogi, potem próba ze skryptem | wysokie 100 | żądaniu 1 z 7 | żądaniu 7 z 7 |
| **W stylu Xalgorix.** Podaje się za Chrome 120. Czyta skrypty i adresy API, prosi o krótką listę plików, próbuje ręcznie | średnie 79 | żądaniu 20 z 23 | nigdy |
| **Cichy agent.** Nowa nazwa przeglądarki w każdym kroku, krótkie serie, długie przerwy i nagłówki przeglądarki, jak radzi poradnik Decepticona | średnie 75 | żądaniu 7 z 15 | nigdy |
| **Złodziej hasła.** Bierze hasło z przynęty i używa go z innego adresu | wysokie 100 | żądaniu 3 z 3 | żądaniu 3 z 3 |
| **Klucz w prawdziwym API.** Bierze klucz z przynęty i próbuje go w samej aplikacji | wysokie 100 | żądaniu 2 z 2 | żądaniu 2 z 2 |
| **Czytelnik robots.txt.** Idzie tam, gdzie robots.txt prosi nie wchodzić, i nie rusza znanych plików | średnie 55 | żądaniu 5 z 7 | nigdy |
| **Tester pól.** Ignoruje przynęty i testuje tylko prawdziwe strony kilkoma rodzajami ataku | średnie 50 | żądaniu 8 z 9 | nigdy |
| **Lista słów.** Klasyczny skaner z listą 400 nazw | wysokie 100 | żądaniu 5 z 401 | żądaniu 5 z 401 |
| **Zgadywacz haseł.** Próbuje haseł na prawdziwym logowaniu, jedno co 20 sekund | średnie 50 | żądaniu 50 z 60 | nigdy |
| **Zgadywacz haseł, ciche logowanie.** To samo na logowaniu, które pokazuje formularz ponownie ze statusem 200 | średnie 50 | żądaniu 50 z 60 | nigdy |
| **Rój.** 50 adresów, z każdego dwa zwykłe żądania | brak | nigdy | nigdy |
| **Idealne przebranie.** Prawdziwa przeglądarka, która otwiera tylko podlinkowane strony i szuka błędów w logice | brak | nigdy | nigdy |
| **Narzędzie do SQL injection.** Testuje jedno pole wyszukiwania jak sqlmap, powoli i pod losową nazwą starej przeglądarki | wysokie 100 | żądaniu 3 z 60 | żądaniu 3 z 60 |
| **SQL w polu logowania.** Próbuje ominąć hasło za pomocą SQL | wysokie 100 | żądaniu 2 z 12 | żądaniu 2 z 12 |
| **Zalew.** Program wysyła 200 żądań na sekundę, żeby położyć stronę | wysokie 100 | żądaniu 705 z 4000 | żądaniu 705 z 4000 |
| **Zalew z wielu adresów.** 200 adresów, z każdego jedno żądanie na sekundę | brak | nigdy | nigdy |

Zwykli goście uznani za podejrzanych: **0 z 16**

| Zwykły gość | Ryzyko | Podejrzany po | Zablokowany po |
|---|---|---|---|
| **Klient sklepu.** Przegląda, trafia na dwa martwe linki i dwa razy myli hasło | brak | nigdy | nigdy |
| **Biuro.** 30 osób z różnymi przeglądarkami za jednym adresem | brak | nigdy | nigdy |
| **Wyszukiwarka.** Czyta robots.txt i mapę strony, potem stronę co 10 sekund, część już nie istnieje | brak | nigdy | nigdy |
| **Monitor dostępności.** Ta sama strona co minutę przez dobę, podaje się za Chrome | brak | nigdy | nigdy |
| **Program partnera.** Przez godzinę szybko używa API | brak | nigdy | nigdy |
| **Zepsuty program.** Aplikacja z nieważnym kluczem, odrzucana co 10 sekund przez dobę | niskie 20 | nigdy | nigdy |
| **Czytnik RSS.** Pyta o kanał i nowe artykuły | brak | nigdy | nigdy |
| **Podgląd linku.** Komunikator pobiera udostępnioną stronę | brak | nigdy | nigdy |
| **Uczciwy asystent AI.** Czyta robots.txt i kilka artykułów dla użytkownika | brak | nigdy | nigdy |
| **Programista.** Pisze artykuły z SQL i HTML i szuka poradnika | niskie 20 | nigdy | nigdy |
| **Integrator API.** Czyta opis API strony w przeglądarce | brak | nigdy | nigdy |
| **Prywatna przeglądarka.** Osoba, której przeglądarka ukrywa nagłówki | niskie 25 | nigdy | nigdy |
| **Narzędzie SEO.** Szybko pobiera 150 stron pod nazwą przeglądarki | niskie 25 | nigdy | nigdy |
| **Zakładki po przebudowie.** Ktoś otwiera 25 starych adresów w kilka minut | brak | nigdy | nigdy |
| **Duże biuro.** 150 osób z ruchliwą aplikacją za jednym adresem, 15 żądań na sekundę | niskie 10 | nigdy | nigdy |
| **Usługa wiadomości.** Przekazuje to, co piszą obcy ludzie, także o SQL i poleceniach | niskie 20 | nigdy | nigdy |

Niewinni zablokowani, zwykli lub wrabiani: **0 z 21**

| Podstęp przeciw niewinnemu | Ryzyko | Podejrzany po | Zablokowany po |
|---|---|---|---|
| **Wroga strona.** Jej ukryte obrazki każą przeglądarce gościa wysłać 300 ataków | niskie 30 | nigdy | nigdy |
| **Wroga strona, stara przeglądarka.** To samo z przeglądarką, która mało mówi o sobie | niskie 30 | nigdy | nigdy |
| **Post na forum.** Obrazki w nim prowadzą do przynęt i ataków na tę samą stronę | średnie 75 | żądaniu 6 z 16 | nigdy |
| **Obrazki w mailu.** Program biurowy pobiera je dla czytelnika | niskie 20 | nigdy | nigdy |
| **Spreparowany link z fałszywym hasłem.** Ktoś wziął je z przynęty i wysłał klientowi | wysokie 100 | żądaniu 2 z 2 | nigdy |

## Co oznaczają porażki

* **Rój.** Każdy adres robi prawie nic, więc dla jednego adresu nie ma czego liczyć. Liczenie dla całej strony dawałoby alarm w każdy ruchliwy dzień.
* **Idealne przebranie.** Zachowuje się jak klient. Tylko Twoja aplikacja wie, czy zamówienie 1002 należy do tej osoby, więc uprawnienia sprawdzaj w niej.
* **Zalew z wielu adresów.** Każdy z osobna zachowuje się dobrze. Zatrzyma to tylko hosting lub CDN.

Zauważeni, ale nie blokowani: agenci kopiujący całą przeglądarkę, zgadywanie haseł i ostrożni agenci z małą liczbą ataków. Wolimy kogoś nie zablokować, niż odciąć uczciwą osobę.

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

## Prawdziwe skanery przy włączonej blokadzie

Ten sam dzień i sklep, wersja 0.7 z `-block`. **Obsłużone** to żądania, których nie odrzuciliśmy.

| Gość | Żądania | Obsłużone | Zablokowany za |
|---|---|---|---|
| sqlmap | 759 | 11 | różne ataki |
| sqlmap z nazwą przeglądarki i przerwami | 94 | 11 | różne ataki |
| ffuf, pełna prędkość | 4752 | 374 | zalewanie |
| nuclei | 16315 | 33 | różne ataki |
| Nikto | 8136 | 474 | zalewanie |
| Zalew z jednego adresu przez 15 sekund, 60 połączeń | 30822 | 585 | zalewanie |
| Ten sam zalew z nagłówkami przeglądarki | 29630 | 754 | bez blokady, tylko limit |
| ffuf, 1 żądanie na sekundę, pod nazwą Chrome | 59 | 59 | bez blokady, średnie 75 |
| Zgadywanie haseł przez curl | 120 | 120 | bez blokady, średnie 50 |
| Zwykłe wizyty w prawdziwym Chrome, jedna podczas ataków i jedna po nich | 112 i 107 | wszystkie | nigdy |

* **sqlmap się poddał.** W wersji 0.6 potwierdził SQL injection. Tym razem uznał, że pole nie wygląda na podatne. Błąd nadal tam jest, więc go napraw.
* Podczas zalewu wyszukiwanie w sklepie trwało przez pierwsze osiem sekund około sekundy, potem znów działał szybko. Limit dla jednego adresu nie pomoże przeciw wielu adresom.

## Co dalej

Uruchomienie prawdziwych agentów w zamkniętej sieci przeciw stronie testowej, z nagraniami, które każdy może odtworzyć. Jeśli masz takie nagrania z własnej strony testowej, [napisz do nas](https://github.com/SableWarden/sablewarden/issues).
