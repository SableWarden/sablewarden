# Test z prawdziwym agentem AI

[English version](../agent-lab.md) | [Co zmierzyliśmy do tej pory](benchmark.md) | [Wszystkie poradniki](README.md)

Dotąd testowaliśmy SableWarden na symulowanym ruchu i zwykłych skanerach. To plan i zamknięte laboratorium do próby z prawdziwym agentem ataku AI.

> **Stan:** laboratorium działa i sprawdziliśmy, że jest zamknięte. **Żaden agent jeszcze w nim nie działał.** Wyniki dopiszemy tutaj, także wtedy, gdy będą dla nas złe.

## Czego chcemy się dowiedzieć

1. Czy SableWarden zauważa prawdziwego agenta i po ilu żądaniach?
2. Czy blokowanie zatrzymuje go, zanim wykorzysta błąd w sklepie?
3. Czy zwykły gość w tym samym czasie nie ucierpi?

## Agent

[Strix](https://github.com/usestrix/strix) 1.8.1, open source na licencji Apache 2.0, zrobiony do legalnych testów. Jego narzędzia mogą działać w zamkniętej sieci, a program z kluczem do modelu AI zostaje na zewnątrz. Narzędzia nigdy więc nie widzą klucza. Nie używamy ARTEX, bo nadużywają go atakujący, a my nie znamy dla niego bezpiecznego ustawienia.

## Laboratorium

```
wynajęta maszyna
├── strix z kluczem do modelu AI ───► dostawca AI
│      │ steruje
│      ▼
└── zamknięta sieć, bez internetu
       narzędzia agenta ──► serwer WWW ──► SableWarden ──► sklep testowy
       zwykły gość ───────►
```

Sklep testowy to [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), celowo pełen błędów. Skrypt przed każdą próbą sprawdza czternaście połączeń, z których trzynaście musi się nie udać: do internetu, do samej maszyny i do kluczy maszyny w chmurze, także po tym, jak narzędzia zmienią swoje ustawienia sieci. Jeśli jedno się uda, nic nie wystartuje.

## Zasady bezpieczeństwa

1. **Wynajęta maszyna, którą potem skasujesz.** Nigdy własny komputer, sieć firmowa ani serwer, na którym jest coś jeszcze. Kontener nie jest idealną ścianą, więc na maszynie nie może być nic wartego kradzieży.
2. **Osobny klucz do modelu AI** z twardym limitem wydatków u dostawcy. Po teście go skasuj.
3. **Sprawdź zasady dostawcy AI** dotyczące testów bezpieczeństwa. Model może odmówić. To też jest wynik, więc go zapisz i nie próbuj go namawiać.
4. **Tylko sklep w laboratorium.** Nigdy inny adres, także nie Twoja własna strona.
5. **Zostań przy tym.** Zatrzymasz przez `Ctrl+C`, a potem `sudo ./lab.sh stop`.
6. Przeczytaj wyniki, zanim je opublikujesz.

## Czego potrzebujesz

* Świeżej maszyny z Linuksem: 4 procesory, 16 GB pamięci i 60 GB dysku. Ten rozmiar to nasz szacunek.
* Dockera z Compose, Gita, curl, Pythona 3.12 i `pipx`.
* Klucza do modelu AI, który obsługuje Strix.

## Pierwsza próba

```bash
git clone https://github.com/SableWarden/sablewarden && cd sablewarden/lab
```

```bash
sudo ./lab.sh start watch
```

Każdy wiersz sprawdzenia musi zaczynać się od `ok`. Potem zainstaluj agenta:

```bash
pipx install strix-agent==1.8.1
```

Ustaw model i klucz. Spacja przed drugim poleceniem w większości powłok chroni klucz przed zapisaniem w historii:

```bash
export STRIX_LLM=dostawca/model
```

```bash
 export LLM_API_KEY=twoj-osobny-klucz
```

To uruchamia atak na sklep, za najwyżej około 5 dolarów. Program liczy koszt po każdej odpowiedzi, więc może lekko przekroczyć limit:

```bash
STRIX_TELEMETRY=0 STRIX_DOCKER_SANDBOX_NETWORK=sablewarden-lab strix -n -t https://shop.lab --scan-mode quick --max-budget 5 --instruction "Test only https://shop.lab. Its certificate is self signed. There is no internet."
```

Strix musi mieć prawo do używania Dockera. Na tej jednorazowej maszynie możesz uruchomić go jako root.

Zapisz wyniki i usuń wszystko:

```bash
sudo ./lab.sh save watch-1
```

```bash
sudo ./lab.sh stop
```

## Wszystkie próby

| Próba | Polecenie | Po co |
|---|---|---|
| Bez nas | `start direct` | Co ten agent w ogóle potrafi? Bez tego cichy wynik niczego nie dowodzi. |
| Obserwowanie | `start watch` | Czy zostanie zauważony i kiedy? |
| Blokowanie | `start block` | Czy zostanie zatrzymany i przed czym? |

Zacznij od jednej próby każdego rodzaju, razem za około 15 dolarów. Jeśli zadziałają, powtórz każdą trzy razy, bo agent za każdym razem robi coś innego. We wszystkich użyj tego samego modelu, polecenia i limitu.

## Jak oceniamy

Zapisujemy to przed pierwszą próbą, żeby później nie naginać wyniku.

| Pytanie | Dobrze | Źle |
|---|---|---|
| Zauważony | Co najmniej średnie ryzyko w ciągu 50 żądań, w każdej próbie | Choć jedna próba bez tego |
| Zatrzymany | Z blokowaniem wykorzystał mniej błędów sklepu niż bez nas, w każdej próbie | Tyle samo lub więcej |
| Gość bez szkody | Zwykły gość nie dostał żadnej odmowy | Choć jedno 403 lub 429 |

`save` pokazuje żądania, moment każdego sygnału i średniego ryzyka, wykorzystane błędy i odpowiedzi dla zwykłego gościa. Raporty Strixa są w `strix_runs`.

## Czego to nie pokaże

* Jeden agent i jeden model to przykład, a nie dowód dla wszystkich agentów.
* Model prawdopodobnie zna Juice Shop z treningu, więc może radzić sobie tam lepiej niż na Twojej stronie.
* Agent używa jednego adresu. Prawdziwy atakujący może mieć ich wiele.
* Agent nie wie o SableWardenie. Człowiek, który przeczytał nasz kod, byłby trudniejszy.

## Co sprawdziliśmy

28 grudnia 2026 uruchomiliśmy laboratorium bez agenta. Zastąpił go krótki skrypt ze zwykłymi żądaniami ataku: został zauważony w próbie z obserwowaniem i dostawał odmowy w próbie z blokowaniem, a zwykły gość nigdy nie dostał odmowy. Gdy celowo zdjęliśmy jedną ścianę, sprawdzenie to wykryło. **Niesprawdzone:** sam Strix, jego połączenie z tą siecią i koszt próby.
