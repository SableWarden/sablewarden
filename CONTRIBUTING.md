# Contributing

[Wersja polska niżej](#współpraca)

Questions, corrections and ideas are welcome, also from beginners. For a larger change, open an issue first so that nobody works for nothing.

1. You need Go 1.25 or newer. There are no other dependencies, and we want to keep it that way.
2. Run the checks: `gofmt -l .`, `go vet ./...` and `go test -race ./...`.
3. Add a test for every change in behaviour. For a new signal also test that an ordinary visitor stays quiet.
4. Change texts in both languages, English and Polish. If you know only one, say so and we will help.

Rules that do not change:

* SableWarden never attacks back.
* It works without AI. A model cannot act by itself.
* Bodies and query strings of requests are never logged.
* Do not copy code from ARTEX. Its license does not fit ours. Short quotes with a link are fine.
* No real addresses, passwords or customer data in issues, tests or pictures.

Your contribution is published under the [Apache License 2.0](LICENSE). Report security problems as described in [SECURITY.md](SECURITY.md).

---

# Współpraca

Pytania, poprawki i pomysły są mile widziane, także od początkujących. Przed większą zmianą otwórz issue, żeby nikt nie pracował na darmo.

1. Potrzebujesz Go 1.25 lub nowszego. Nie ma innych zależności i chcemy, żeby tak zostało.
2. Uruchom sprawdzenie: `gofmt -l .`, `go vet ./...` i `go test -race ./...`.
3. Dodaj test do każdej zmiany działania. Przy nowym sygnale sprawdź też, że zwykły gość nie wywołuje alarmu.
4. Zmieniaj teksty w obu językach, polskim i angielskim. Jeśli znasz tylko jeden, napisz to, a pomożemy.

Zasady, które się nie zmieniają:

* SableWarden nigdy nie atakuje zwrotnie.
* Działa bez AI. Model nie może nic zrobić sam.
* Treść i parametry żądań nigdy nie trafiają do logów.
* Nie kopiuj kodu z ARTEX. Jego licencja nie pasuje do naszej. Krótkie cytaty z linkiem są w porządku.
* Żadnych prawdziwych adresów, haseł ani danych klientów w zgłoszeniach, testach i na obrazkach.

Twój wkład jest publikowany na [licencji Apache 2.0](LICENSE). Luki bezpieczeństwa zgłaszaj tak, jak opisuje [SECURITY.md](SECURITY.md).
