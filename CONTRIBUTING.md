# Contributing

[Wersja polska niżej](#współpraca)

Questions, corrections and ideas are welcome, also from beginners. For a larger change, open an issue first so that nobody works for nothing.

## Take a task

* [Good first issues](https://github.com/SableWarden/sablewarden/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22good%20first%20issue%22): small, some need no code at all.
* [Help wanted](https://github.com/SableWarden/sablewarden/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22help%20wanted%22): everything that waits for somebody, also larger things.

1. Write a comment in the issue that you take it. If you stop, say so, then somebody else can go on.
2. A result of a test is a full contribution. Write it in the issue: what you did, what happened, which version. Bad news is as useful as good news.
3. For a change in code or texts, fork the repository, make a branch and open a pull request to `main`. One pull request does one thing. Say what changes for the user, how you checked it and which issue it closes.
4. You may use AI tools. Read and test everything before you send it, because you answer for it.

No task fits? Open an issue with your idea.

## Work on the code

1. You need Go 1.25 or newer. There are no other dependencies, and we want to keep it that way.
2. Run the checks: `gofmt -l .`, `go vet ./...` and `go test -race ./...`. For the Cloudflare Workers version, run `npm ci` and `npm test` in `hosting/cloudflare-worker` (Node.js 22.19 or newer).
3. Add a test for every change in behaviour. For a new signal also test that an ordinary visitor stays quiet.
4. Change texts in both languages, English and Polish. If you know only one, say so and we will help.

## Rules that do not change

* SableWarden never attacks back.
* It works without AI. A model cannot act by itself.
* Bodies and query strings of requests are never logged.
* Do not copy code from ARTEX. Its license does not fit ours. Short quotes with a link are fine.
* No real addresses, passwords or customer data in issues, tests or pictures.

Your contribution is published under the [Apache License 2.0](LICENSE). Report security problems as described in [SECURITY.md](SECURITY.md).

---

# Współpraca

Pytania, poprawki i pomysły są mile widziane, także od początkujących. Przed większą zmianą otwórz issue, żeby nikt nie pracował na darmo.

## Weź zadanie

* [Dobre na początek](https://github.com/SableWarden/sablewarden/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22good%20first%20issue%22): małe, niektóre zupełnie bez kodu.
* [Szukamy pomocy](https://github.com/SableWarden/sablewarden/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22help%20wanted%22): wszystko, co na kogoś czeka, także większe rzeczy.

1. Napisz w issue, że bierzesz zadanie. Jeśli przerwiesz, daj znać, wtedy ktoś inny może je dokończyć.
2. Wynik testu to pełnoprawny wkład. Opisz go w issue: jakie były kroki, co się stało i na jakiej wersji. Złe wieści są tak samo cenne jak dobre.
3. Zmianę kodu lub tekstów przygotuj w swoim forku, na osobnej gałęzi, i otwórz pull request do `main`. Jeden pull request to jedna rzecz. Napisz, co zmienia się dla użytkownika, jak to sprawdzono i które issue zamyka.
4. Możesz używać narzędzi AI. Przeczytaj i przetestuj wszystko przed wysłaniem, bo to Ty za to odpowiadasz.

Żadne zadanie nie pasuje? Otwórz issue ze swoim pomysłem.

## Praca nad kodem

1. Potrzebujesz Go 1.25 lub nowszego. Nie ma innych zależności i chcemy, żeby tak zostało.
2. Uruchom sprawdzenie: `gofmt -l .`, `go vet ./...` i `go test -race ./...`. Dla wersji na Cloudflare Workers uruchom `npm ci` i `npm test` w `hosting/cloudflare-worker` (Node.js 22.19 lub nowszy).
3. Dodaj test do każdej zmiany działania. Przy nowym sygnale sprawdź też, że zwykły gość nie wywołuje alarmu.
4. Zmieniaj teksty w obu językach, polskim i angielskim. Jeśli znasz tylko jeden, napisz to, a pomożemy.

## Zasady, które się nie zmieniają

* SableWarden nigdy nie atakuje zwrotnie.
* Działa bez AI. Model nie może nic zrobić sam.
* Treść i parametry żądań nigdy nie trafiają do logów.
* Nie kopiuj kodu z ARTEX. Jego licencja nie pasuje do naszej. Krótkie cytaty z linkiem są w porządku.
* Żadnych prawdziwych adresów, haseł ani danych klientów w zgłoszeniach, testach i na obrazkach.

Twój wkład jest publikowany na [licencji Apache 2.0](LICENSE). Luki bezpieczeństwa zgłaszaj tak, jak opisuje [SECURITY.md](SECURITY.md).
