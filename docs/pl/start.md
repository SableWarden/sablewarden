# Dziesięć kroków na dziś

[English version](../start.md) | [Wszystkie poradniki](README.md)

Kolejność od najważniejszego. Możesz przerwać w dowolnym momencie, bo każdy krok pomaga sam w sobie.

- [ ] **1. Włącz logowanie dwuetapowe** w poczcie, GitHubie, hostingu, domenie i płatnościach. Zacznij od poczty, bo można nią zresetować całą resztę. Tam, gdzie się da, użyj aplikacji lub klucza dostępu (passkey) zamiast SMS.
- [ ] **2. Używaj menedżera haseł** i wszędzie innego hasła.
- [ ] **3. Poszukaj sekretów w kodzie.** Przeszukaj projekt i historię Gita pod kątem słów `key`, `secret`, `password` i `token`. Każdy znaleziony sekret wymień w usłudze, która go wydała. Usunięcie linii nie wystarczy, bo Git pamięta.
- [ ] **4. Poszukaj sekretów w przeglądarce.** Wszystko we frontendzie jest publiczne, także zmienne zaczynające się od `NEXT_PUBLIC_` lub `VITE_`. Tajne klucze trzymaj na serwerze.
- [ ] **5. Sprawdź, kto może czytać bazę danych.** W Supabase i Firebase włącz reguły dostępu dla każdej tabeli. Potem zaloguj się jako drugi użytkownik testowy i spróbuj otworzyć dane pierwszego.
- [ ] **6. Zamknij to, co nie powinno być otwarte.** Baza danych, panele administracyjne i wersje testowe nie powinny być dostępne z internetu.
- [ ] **7. Aktualizuj.** Zainstaluj aktualizacje frameworka, wtyczek i serwera oraz włącz automatyczne poprawki bezpieczeństwa.
- [ ] **8. Ogranicz liczbę prób logowania** i kosztownych akcji, takich jak wysyłanie emaili czy zapytania do modelu AI.
- [ ] **9. Zrób kopię zapasową i raz ją odtwórz.** Kopia, której nikt nie odtworzył, to tylko nadzieja. Jedną trzymaj tam, gdzie serwer nie może jej usunąć.
- [ ] **10. Ustaw limity wydatków** u dostawców chmury i AI, z alertem na email.

## Niech sprawdzi to SableWarden

Zwiadowca ogląda stronę z zewnątrz i mówi, co naprawić, w tym czy w JavaScripcie nie ma tajnych kluczy. Tylko czyta, i to dopiero wtedy, gdy strona potwierdzi, że jest Twoja.

```bash
./bin/sablewarden scout -site https://example.com
```

Potem [postaw SableWardena przed stroną](../../README.pl.md#ochrona-strony). Powie Ci, gdy ktoś zacznie szukać Twoich sekretów.

## Dalej

* [Twoja strona](website.md)
* [Twój projekt](project.md)
* [Gdy ktoś Cię atakuje](incident.md): przeczytaj, zanim będzie potrzebne
