# Twój projekt

[English version](../project.md) | [Wszystkie poradniki](README.md)

Atakujący nie musi włamywać się na stronę, jeśli znajdzie do niej klucze. SableWarden pilnuje strony, więc o rzeczy z tego poradnika musisz zadbać samodzielnie.

## Klucze i sekrety

* Trzymaj je w ustawieniach hostingu lub w menedżerze sekretów. Nigdy w kodzie, na czacie, na zrzutach ekranu ani we frontendzie.
* Osobny klucz do każdego celu, z najmniejszymi uprawnieniami, które wystarczą. Klucz, który tylko wysyła emaile, nie usunie bazy.
* Osobne klucze do testów i na produkcję.
* Wiedz, jak wymienić każdy z nich. Zrób krótką listę: jaki klucz, gdzie jest używany, gdzie go zmienić.
* **Sekret, który raz wyciekł, jest spalony.** Wymień go. Microsoft mówi to wprost: „invalidate and replace any secret found in code or configuration files, including .env files.”

## GitHub

* Logowanie dwuetapowe dla każdej osoby w organizacji.
* Włącz wykrywanie sekretów z ochroną przy wysyłaniu (secret scanning, push protection) i Dependabota, jeśli Twój plan je ma.
* Chroń główną gałąź: zmiany tylko przez pull request z zaliczonymi testami.
* Dawaj workflow domyślnie prawo tylko do odczytu (`permissions: contents: read`), a cudze akcje przypinaj do konkretnego commita.
* Uważaj na `pull_request_target`: może oddać Twoje sekrety kodowi obcej osoby.
* Usuwaj osoby i aplikacje, które nie potrzebują już dostępu.

## Paczki

* Trzymaj lockfile w repozytorium i instaluj z niego (`npm ci`).
* Zanim dodasz paczkę, sprawdź jej dokładną nazwę, wiek i autorów. Asystenci AI czasem zmyślają nazwy, a atakujący je rejestrują.
* Mniej paczek to mniej niespodzianek.

## Narzędzia AI do kodowania

* Asystent z dostępem do terminala może tyle, co Ty. Daj mu projekt bez kluczy produkcyjnych.
* Pliki takie jak `.mcp.json`, `.cursor/mcp.json` i `.claude/settings.local.json` mogą zawierać tokeny. Wtedy dodaj je do `.gitignore` i nigdy ich nie publikuj. Atakujący już szukają ich na stronach.
* Tekst z issue, stron i emaili może zawierać polecenia dla Twojego asystenta. Przeczytaj komendę, zanim ją zatwierdzisz.
* Sprawdzaj wygenerowany kod tam, gdzie chodzi o pieniądze, logowanie lub dane osobowe. Poproś asystenta o listę, kto może czytać każdy rekord, a potem samodzielnie to przetestuj.

## Jeśli Twój produkt używa AI

* Klucz zostaje na serwerze, z dziennym limitem na użytkownika i limitem wydatków u dostawcy.
* Traktuj odpowiedź modelu jak tekst od obcej osoby: sprawdź ją, zanim ją pokażesz, zapiszesz lub uruchomisz.
* Model nie może decydować o uprawnieniach. Robi to Twój kod.
* Nie wkładaj do promptu niczego, czego użytkownik nie powinien zobaczyć.

## Konta i domena

* Domena to klucz do Twojej poczty i stron logowania. Włącz blokadę transferu i automatyczne odnawianie.
* Ustaw SPF, DKIM i DMARC, żeby trudniej było wysyłać emaile w Twoim imieniu.
* Do ważnych kont mają dostęp co najmniej dwie osoby. Kody odzyskiwania trzymaj offline.
* Gdy ktoś odchodzi, zamknij jego dostęp tego samego dnia.

## Ludzie

Wiele włamań zaczyna się od wiadomości, a nie od kodu. Ustalcie jedną zasadę: **nikt nie zmienia płatności, hasła ani dostępu tylko na podstawie wiadomości.** Potwierdźcie to z tą osobą inną drogą.
