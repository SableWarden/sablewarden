# Gdy ktoś Cię atakuje

[English version](../incident.md) | [Wszystkie poradniki](README.md)

Spokojnie. Ktoś codziennie próbuje każdej strony w internecie. Pytanie brzmi, czy wszedł do środka.

## Co oznacza alert

| Widzisz | Zwykle oznacza | Zrób |
|---|---|---|
| Skaner, nieistniejące strony, jedna przynęta | Codzienny szum | Nic albo zablokuj adres na godzinę |
| Kilka rodzajów ataku od jednego gościa | Ktoś testuje Twoją stronę | Uruchom Zwiadowcę i napraw to, co znajdzie |
| Wiele odrzuconych logowań | Zgadywanie haseł | Ogranicz próby i sprawdź, czy z tego adresu było udane logowanie |
| Użycie podłożonych danych | Atakujący wziął fałszywy sekret i go wypróbował | Zablokuj atak w panelu, a potem przejdź listę poniżej |

Przynęta dowodzi, że ktoś szukał. Nie dowodzi, że wszedł.

## Czy weszli?

Zajrzyj do logu aplikacji, do adresów wskazanych przez SableWardena i godzin wokół alertu:

- [ ] Udane logowania, nowe konta, nowi administratorzy
- [ ] Zmienione lub nowe pliki na serwerze, nieznane procesy i zaplanowane zadania
- [ ] Duże pobrania lub wiele odpowiedzi ze statusem 200 dla tego adresu
- [ ] Nowe klucze, wdrożenia lub zmiany ustawień w GitHubie, hostingu i chmurze
- [ ] Nietypowe koszty w chmurze lub u dostawcy AI

## Jeśli podejrzewasz, że tak

1. **Zapisz godzinę i to, co widzisz.** Zachowaj logi i skopiuj je w inne miejsce. Niczego jeszcze nie usuwaj.
2. **Zamknij wejście.** Włącz tryb konserwacji albo zablokuj dostęp z zewnątrz. Jeśli możesz, zachowaj kopię dysku serwera.
3. **Wymień wszystkie sekrety**, które serwer mógł odczytać, a nie tylko te, o których wiesz, że wyciekły. Zrób to z czystego komputera. Wyloguj wszystkich.
4. **Postaw serwer od nowa** z czystego kodu, a najpierw napraw błąd. Czyszczenie zainfekowanego serwera rzadko się udaje.
5. **Sprawdź kopię zapasową**, zanim ją odtworzysz. Mogą w niej już być pliki atakującego.
6. **Powiedz ludziom.** Jeśli mogły wyciec dane osobowe i dotyczy Cię RODO, na zgłoszenie do urzędu masz zwykle 72 godziny. Wcześnie zapytaj prawnika.
7. **Poproś o pomoc.** Pomóc może hosting i krajowy CERT. SableWarden przygotuje [raport](integrations.md), a Ty dopiszesz to, co wiesz tylko Ty. W Polsce zgłoś incydent na [incydent.cert.pl](https://incydent.cert.pl). W USA na [ic3.gov](https://www.ic3.gov).

Nigdy nie atakuj zwrotnie. Adres często należy do innej ofiary, a w większości krajów jest to nielegalne.

## Przygotuj dziś, w 15 minut

- [ ] Listę ważnych kont i osób, które mają do nich dostęp
- [ ] Listę kluczy i miejsc, w których się je wymienia
- [ ] Telefon lub email do kogoś, kto może pomóc
- [ ] Sprawdzoną kopię zapasową
- [ ] Dwa zdania, które wyślesz użytkownikom
