# Cloudflare

[English version](../cloudflare.md) | [Wszystkie poradniki](README.md)

Jeśli Twoja domena jest w Cloudflare, część ataku może skończyć się już tam, zanim obciąży serwer. SableWarden doda reguły za Ciebie. Mieszczą się w darmowym planie.

> Sprawdziliśmy to na opublikowanym opisie API Cloudflare, na jego otwartym silniku reguł i na symulowanym koncie. Na prawdziwym koncie jeszcze to nie działało. Po dodaniu obejrzyj reguły w panelu Cloudflare.

## Przyciskiem

1. Otwórz panel, wybierz **Cloudflare** i naciśnij **Utwórz token w Cloudflare**.
2. Sprawdź, czy formularz ma trzy uprawnienia, i dodaj brakujące: **Zone, Read**; **Zone WAF, Edit**; **Zone Settings, Edit**. W Zone Resources wybierz tylko swoją domenę.
3. Ustaw token na serwerze i uruchom SableWarden ponownie:

```bash
export SABLEWARDEN_CLOUDFLARE_TOKEN=twoj-token
export SABLEWARDEN_SITE=https://example.com
export SABLEWARDEN_TRUSTED_PROXIES=cloudflare
```

4. W panelu przeczytaj reguły i naciśnij **Dodaj w Cloudflare**.

Token zostaje na Twoim serwerze, jest wysyłany tylko do Cloudflare i nigdy nie pojawia się w panelu ani w logach. Możesz też trzymać go w pliku: `SABLEWARDEN_CLOUDFLARE_TOKEN_FILE`.

## Co zostanie dodane

| Reguła | Co się dzieje |
|---|---|
| **Narzędzia ataku.** Program przedstawia się jako sqlmap, Nikto, nuclei lub inne znane narzędzie. | Sprawdzenie, które ludzie przechodzą, a programy rzadko |
| **Tekst ataku.** W parametrach adresu jest SQL injection, `../../`, `<script` lub podobny tekst. | To samo sprawdzenie |
| **Zalewanie z jednego adresu.** 600 żądań w 10 sekund, czyli 20 razy `blocking.rate`. | Zatrzymanie na 10 sekund, i tak w kółko, dopóki trwa |

To dwie z pięciu reguł własnych i jedyny limit z darmowego planu. Jeśli zajmują je już Twoje reguły, Cloudflare odrzuci nasze, a panel pokaże dlaczego.

* Zmieniamy i usuwamy tylko reguły z naszym oznaczeniem. Twoje zostają bez zmian.
* Reguła, którą wyłączysz w Cloudflare, pozostanie wyłączona.
* **Usuń z Cloudflare** usuwa wszystkie nasze.
* Każda zmiana trafia do `audit.jsonl`.

## Gdy atakuje wiele adresów naraz

Naciśnij **Włącz teraz** w części Silny atak. Cloudflare najpierw sprawdzi wtedy każdego gościa w przeglądarce (tam nazywa się to Under Attack mode). Sam SableWarden nie zatrzyma takiego zalewu.

Ten tryb zatrzymuje też aplikacje mobilne i webhooki, na przykład powiadomienia o płatnościach, a kłopot mogą mieć też wyszukiwarki. Po ataku go wyłącz. Wróci wcześniejszy poziom zabezpieczeń.

## Bez panelu

```bash
sablewarden cloudflare show
```

`add`, `remove`, `attack-on` i `attack-off` robią to samo co przyciski. Żeby dodać reguły ręcznie, wypisz je i wklej w Security, Security rules. Token nie jest do tego potrzebny:

```bash
sablewarden cloudflare rules
```

## Trzy rzeczy, o których łatwo zapomnieć

1. **Pomarańczowa chmura.** W ustawieniach DNS strona musi mieć status Proxied. Inaczej goście omijają Cloudflare i reguły nic nie dają. Panel Cię ostrzeże.
2. **`trusted_proxies` ze słowem `cloudflare`.** Inaczej SableWarden widzi tylko adresy Cloudflare i nikogo nie może zablokować. Nie dodawaj go, gdy goście nie przychodzą przez Cloudflare.
3. **Boczne wejście.** Kto zna adres serwera, może ominąć Cloudflare. Ustaw zaporę tak, żeby porty 80 i 443 przyjmowały połączenia tylko z [adresów Cloudflare](https://www.cloudflare.com/ips/), albo użyj [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/). Same adresy nie dowodzą, że żądanie przeszło przez Twoje konto, więc mocniejsze jest [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) z własnym certyfikatem.

## Ograniczenia

* Ataku, który zatrzyma Cloudflare, nie zobaczysz w panelu SableWardena. Zajrzyj do działu Security w Cloudflare.
* Darmowy plan nie pozwala na wyrażenia regularne, więc reguły łapią oczywiste próby. SableWarden nadal sprawdza wszystko, co przejdzie dalej.
* Gdy Twoja strona sama pobiera dane z takim tekstem w adresie, na przykład przy szukaniu `<script`, sprawdzenie może zepsuć to jedno żądanie.
