# Vercel, Netlify i inne hostingi

[English version](../hosting.md) | [Wszystkie poradniki](README.md)

SableWarden to program, który stoi przed Twoją aplikacją. Na Vercel i Netlify nie ma na niego miejsca, dlatego dajemy tam reguły do ich własnej ochrony. Jeśli Twoja aplikacja działa w kontenerze, może tam działać sam SableWarden.

| Twój hosting | Czego użyć |
|---|---|
| Vercel | [Trzy reguły do jego zapory](#vercel) |
| Netlify | [Dwa małe pliki](#netlify) |
| Render, Railway, Fly.io lub inne miejsce na kontenery | [SableWarden przed aplikacją](#render-railway-flyio-i-inne-kontenery) |
| Cloudflare Workers | [SableWarden dla Workers](cloudflare-workers.md) |
| Masz domenę w Cloudflare | [Cloudflare](cloudflare.md) |

> Reguły dla Vercel sprawdziliśmy jego własnym programem i symulowanym kontem, a pliki dla Netlify jego własnym generatorem tras. Na prawdziwym koncie jeszcze to nie działało. Po dodaniu obejrzyj wynik.

## Vercel

Potrzebujesz [Vercel CLI](https://vercel.com/docs/cli). Uruchom w folderze projektu:

```bash
vercel link
```

```bash
curl -fsSLO https://raw.githubusercontent.com/SableWarden/sablewarden/main/hosting/vercel.sh
```

Przeczytaj plik i przygotuj reguły. Nic jeszcze nie działa na stronie:

```bash
sh vercel.sh
```

Obejrzyj je i włącz:

```bash
vercel firewall diff
```

```bash
vercel firewall publish
```

`vercel firewall discard` odrzuca wszystkie nieopublikowane zmiany, także Twoje własne.

| Reguła | Co się dzieje |
|---|---|
| **SableWarden tools.** Program przedstawia się jako sqlmap, Nikto, nuclei lub inne znane narzędzie. | Sprawdzenie, które ludzie przechodzą, a programy rzadko |
| **SableWarden paths.** Ktoś pyta o `/.env`, `/.git/`, `/wp-admin` i podobne. | To samo sprawdzenie |
| **SableWarden flood.** Ponad 600 żądań na minutę z jednego adresu. | Odmowa do końca tej minuty |

* **Darmowy plan Hobby** pozwala na trzy własne reguły, w tym jeden limit. Tu są dokładnie trzy, więc obok Twoich się nie zmieszczą.
* **WordPress za Vercel?** Przed publikacją usuń drugą regułę: `vercel firewall rules remove "SableWarden paths"`.
* **Wiele osób pod jednym adresem,** na przykład w szkole? Najpierw zwiększ 600 w pliku.
* **Koszt.** Vercel pobiera opłatę za żądania liczone przez limit ponad ilość z Twojego planu. Sprawdź [cennik](https://vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing).
* **Tekst ataku nie jest objęty.** Polecenie Vercel wymaga nazwy jednego parametru, a atak może użyć dowolnego.

Gdy atakuje wiele adresów naraz, to polecenie sprawdza każdego gościa przez godzinę. Działa od razu i może zatrzymać aplikacje mobilne oraz inne programy korzystające z Twojego API:

```bash
vercel firewall attack-mode enable --duration 1h
```

```bash
vercel firewall attack-mode disable
```

Żeby usunąć nasze reguły, uruchom `vercel firewall rules remove` z każdą z trzech nazw, a potem opublikuj zmiany.

## Netlify

Uruchom w folderze projektu:

```bash
mkdir -p netlify/edge-functions && cd netlify/edge-functions
```

```bash
curl -fsSLO https://raw.githubusercontent.com/SableWarden/sablewarden/main/hosting/netlify/sablewarden-tools.js
```

```bash
curl -fsSLO https://raw.githubusercontent.com/SableWarden/sablewarden/main/hosting/netlify/sablewarden-requests.js
```

Przeczytaj oba pliki, zrób commit i wdróż stronę jak zwykle. Żeby usunąć ochronę, skasuj je.

| Plik | Co robi | Kiedy działa |
|---|---|---|
| `sablewarden-tools.js` | Odrzuca programy, które przedstawiają się jako narzędzie ataku | Tylko dla takich programów |
| `sablewarden-requests.js` | Odrzuca SQL injection, `../../`, `<script` i podobny tekst w adresie. Zatrzymuje adres po 600 żądaniach na minutę | Dla każdej strony i wywołania API, ale nie dla obrazków, stylów i skryptów |

* **Netlify nie ma tu sprawdzenia dla ludzi,** więc tacy goście dostają zwykłą odmowę. Jeśli na stronie jest wyszukiwarka, w którą ludzie wpisują kod, usuń pasujące słowa z `texts`.
* **Zużycie.** Drugi plik działa często i liczy się to do Twojego planu. W pierwszych dniach obserwuj zużycie. Jeśli jest za duże, zmień `path` na `/api/*`.
* **Limity.** Darmowy plan pozwala na dwa takie limity w kodzie projektu. Tu używamy jednego.
* **Gdy plik zawiedzie,** gość zostanie przepuszczony, a strona działa dalej.

Sprawdź po wdrożeniu. Pierwsze polecenie ma pokazać 403, drugie 200:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -A sqlmap https://example.com/
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://example.com/
```

## Render, Railway, Fly.io i inne kontenery

Tutaj SableWarden może działać jako usługa publiczna, a Twoja aplikacja prywatnie za nim.

1. Uruchom aplikację jako **usługę prywatną**, bez publicznego adresu.
2. Uruchom SableWarden z pliku [Dockerfile](../../Dockerfile) jako **usługę publiczną** na porcie 8080 i ustaw `SABLEWARDEN_UPSTREAM` na prywatny adres aplikacji.
3. Dodaj trwały dysk w `/data`. Inaczej log i klucz znikną przy każdym wdrożeniu.
4. **Nie udostępniaj portu 9090.** To panel.
5. **Nie włączaj blokowania** i sprawdź adresy. Wejdź na swoją stronę pod adres `/.env` z telefonu bez Wi-Fi i obejrzyj incydent. Musi pokazywać adres telefonu.

Jeśli pokazuje adres hostingu, SableWarden nie zna jego proxy. Dodaj to proxy do `SABLEWARDEN_TRUSTED_PROXIES`, używając zakresów z dokumentacji hostingu, i sprawdź ponownie. **Włącz blokowanie dopiero wtedy, gdy adres telefonu się zgadza.** Inaczej jedna blokada mogłaby zamknąć stronę dla wszystkich.

Na tych trzech hostingach jeszcze nie uruchamialiśmy SableWardena. Jeśli to zrobisz, [napisz nam](https://github.com/SableWarden/sablewarden/issues), co zadziałało.

## Ograniczenia

* Reguły na Vercel i Netlify wyłapują oczywiste próby. Nie mają przynęt, panelu ani pamięci o gościu, więc agent, który ukrywa nazwę i działa powoli, przejdzie.
* To, co zatrzymają, widać w hostingu, a nie w SableWardenie.
* Nie naprawią dziury w aplikacji. Zacznij od [Twojej strony](website.md).
