# SableWarden

[English version](README.md)

SableWarden to mały reverse proxy, który wykrywa agentów ataku AI, takich jak ARTEX, oraz zwykłe skanery na stronie, którą sam hostujesz. Podkłada fałszywe sekrety, zauważa ich użycie i informuje Cię prostym językiem.

**Wersja 0.1 tylko obserwuje. Nikogo nie blokuje.** Nie zastępuje aktualizacji, MFA, WAF ani rotacji sekretów.

## Wypróbuj

Potrzebujesz Go 1.24 lub nowszego. Demo uruchamia własną stronę testową i nie wymaga konfiguracji.

```bash
go run ./cmd/sablewarden demo
```

## Ochrona strony

```bash
go build -o bin/sablewarden ./cmd/sablewarden
```

```bash
./bin/sablewarden run -upstream http://127.0.0.1:3000 -listen :8080
```

```bash
./bin/sablewarden report
```

Skieruj odwiedzających na port 8080 i upewnij się, że sama aplikacja nie jest dostępna z zewnątrz. Dla Dockera zobacz `compose.example.yaml`.

**Jeśli przed SableWardenem stoi Caddy, nginx, Traefik lub Cloudflare**, wpisz jego adres w `trusted_proxies`. Bez tego wszyscy odwiedzający wyglądają jak jeden adres. Wpisuj tylko proxy, które kontrolujesz, bo zaufane proxy decyduje, jaki adres widzi SableWarden.

## Jak ocenia

| Sygnał | Punkty |
|---|---|
| Użycie podłożonych danych logowania w dowolnym miejscu strony | 100 |
| User agent znanego narzędzia ataku AI | 50 |
| Otwarcie przynęty | 40, potem 5 za każdą kolejną, najwyżej 55 |
| User agent skanera | 20 |
| 20 nieistniejących lub zabronionych stron w minutę | 15 |
| 40 różnych stron w minutę | 10 |
| 300 żądań w minutę | 10 |

50 punktów to poziom średni, 80 wysoki. Bez użycia podłożonych danych lub user agenta narzędzia ataku wynik zatrzymuje się na 79, więc zwykły skaner nigdy nie osiąga poziomu wysokiego. Sygnały wygasają po godzinie.

Każde fałszywe hasło zawiera zaszyfrowany adres, który je dostał. Gdy wróci z innego adresu, SableWarden połączy oba.

## Przynęty

`/.env`, `/.env.production`, `/.env.backup` i `/.git/config` w każdym katalogu, `/backup.sql`, `/wp-config.php.bak` oraz fałszywy panel pod `/internal/legacy-admin`. Na te ścieżki odpowiada SableWarden i nie trafiają one do aplikacji. Te, których naprawdę używasz, wyłącz w `disabled_decoys`, a `panel_path` zmień na własną: atakujący też mogą czytać to repozytorium.

## Alerty

Ustaw zmienne środowiskowe, a potem uruchom `sablewarden test-alert`.

| Zmienna | Znaczenie |
|---|---|
| `SABLEWARDEN_DISCORD_WEBHOOK` | adres webhooka Discord |
| `SABLEWARDEN_TELEGRAM_TOKEN`, `SABLEWARDEN_TELEGRAM_CHAT` | token bota i id czatu Telegram |
| `SABLEWARDEN_WEBHOOK` | dowolny adres przyjmujący JSON |
| `SABLEWARDEN_ALERT_LEVEL` | `low`, `medium` lub `high` (domyślnie) |
| `SABLEWARDEN_ALERT_LANGUAGE` | `en` (domyślnie) lub `pl` |

Jeden alert na odwiedzającego i poziom na godzinę, łącznie najwyżej 20 na godzinę. Wszystko i tak trafia do logu. Pozostałe ustawienia pokazuje `config.example.json`, można je też podać jako `SABLEWARDEN_LISTEN`, `SABLEWARDEN_UPSTREAM`, `SABLEWARDEN_DATA_DIR`, `SABLEWARDEN_TRUSTED_PROXIES` i `SABLEWARDEN_IGNORE`.

## Prywatność

Wszystko zostaje na Twoim serwerze, poza alertami, które sam włączysz. Log zawiera tylko podejrzane żądania: adres, ścieżkę, metodę i user agenta, nigdy treść ani parametry zapytania. Ogranicza go rozmiar (około 50 MB), a nie wiek wpisów. Adresy IP to dane osobowe według RODO, więc uwzględnij to w polityce prywatności.

## Znane ograniczenia

* Testy obejmują tylko symulowanych odwiedzających, nie prawdziwy atak ARTEX.
* Agent, który nie otworzy przynęty i działa powoli, nie zostanie zauważony.
* Wiele osób za jednym adresem (biuro, sieć komórkowa) ma wspólny wynik.
* Podłożone dane są szukane tylko w pierwszych 64 KB treści i nie w treści skompresowanej.
* SableWarden to kolejny element między odwiedzającymi a stroną, który może zawieść. Zacznij od strony testowej.
* Nie było jeszcze zewnętrznego audytu bezpieczeństwa.

## Zasady

Używaj tylko przed systemami, które należą do Ciebie lub które masz prawo chronić. SableWarden nigdy nie atakuje zwrotnie i nie dotyka komputera odwiedzającego.

Licencja Apache 2.0.
