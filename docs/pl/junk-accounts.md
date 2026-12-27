# Śmieciowe konta

[English version](../junk-accounts.md) | [Wszystkie poradniki](README.md)

Każdy może dostać skrzynkę na dziesięć minut i założyć na nią setki kont. Tutaj jest gotowa lista **ponad 12 000 domen** takich usług i trzy sposoby jej użycia. Wszystkie są darmowe, a żaden adres nie opuszcza Twojego serwera.

## Z SableWardenem

Dodaj to do pliku konfiguracji albo ustaw `SABLEWARDEN_JUNK_MAIL=refuse`:

```json
"junk_mail": { "mode": "refuse", "paths": [], "allow": [], "file": "" }
```

| Ustawienie | Co robi |
|---|---|
| `mode` | Domyślnie `off`. `refuse` odpowiada statusem 422 i krótkim wyjaśnieniem. `mark` przepuszcza formularz i dodaje nagłówek `X-SableWarden-Junk-Mail` z domeną, a decyduje Twoja aplikacja. |
| `paths` | Dokładne adresy, na które trafiają Twoje formularze. Gdy lista jest pusta, rozpoznajemy nazwy takie jak `/register`, `/sign-up` czy `/api/users`. |
| `allow` | Domeny, które Ci nie przeszkadzają |
| `file` | Plik z dodatkowymi domenami, po jednej w linii |

Potem przetestuj swój formularz. Po statusie 422 strona może pokazać własny komunikat.

## We własnym kodzie

Pobierz [listę](https://raw.githubusercontent.com/SableWarden/sablewarden/main/internal/junkmail/domains.txt) jako `domains.txt` i sprawdzaj adres na serwerze, nie tylko w przeglądarce.

**JavaScript, Node.js**

```js
import { readFileSync } from "node:fs";
const junk = new Set(readFileSync("domains.txt", "utf8").trim().split("\n"));

export function isJunkMail(address) {
  const parts = address.trim().toLowerCase().replace(/\.+$/, "").split("@").pop().split(".");
  return parts.some((_, i) => junk.has(parts.slice(i).join(".")));
}
```

**Python**

```python
junk = set(open("domains.txt", encoding="utf-8").read().split())

def is_junk_mail(address):
    parts = address.strip().lower().rstrip(".").split("@")[-1].split(".")
    return any(".".join(parts[i:]) in junk for i in range(len(parts)))
```

**PHP**

```php
function is_junk_mail(string $address): bool {
    static $junk;
    $junk ??= array_flip(file(__DIR__ . '/domains.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
    $at = strrpos($address, '@');
    $domain = rtrim(strtolower(trim(substr($address, $at === false ? 0 : $at + 1))), '.');
    for (; $domain !== ''; $domain = substr(strstr($domain, '.') ?: '.', 1)) {
        if (isset($junk[$domain])) return true;
    }
    return false;
}
```

## Konta, które już masz

Zapisz adresy do pliku, po jednym w linii. Sprawdzenie działa na Twoim komputerze.

```bash
sablewarden mail < addresses.txt
```

Nie usuwaj kont tylko z tego powodu. Najpierw zobacz, co robią.

## Czego lista nie potrafi

* Nowe usługi pojawiają się codziennie, a domenę może kupić każdy. Lista zatrzymuje leniwych.
* Niektórzy używają takiej skrzynki dla prywatności. Napisz im, dlaczego jej nie przyjmujesz.
* Testujemy, że nie ma na niej Gmaila, Outlooka, Protona, iCloud, dużych polskich dostawców ani usług ukrywających adres, na przykład od Apple. Jeśli dobra domena zostanie odrzucona, dodaj ją do `allow` i [zgłoś autorom](https://github.com/disposable-email-domains/disposable-email-domains/issues).

Dlatego zrób też to:

1. **Potwierdzaj adres**, zanim konto zrobi coś, co kosztuje Cię pieniądze.
2. **Ogranicz liczbę nowych kont** na adres i na dzień.
3. **Dodaj sprawdzenie, czy to program**, na przykład [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/), i weryfikuj jego odpowiedź na serwerze.
4. **Darmowe środki dawaj później**, po pierwszym prawdziwym użyciu.

## Skąd jest lista

[disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains), w domenie publicznej (CC0 1.0). Korzysta z niej też PyPI, największy zbiór pakietów Pythona. Nasza kopia jest z 26 grudnia 2026. Nowszą pobiera `scripts/update-junkmail.sh`.
