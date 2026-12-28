# Polecane narzędzia

[English version](../tools.md) | [Wszystkie poradniki](README.md)

SableWarden pilnuje strony od frontu. Nie widzi Twojego kodu, kluczy ani serwera. Te darmowe narzędzia widzą. Nie potrzebujesz wszystkich: **zacznij od pierwszych trzech**, wystarczy jeden wieczór.

Nic nie dostajemy za polecanie i nie jesteśmy związani z żadnym z tych projektów.

| Co chcesz wiedzieć | Narzędzie | Licencja | Czy je uruchomiliśmy? |
|---|---|---|---|
| **1. Czy w kodzie lub jego historii jest klucz?** | [Betterleaks](https://github.com/betterleaks/betterleaks) | MIT | Tak. Znalazło dwa klucze w pliku, który był już skasowany. |
| **2. Czy moje paczki mają znane dziury?** | [OSV-Scanner](https://github.com/google/osv-scanner) lub `npm audit` dla JavaScriptu | Apache 2.0 | `npm audit` tak. OSV-Scanner tylko się uruchomił, bo tam, gdzie testowaliśmy, jego baza była zablokowana. |
| **3. Czy odzyskam swoje dane?** | [restic](https://github.com/restic/restic) | BSD | Tak, kopię i odtworzenie. |
| **Czy moje workflow na GitHubie są bezpieczne?** | [zizmor](https://github.com/zizmorcore/zizmor) | MIT | Tak. Znalazło wszystkie podłożone błędy i trzy drobne nasze. |
| **Czy w kodzie są typowe błędy?** | [Opengrep](https://github.com/opengrep/opengrep) | LGPL 2.1 | Tak. Znalazło SQL injection i command injection w aplikacji testowej. |
| **Jak moja strona wygląda z zewnątrz?** | [ZAP](https://github.com/zaproxy/zaproxy) | Apache 2.0 | Nie |
| **Czy mój serwer Linux jest dobrze ustawiony?** | [Lynis](https://github.com/CISOfy/lynis) | GPL 3.0 | Tak, na maszynie testowej. |
| **Które adresy atakują innych?** | [CrowdSec](https://github.com/crowdsecurity/crowdsec) | MIT | Nie |
| **Czy moja strona teraz działa?** | [Uptime Kuma](https://github.com/louislam/uptime-kuma) | MIT | Nie |
| **Gdzie trzymać hasła?** | [KeePassXC](https://github.com/keepassxreboot/keepassxc) na komputerze lub menedżer haseł, którego już używasz | GPL | Nie |

## Zanim coś zainstalujesz

**Narzędzia do bezpieczeństwa też są atakowane.** W marcu 2026 atakujący podmienili wydane wersje skanera Trivy i skanera Checkmarx dla GitHuba, a fałszywe wersje kradły klucze z maszyn, na których je uruchomiono. [Ostrzeżenie singapurskiej agencji cyberbezpieczeństwa](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-001/)

* Instaluj tylko ze strony projektu, do której prowadzi link powyżej.
* Uruchamiaj skanery tam, gdzie nie ma kluczy produkcyjnych.
* W workflow na GitHubie przypinaj każdą akcję do pełnego commita, a nie do wersji typu `v4`.
* Z nową wersją poczekaj kilka dni, chyba że naprawia dziurę.

## Pierwsze trzy

**1. Klucze.** Zainstaluj przez `brew install betterleaks` lub `pipx install betterleaks-cli` i uruchom w folderze projektu:

```bash
betterleaks git .
```

Czyta też stare commity. Część wyników to fałszywe alarmy, na przykład hasła w testach. W naszym repozytorium było tak ze wszystkimi siedmioma. Prawdziwy klucz trzeba **wymienić**, bo skasowanie go z kodu nie pomaga. Nie dodawaj `-a` bez zastanowienia: narzędzie używa wtedy znalezionych kluczy, żeby zapytać ich wystawców, czy jeszcze działają.

**2. Paczki.** Dla JavaScriptu nie trzeba nic instalować:

```bash
npm audit
```

Dla innych języków zainstaluj [OSV-Scanner](https://github.com/google/osv-scanner/releases) i uruchom:

```bash
osv-scanner scan source -r .
```

Na GitHubie możesz zamiast tego włączyć Dependabot, a sam da Ci znać.

**3. Kopia.** Trzymaj ją w innym miejscu niż serwer, a hasło do niej jeszcze gdzie indziej. Bez hasła nikt nie otworzy kopii, Ty też nie.

```bash
restic -r /sciezka/do/kopii init
```

```bash
restic -r /sciezka/do/kopii backup /sciezka/do/danych
```

Kopia liczy się dopiero wtedy, gdy raz ją odtworzysz:

```bash
restic -r /sciezka/do/kopii restore latest --target /tmp/odtworzone
```

Nie kopiuj plików działającej bazy danych. Najpierw ją wyeksportuj, na przykład przez `pg_dump`, i skopiuj eksport.

## Pozostałe

**Workflow.** Zainstaluj przez `pipx install zizmor`:

```bash
zizmor .
```

**Kod.** Pobierz Opengrep z jego [wydań](https://github.com/opengrep/opengrep/releases). Reguły są osobno i darmowe do własnego użytku. Wybierz folder swojego języka:

```bash
git clone --depth 1 https://github.com/opengrep/opengrep-rules ../opengrep-rules
```

```bash
opengrep scan -f ../opengrep-rules/javascript .
```

Znajduje typowe błędy. Nie wie, kto może zobaczyć który rekord, więc to nadal musisz [sprawdzić samodzielnie](website.md).

**Strona.** To polecenie ogląda strony, ale ich nie atakuje. Używaj go tylko na własnej stronie:

```bash
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com
```

Zwiadowca w SableWardenie robi mniejsze sprawdzenie tego samego rodzaju.

**Serwer.** Tylko czyta i radzi. Nie goń za liczbą punktów, czytaj ostrzeżenia:

```bash
sudo lynis audit system
```

## Razem z SableWardenem

* **CrowdSec i Fail2ban** czytają logi. Daj im log serwera WWW, który stoi **przed** SableWardenem. W logu aplikacji każdy gość może mieć adres SableWardena, a narzędzie zablokowałoby wtedy sam SableWarden.
* **CrowdSec przekazuje** do swojej sieci złapane adresy, czas i powód. W zamian dostajesz listę atakujących. SableWarden nikomu nic nie wysyła, dopóki sam tego nie ustawisz.
* **Skanery wyglądają jak atakujący.** Gdy testujesz własną stronę, SableWarden Cię zgłosi, a przy włączonym blokowaniu może zablokować. To dobry test obu narzędzi.
* **Formularze.** O kontach zakładanych przez programy piszemy w [Śmieciowych kontach](junk-accounts.md).

## Co pominęliśmy

* **Trivy.** Dobry skaner, który po ataku dostał bezpieczną wersję. W małym projekcie OSV-Scanner robi to samo, a jedno narzędzie mniej to jedno ryzyko mniej.
* **Gitleaks.** Jego autor przeszedł do Betterleaks, a stare narzędzie dostaje już tylko poprawki bezpieczeństwa.
* **Narzędzia ataku** takie jak sqlmap. W rękach początkującego mogą uszkodzić bazę danych.

Sprawdzone 28 grudnia 2026. Narzędzia się zmieniają, więc jeśli coś jest nieaktualne, [napisz nam](https://github.com/SableWarden/sablewarden/issues).
