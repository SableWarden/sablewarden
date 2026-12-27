# Raporty i inne narzędzia bezpieczeństwa

[English version](../integrations.md) | [Wszystkie poradniki](README.md)

Wszystko powstaje na Twoim serwerze. SableWarden niczego z tego nigdzie nie wysyła.

## Raport dla CERT, hostingu lub audytora

Otwórz incydent w panelu i naciśnij **Pobierz raport** albo:

```bash
sablewarden report -client 203.0.113.7 -language pl > incydent.md
```

Raport zawiera podsumowanie, wszystkie adresy ataku, przebieg zdarzeń, techniki MITRE ATT&CK, sumy kontrolne logów i listę rzeczy do uzupełnienia. Mówi też, czego nie może wiedzieć, przede wszystkim czy atakujący dostał się do środka.

Zawiera adresy IP, więc wysyłaj go tylko osobom, które go potrzebują. W Polsce użyj strony [incydent.cert.pl](https://incydent.cert.pl).

## Pliki dla innych narzędzi

```bash
sablewarden export -format stix > sablewarden.json
```

| Format | Dla kogo | Zawiera |
|---|---|---|
| `stix` | Platformy wymiany danych czytające STIX 2.1, na przykład MISP lub OpenCTI | Tylko potwierdzonych atakujących |
| `csv` | Arkusz lub skrypt | Tylko potwierdzonych atakujących |
| `ecs` | SIEM, jeden obiekt JSON w wierszu, Elastic Common Schema | Wszystkie zdarzenia |

`-since 24h` ogranicza czas.

**Potwierdzony** to adres, który użył podłożonych danych, dostał dane użyte później gdzie indziej albo przedstawił się jako narzędzie ataku AI i zebrał co najmniej 80 punktów. Pomijamy adresy prywatne i osoby, które mogły otworzyć spreparowany link. W STIX adres jest ważny 7 dni, bo jego następny właściciel jest niewinny, a plik ma oznaczenie TLP:AMBER.

Sprawdź listę, zanim na jej podstawie coś zablokujesz. Adres może należeć do całego biura lub sieci komórkowej.

## Zdarzenia na żywo w SIEM

Ustaw `"ecs_log": true` albo `SABLEWARDEN_ECS_LOG=true`. Nowe zdarzenia trafią też do `events.ecs.jsonl` w folderze danych. Wskaż ten plik swojemu programowi do zbierania logów. Po 10 MB zaczyna się nowy plik.

## Czego nie sprawdziliśmy

Plik STIX przechodzi oficjalny walidator OASIS bez błędów. Nie importowaliśmy go do MISP ani OpenCTI i nie podłączaliśmy logu ECS do prawdziwego SIEM. Daj znać, jeśli coś nie pasuje.
