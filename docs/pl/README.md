# Bezpieczeństwo dla founderów

[English version](../README.md) | [O SableWardenie](../../README.pl.md)

Masz już coś w internecie. Tu znajdziesz krótką drogę do zabezpieczenia tego, napisaną dla osób, które nie są ekspertami od bezpieczeństwa. Wszystko jest za darmo i przydaje się także bez SableWardena.

## Od czego zacząć

| Chcesz | Przeczytaj | Czas |
|---|---|---|
| Zrobić dziś to, co najważniejsze | [Dziesięć kroków na dziś](start.md) | około godziny pracy |
| Zabezpieczyć stronę lub aplikację | [Twoja strona](website.md) | 10 minut |
| Zabezpieczyć kod, klucze, konta i narzędzia AI | [Twój projekt](project.md) | 10 minut |
| Dać asystentowi AI sprawdzić i naprawić aplikację | [Skille dla asystentów kodowania](https://github.com/SableWarden/skills/blob/main/README.pl.md) | 5 minut |
| Zatrzymać część ataku już w Cloudflare | [Cloudflare](cloudflare.md) | 5 minut |
| Ochronić aplikację na Cloudflare Workers | [SableWarden na Workers](cloudflare-workers.md) | 15 minut |
| Ochronić aplikację na Vercel, Netlify lub innym hostingu | [Inne hostingi](hosting.md) | 5 minut |
| Sprawdzić kod, klucze, paczki i serwer | [Polecane narzędzia](tools.md) | 5 minut |
| Zatrzymać konta zakładane na jednorazową pocztę | [Śmieciowe konta](junk-accounts.md) | 5 minut |
| Wiedzieć, co robić, gdy coś się stanie | [Gdy ktoś Cię atakuje](incident.md) | 5 minut |
| Zrozumieć agentów ataku AI | [ARTEX: co robi i jak się bronimy](artex.md) | 15 minut |
| Poznać innych agentów ataku AI | [Dziesięciu kolejnych agentów i nasza obrona](agents.md) | 10 minut |
| Wysłać raport lub podłączyć inne narzędzia | [Raporty i integracje](integrations.md) | 5 minut |
| Zdecydować, czy zaufać SableWardenowi | [Model zagrożeń](threat-model.md) i [co zmierzyliśmy](benchmark.md) | 10 minut |
| Sprawdzić SableWarden na prawdziwym agencie AI | [Laboratorium](agent-lab.md) | 10 minut |
| Zobaczyć, dokąd zmierza projekt | [Kierunek](direction.md) | 5 minut |
| Sprawdzić, skąd mamy fakty | [Źródła](sources.md) | |

## Dlaczego teraz

Agenci AI nie znają nowych sztuczek. Próbują starych, ale się nie męczą. Microsoft pisze o ARTEX, najbardziej znanym z nich:

> ARTEX does not introduce new attack techniques; it uses common, pre-existing penetration testing tools and techniques.

Po polsku: ARTEX nie wprowadza nowych technik ataku, używa znanych od dawna narzędzi i technik testów penetracyjnych. [Microsoft, 25 listopada 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)

To dobra wiadomość. Podstawy nadal działają, a większość z nich nic nie kosztuje. Zmieniło się to, że „nikt nie znajdzie mojego małego projektu” przestało być planem.

## Podaj dalej

Wyślij ten tekst komuś, kto właśnie coś uruchomił:

> Zanim zdobędziesz pierwszych użytkowników, poświęć na to godzinę: dziesięć kroków, które zatrzymują najczęstsze ataki, prostym językiem i za darmo. https://github.com/SableWarden/sablewarden/blob/main/docs/pl/start.md

Do README projektu, który używa SableWardena:

```markdown
Pilnuje nas [SableWarden](https://github.com/SableWarden/sablewarden), otwarta ochrona przed agentami ataku AI.
```

**Nie umieszczaj tego na samej chronionej stronie.** Przynęty działają najlepiej, gdy gość się ich nie spodziewa.

Widzisz błąd albo coś jest niezrozumiałe? Zgłoś issue. Pytanie początkującego jest tak samo cenne jak poprawka eksperta.
