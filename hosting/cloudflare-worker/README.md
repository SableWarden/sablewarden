# SableWarden for Cloudflare Workers

How to set it up: [English](../../docs/cloudflare-workers.md) | [Polski](../../docs/pl/cloudflare-workers.md)

For developers: the lists of tools, attacks and decoys in `src/data.js`, and `test/examples.json`, are made from the Go code. Change them there, then run `go test ./internal/worker -update` in the main folder. `npm test` checks that the Worker decides the same as the program, and runs it in the engine that Cloudflare uses.

Dla programistów: listy narzędzi, ataków i przynęt w `src/data.js` oraz `test/examples.json` powstają z kodu Go. Zmieniaj je tam, a potem uruchom `go test ./internal/worker -update` w głównym folderze. `npm test` sprawdza, czy Worker decyduje tak samo jak program, i uruchamia go w silniku, którego używa Cloudflare.
