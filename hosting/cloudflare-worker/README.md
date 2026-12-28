# SableWarden for Cloudflare Workers

How to set it up: [the guide](../../docs/cloudflare-workers.md)

For developers: the lists of tools, attacks and decoys in `src/data.js`, and `test/examples.json`, are made from the Go code. Change them there, then run `go test ./internal/worker -update` in the main folder. `npm test` checks that the Worker decides the same as the program, and runs it in the engine that Cloudflare uses.
