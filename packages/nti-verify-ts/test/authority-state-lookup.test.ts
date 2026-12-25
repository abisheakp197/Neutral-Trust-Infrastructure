import assert from "node:assert/strict";
import test from "node:test";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import {
  AuthorityStateLookupError,
  InvalidAuthorityStateUrl,
  fetchAuthorityStateText,
} from "../src/authority-state-lookup.ts";

async function withServer(
  body: string,
  status: number,
  run: (url: string) => Promise<void>,
): Promise<void> {
  const server: Server = createServer((_request, response) => {
    response.writeHead(status, { "content-type": "application/json" });
    response.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;
  try {
    await run(`http://127.0.0.1:${address.port}/authority-state.json`);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
}

test("fetches an authority-state document from HTTP", async () => {
  const body = JSON.stringify({ schema: "nti.authority-state/1" });
  await withServer(body, 200, async (url) => {
    assert.equal(await fetchAuthorityStateText(url), body);
  });
});

test("rejects a non-HTTP URL", async () => {
  await assert.rejects(
    fetchAuthorityStateText("file:///etc/passwd"),
    (error: unknown) => error instanceof InvalidAuthorityStateUrl,
  );
});

test("rejects userinfo in a URL", async () => {
  await assert.rejects(
    fetchAuthorityStateText("https://user:secret@example.test/state.json"),
    (error: unknown) => error instanceof InvalidAuthorityStateUrl,
  );
});

test("rejects an oversized response", async () => {
  await withServer('{"schema":"nti.authority-state/1"}', 200, async (url) => {
    await assert.rejects(
      fetchAuthorityStateText(url, { maxBytes: 4 }),
      (error: unknown) =>
        error instanceof AuthorityStateLookupError && /limit|larger/.test(error.message),
    );
  });
});

test("rejects an HTTP error response", async () => {
  await withServer("{}", 503, async (url) => {
    await assert.rejects(
      fetchAuthorityStateText(url),
      (error: unknown) =>
        error instanceof AuthorityStateLookupError && /HTTP 503/.test(error.message),
    );
  });
});
