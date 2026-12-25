/**
 * Fetch an authority-state statement from an HTTP(S) endpoint.
 *
 * This is transport only. The returned text is parsed and signature-checked by
 * the normal snapshot loader; a successful HTTP response is not evidence.
 */

export const DEFAULT_LOOKUP_TIMEOUT_MS = 5_000;
export const DEFAULT_LOOKUP_MAX_BYTES = 1_048_576;

export class AuthorityStateLookupError extends Error {}

export class InvalidAuthorityStateUrl extends Error {}

export interface LookupOptions {
  timeoutMs?: number;
  maxBytes?: number;
}

function checkedUrl(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new InvalidAuthorityStateUrl("authority-state URL is not valid");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new InvalidAuthorityStateUrl(
      `authority-state URL must use http or https, not ${JSON.stringify(url.protocol)}`,
    );
  }
  if (url.username !== "" || url.password !== "") {
    throw new InvalidAuthorityStateUrl("authority-state URL must not carry userinfo credentials");
  }
  return url;
}

export async function fetchAuthorityStateText(
  value: string,
  options: LookupOptions = {},
): Promise<string> {
  const url = checkedUrl(value);
  const timeoutMs = options.timeoutMs ?? DEFAULT_LOOKUP_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_LOOKUP_MAX_BYTES;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new InvalidAuthorityStateUrl("authority-state timeout must be greater than zero");
  }
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new InvalidAuthorityStateUrl("authority-state size limit must be greater than zero");
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let response: Response;
    try {
      response = await fetch(url, {
        method: "GET",
        headers: { accept: "application/json", "user-agent": "nti-verify-authority-state/1" },
        redirect: "follow",
        signal: controller.signal,
      });
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new AuthorityStateLookupError("authority-state endpoint timed out");
      }
      throw new AuthorityStateLookupError(`authority-state endpoint is unreachable: ${String(error)}`);
    }
    if (!response.ok) {
      throw new AuthorityStateLookupError(`authority-state endpoint returned HTTP ${response.status}`);
    }
    const finalUrl = checkedUrl(response.url);
    if (finalUrl.protocol !== url.protocol && finalUrl.protocol !== "http:" && finalUrl.protocol !== "https:") {
      throw new AuthorityStateLookupError("authority-state endpoint redirected to an unsupported scheme");
    }
    const declared = response.headers.get("content-length");
    if (declared !== null) {
      const length = Number(declared);
      if (!Number.isInteger(length) || length < 0) {
        throw new AuthorityStateLookupError(
          `authority-state endpoint sent an invalid Content-Length ${JSON.stringify(declared)}`,
        );
      }
      if (length > maxBytes) {
        throw new AuthorityStateLookupError(
          `authority-state endpoint declared ${length} bytes, limit is ${maxBytes}`,
        );
      }
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > maxBytes) {
      throw new AuthorityStateLookupError(
        `authority-state response is larger than the ${maxBytes}-byte limit`,
      );
    }
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (error) {
      throw new AuthorityStateLookupError(`authority-state response is not UTF-8: ${String(error)}`);
    }
  } finally {
    clearTimeout(timer);
  }
}
