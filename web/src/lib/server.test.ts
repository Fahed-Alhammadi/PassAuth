// The desktop app's native requests: the path sent is the one after the connected server's /api, wherever "api" also
// appears in the address.

import { afterEach, expect, test } from "vitest";
import { apiPathOf, configureServer } from "./server";

const fetchStub = (() => Promise.reject(new Error("unused"))) as typeof fetch;

afterEach(() => configureServer({ base: "", fetch: globalThis.fetch.bind(globalThis) }));

test.each([
  ["https://vault.example.test", "/api/config", "/config"],
  ["https://api.example.test", "/api/config", "/config"],
  ["https://api.example.test", "/api/sync?since=abc%3D&v=2", "/sync?since=abc%3D&v=2"],
  ["https://myapi.example.test:8443", "/api/vaults/v1/items", "/vaults/v1/items"],
  ["http://localhost:8091", "/api/auth/refresh", "/auth/refresh"],
])("%s%s → %s", (base, path, expected) => {
  configureServer({ base, fetch: fetchStub });
  expect(apiPathOf(`${base}${path}`)).toBe(expected);
});

test("an address that isn't the connected server's API is refused", () => {
  configureServer({ base: "https://api.example.test", fetch: fetchStub });
  expect(() => apiPathOf("https://other.example.test/api/config")).toThrow();
  expect(() => apiPathOf("https://api.example.test:8443/api/config")).toThrow();
  expect(() => apiPathOf("https://api.example.test/config")).toThrow();
  expect(() => apiPathOf("https://api.example.test/apix/config")).toThrow();
});
