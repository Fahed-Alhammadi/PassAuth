import { afterEach, expect, it } from "vitest";
import { addPendingKey, pendingKeyKey, pendingKeys } from "./pending-key";
import { forgetSecrets, registerDesktop, type DesktopHooks } from "./platform";

afterEach(() => registerDesktop(null as never));

it("desktop: a key left in the keychain by an earlier start is kept when a new one is added", async () => {
  const keychain = new Map<string, string>();
  const secrets = {
    get: async (k: string) => keychain.get(k) ?? null,
    set: async (k: string, v: string) => void keychain.set(k, v),
    delete: async (k: string) => void keychain.delete(k),
  };
  registerDesktop({ secrets } as unknown as DesktopHooks);
  await addPendingKey("ada@example.com", "PA1-FIRST", "w1");
  // The app starts again, and nobody is signed in: nothing of this address was read from the keychain.
  forgetSecrets();
  expect(pendingKeys("ada@example.com")).toEqual([]);
  await addPendingKey("ada@example.com", "PA1-SECOND", "w2");
  expect(pendingKeys("ada@example.com").map((p) => p.key)).toEqual(["PA1-SECOND", "PA1-FIRST"]);
  expect(JSON.parse(keychain.get(pendingKeyKey("ada@example.com"))!)).toHaveLength(2);
});
