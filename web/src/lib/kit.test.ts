import { afterEach, describe, expect, it, vi } from "vitest";
import { downloadEmergencyKit, downloadFile, printEmergencyKit } from "./kit";
import { registerDesktop, type DesktopHooks } from "./platform";

const kit = { email: "ada@example.com", secretKey: "PA1-TEST", server: "https://vault.example.com" };
afterEach(() => registerDesktop(null as unknown as DesktopHooks));

describe("saving a file in the desktop app", () => {
  it.each([true, false])("answers what the save dialog answered (%s), once it did", async (saved) => {
    const saveFile = vi.fn(async () => saved);
    registerDesktop({ saveFile } as unknown as DesktopHooks);
    expect(await downloadFile("a.txt", "text")).toBe(saved);
    expect(await downloadEmergencyKit(kit)).toBe(saved);
    // The WebView can't print: the kit is saved instead.
    expect(await printEmergencyKit(kit)).toBe(saved);
    expect(saveFile).toHaveBeenCalledTimes(3);
  });

  it("a failed save is no saved file", async () => {
    registerDesktop({ saveFile: () => Promise.reject(new Error("disk")) } as unknown as DesktopHooks);
    expect(await downloadFile("a.txt", "text")).toBe(false);
  });
});
