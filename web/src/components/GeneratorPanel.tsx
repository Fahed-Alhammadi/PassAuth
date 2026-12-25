/** The generator with its remembered options: shared by the Generator page and the item form's dice. */
import { useCallback, useEffect, useState } from "react";
import { errorMessage } from "../lib/api";
import { generatorRequest, passphraseBits, type GeneratorMode, type GeneratorSettings } from "../lib/generator";
import { WEAK_BITS } from "../lib/health";
import { getGeneratorSettings, setGeneratorSettings } from "../lib/prefs";
import { estimateBits, generatePassphrase, generatePassword } from "../lib/vault";
import { GeneratorOptions } from "./GeneratorOptions";
import { ErrorText, Icon, Modal, SheetActions } from "./ui";
import "../styles/tools.css";

export function useGenerator() {
  const [settings, set] = useState(getGeneratorSettings);
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);

  const regenerate = useCallback(() => {
    const req = generatorRequest(settings);
    try {
      setValue(req.mode === "password" ? generatePassword(req.options) : generatePassphrase(req.options));
      setError(null);
    } catch (e) {
      setValue("");
      setError(`Could not generate a ${req.mode}: ${errorMessage(e)}`);
    }
  }, [settings]);
  useEffect(regenerate, [regenerate]);

  const setSettings = (next: GeneratorSettings) => {
    set(next);
    setGeneratorSettings(next);
  };
  return { settings, setSettings, mode: settings.mode, value, error, regenerate };
}
type Generator = ReturnType<typeof useGenerator>;

function strength(bits: number): { label: string; color: string; pct: number } {
  if (bits < WEAK_BITS) return { label: "Weak", color: "var(--danger)", pct: 25 };
  if (bits < 60) return { label: "Fair", color: "var(--accent)", pct: 50 };
  if (bits < 80) return { label: "Good", color: "var(--patina)", pct: 75 };
  return { label: "Strong", color: "var(--patina)", pct: 100 };
}

/** Colour digits and symbols so similar-looking characters are easier to tell apart. */
function Highlighted({ value }: { value: string }) {
  return (
    <>
      {Array.from(value).map((ch, i) =>
        /[0-9]/.test(ch) ? (
          <span key={i} className="d">
            {ch}
          </span>
        ) : /[^A-Za-z0-9\s]/.test(ch) ? (
          <span key={i} className="s">
            {ch}
          </span>
        ) : (
          ch
        ),
      )}
    </>
  );
}

export function GeneratorModeSwitch({ gen }: { gen: Generator }) {
  const button = (mode: GeneratorMode, label: string) => (
    <button type="button" aria-pressed={gen.mode === mode} onClick={() => gen.setSettings({ ...gen.settings, mode })}>
      {label}
    </button>
  );
  return (
    <div className="segmented" role="group" aria-label="What to generate">
      {button("password", "Password")}
      {button("passphrase", "Passphrase")}
    </div>
  );
}

export function GeneratorResult({ gen }: { gen: Generator }) {
  const { mode, value } = gen;
  const bits = !value ? 0 : mode === "password" ? estimateBits(value) : passphraseBits(gen.settings.passphrase.words);
  const s = strength(bits);
  return (
    <>
      <output className="gen-output" aria-live="polite" aria-label={`Generated ${mode}`}>
        {/* One box: the letters, digits and symbols wrap together, not each group for itself. */}
        <span className="grow">
          <Highlighted value={value} />
        </span>
      </output>
      <div className="stack-s">
        <div className="meter" aria-hidden="true">
          <i style={{ width: `${value ? s.pct : 0}%`, background: s.color }} />
        </div>
        <span className="small muted">
          Strength: {s.label}, about {Math.round(bits)} bits of entropy
        </span>
      </div>
      <ErrorText error={gen.error} />
    </>
  );
}

/** The item form's dice: choose the options, see the password, then use it. Closing keeps the form's password. */
export function GeneratorSheet({ onUse, onClose }: { onUse: (password: string) => void; onClose: () => void }) {
  const gen = useGenerator();
  return (
    <Modal title="Generate a password" subtitle="Your options are remembered on this device" icon="dice" onClose={onClose}>
      <GeneratorModeSwitch gen={gen} />
      <GeneratorResult gen={gen} />
      <GeneratorOptions value={gen.settings} onChange={gen.setSettings} />
      <SheetActions
        quiet={
          <>
            <button type="button" className="btn btn-text" onClick={gen.regenerate}>
              <Icon name="sync" size={16} /> Regenerate
            </button>
            <button type="button" className="btn btn-text" onClick={onClose}>
              Cancel
            </button>
          </>
        }
      >
        <button type="button" className="btn btn-primary btn-block" disabled={!gen.value} onClick={() => onUse(gen.value)} data-autofocus="">
          Use this {gen.mode}
        </button>
      </SheetActions>
    </Modal>
  );
}
