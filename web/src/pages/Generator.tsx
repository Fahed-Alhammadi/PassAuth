import { useNavigate } from "react-router";
import { GeneratorOptions } from "../components/GeneratorOptions";
import { GeneratorModeSwitch, GeneratorResult, useGenerator } from "../components/GeneratorPanel";
import { copySecret, Icon } from "../components/ui";
import { openDraft } from "../lib/drafts";
import { clientName } from "../lib/platform";
import { filterPath } from "../lib/routes";

export function GeneratorPage() {
  const gen = useGenerator();
  const nav = useNavigate();
  const { mode, value } = gen;

  /** The new login's form with this password in it: nothing is saved before the user saves the form. */
  const saveAsLogin = () => {
    openDraft("new-login", (item) => ({ ...item, login: item.login && { ...item.login, password: value } }));
    nav(`${filterPath("all")}/new-login`);
  };

  return (
    <div className="page">
      <div className="page-inner">
        <header className="page-head">
          <h1>Generator</h1>
          <p>Create a strong password or an easy-to-type passphrase. Everything is generated in {clientName()}.</p>
        </header>

        <GeneratorModeSwitch gen={gen} />

        <section className="card" aria-label={`Generated ${mode}`}>
          <GeneratorResult gen={gen} />
          <div className="card-actions">
            <button type="button" className="btn btn-accent" disabled={!value} onClick={() => copySecret(value, mode === "password" ? "Password copied" : "Passphrase copied")}>
              <Icon name="copy" /> Copy {mode}
            </button>
            <button type="button" className="btn" onClick={gen.regenerate}>
              <Icon name="dice" /> Regenerate
            </button>
            <button type="button" className="btn btn-text" disabled={!value} onClick={saveAsLogin}>
              <Icon name="plus" /> Save as new login
            </button>
          </div>
        </section>

        <section className="card" aria-labelledby="gen-opts">
          <h2 id="gen-opts">{mode === "password" ? "Password options" : "Passphrase options"}</h2>
          <GeneratorOptions value={gen.settings} onChange={gen.setSettings} />
        </section>
      </div>
    </div>
  );
}
