/**
 * Tests only: the server's side of replacing a vault key in parts (`crates/server/src/vault/rekey.rs`) for the fake
 * servers of the vault tests. It keeps the stage; what a commit does to the vault is the fake server's own one-request
 * replacement, called with the staged items.
 */
import * as core from "../wasm/passauth_core";
import { ApiError } from "./api";
import { itemDigest, stageCheck, type PartItem } from "./rekey";

const err = (status: number, code: string) => new ApiError(status, code, code, undefined, undefined, { error: code });
const sha = (s: string) => core.manifestDataHash(s);

export interface RekeyVault {
  epoch: number;
  items: { id: string; revision: number }[];
  /** `/rotate`, or `/members/{remove}/remove`, with this body. */
  replace(body: Record<string, unknown>, remove?: string): Promise<{ key_epoch: number }>;
}

export class FakeRekeys {
  stages = new Map<string, { vault: string; epoch: number; items: Map<string, PartItem>; done: boolean }>();
  parts: PartItem[][] = [];
  commits: Record<string, unknown>[] = [];
  cancelled = 0;
  private made = 0;

  /** The answer to a `/vaults/{id}/rekeys…` request; undefined for any other path. */
  async handle(method: string, path: string, body: Record<string, unknown>, vaultOf: (id: string) => RekeyVault): Promise<unknown> {
    const m = /^\/vaults\/([^/]+)\/rekeys(?:\/([^/]+)(?:\/(items|commit))?)?$/.exec(path);
    if (!m) return undefined;
    const [, vaultId, id, what] = m;
    const vault = vaultOf(vaultId);
    if (!id) {
      if (body.key_epoch !== vault.epoch) throw err(409, "vault_key_changed");
      this.stages.clear();
      const stage = `stage-${++this.made}`;
      this.stages.set(stage, { vault: vaultId, epoch: vault.epoch, items: new Map(), done: false });
      return { id: stage, expires_in: 3600 };
    }
    const s = this.stages.get(id);
    if (!what && method === "DELETE") {
      this.cancelled++;
      if (s && !s.done) this.stages.delete(id);
      return { ok: true };
    }
    if (s?.vault !== vaultId) throw err(409, "rekey_gone");
    if (what === "commit") {
      if (s.done) return { key_epoch: s.epoch + 1 };
      this.commits.push(body);
    } else if (s.done) throw err(409, "rekey_gone");
    if (s.epoch !== vault.epoch) throw err(409, "vault_key_changed");
    if (what === "items" && method === "PUT") {
      const items = body.items as PartItem[];
      this.parts.push(items);
      const stale: string[] = [];
      for (const i of items) {
        if (vault.items.some((x) => x.id === i.id && x.revision === i.revision)) s.items.set(i.id, i);
        else stale.push(i.id);
      }
      return { stale };
    }
    const { check, remove, ...head } = body;
    const items = vault.items.map(({ id: item, revision }) => {
      const p = s.items.get(item);
      if (p?.revision !== revision) throw err(409, "revision_conflict");
      return p;
    });
    if (
      check !==
      stageCheck(
        sha,
        items.map((p) => ({ id: p.id, revision: p.revision, digest: itemDigest(sha, p.key, p.data) })),
      )
    )
      throw err(409, "rekey_gone");
    const { key_epoch } = await vault.replace({ ...head, items }, typeof remove === "string" ? remove : undefined);
    s.done = true;
    return { key_epoch };
  }
}
