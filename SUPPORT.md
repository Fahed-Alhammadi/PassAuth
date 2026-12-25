# Getting help

PassAuth is made by one person. A question with the right details gets a good answer much sooner.

## Look here first

| What you see | Try this |
| --- | --- |
| The apps can't connect to your server | The address must start with `https://`, and the certificate must be one your device trusts. Most reverse proxies get one for you ([how](docs/SELF_HOSTING.md#https)) |
| The container stops right after the start | Read `docker compose logs passauth`. Usual reasons: a setting and its `_FILE` form are both set, a secret file is missing or empty, or an older version was started on a newer database |
| The admin page is off | `PASSAUTH_ADMIN_PASSWORD` is still the example, or shorter than 12 characters. Change it in `.env`, then run `docker compose up -d` |
| "The admin page can only be opened from the networks set in …" | Your address isn't in `PASSAUTH_ADMIN_ALLOWED_NETWORKS`. Behind a proxy, also set `IP_HEADER` ([how](docs/SELF_HOSTING.md#https)) |
| Larger attachments fail to upload | nginx accepts only 1 MB by default. Raise `client_max_body_size` ([more](docs/SELF_HOSTING.md#https)) |
| "The upload was too slow" | Your connection is below about 260 kbit/s. Try a faster one, or a smaller file ([why](docs/SELF_HOSTING.md#https)) |
| "Your PassAuth server is busy saving a large change" | Somebody saves something very large. Wait a moment and try again. You stay signed in |
| You can't add a security key | `DOMAIN` in `.env` must be exactly the address in your browser ([more](docs/SELF_HOSTING.md#configuration-reference)) |
| An app says your server is too old | Update the server first: `docker compose pull && docker compose up -d` |
| "Your server's copy of this vault doesn't match its record of changes" | Did somebody restore the server from a backup? Then choose **Use the server's copy**, once for each device. If not, ask the person who runs the server before you accept ([more](docs/SELF_HOSTING.md#back-up)) |
| Nothing is offered in a login field | Is PassAuth unlocked, and does the login have this website's address? On a phone or a Mac, AutoFill has to be turned on ([how](docs/guides/apps.md)) |
| Windows warns before installing | The installer isn't code-signed. If it came from this project's releases, choose **More info**, then **Run anyway** |
| Someone's address shows "listed by your server as" another one | They may have changed their email address. Update the app: it then says "now uses" if they signed the change themselves. If it doesn't, ask them |
| You forgot your master password | Nobody can recover it, also not the server's admin. The account can only be deleted and created again |
| You lost your two-step device | Use a recovery code or your second method. Without either, ask your server's admin to reset two-step login for your account |

The [documentation](docs/README.md) and the [support page](https://fahed-alhammadi.github.io/PassAuth/support.html) have the rest.

## Ask

- **A question or a problem:** [open an issue](https://github.com/Fahed-Alhammadi/PassAuth/issues/new/choose). Look through the
  [existing ones](https://github.com/Fahed-Alhammadi/PassAuth/issues?q=is%3Aissue) first, also the closed ones.
- **A security problem:** [report it privately](https://github.com/Fahed-Alhammadi/PassAuth/security/advisories/new).

Issues are public. Please leave out passwords, codes, Secret Keys, vault exports, your server's address and other personal data.

Only the latest version of each part is supported. If yours is older, update first: the problem may be gone.
