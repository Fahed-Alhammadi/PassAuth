# PassAuth push relay

A Cloudflare Worker that sends **sign-in request notifications** to the PassAuth apps. A self-hosted PassAuth server
can't hold the app publisher's Apple push key or Firebase account, so when someone asks to sign in with another device, the server asks
this relay to wake the account's phones up. Approving still happens in the app (matching words and a 6-digit code).

- Address: `https://passauth-push.uaealhammadi.com` (the default in every PassAuth server; never change it).
- Stores nothing. It sees a device's push token and when to send, never an account, an email or vault data.
- The notification text is fixed: "Sign-in request. Someone wants to sign in to your PassAuth account on a new
  device. Open PassAuth to review."
- Server admins can turn push off or point to another relay on the admin page.

## API

`POST /v1/notify` with `{"platform":"apns","token":"<hex>","environment":"production"|"sandbox","kind":"auth_request"}` (iPhone)
or `{"platform":"fcm","token":"<FCM registration token>","environment":"production","kind":"auth_request"}` (Android:
Google gets a data-only message `{"kind":"auth_request"}`, the app shows the fixed text itself).

| Status | Body                       | Meaning                                                                                |
| ------ | -------------------------- | -------------------------------------------------------------------------------------- |
| 202    | `{"ok":true}`              | Sent to Apple or Google                                                                |
| 410    | `{"error":"unregistered"}` | The token is dead: the server forgets it                                               |
| 400    | `{"error":"bad_request"}`  | Not the shape above                                                                    |
| 413    | `{"error":"too_large"}`    | Body over 1 KB                                                                         |
| 429    | `{"error":"rate_limited"}` | 3 a minute per device, 300 a minute per server address (IPv6: per /64) (`Retry-After`) |
| 502    | `{"error":"upstream"}`     | Apple, Google or the network failed                                                    |

`GET /v1/health` → `{"ok":true}`

## Develop

```sh
cd relay
npm ci
npm test            # Apple and Google faked
npm run typecheck
```

## Deploy

Needs `Keys/` (the Apple key `APNS_KEY_P8`, the Firebase service account `FCM_SERVICE_ACCOUNT_JSON.json` and the
Cloudflare token/account):

```sh
cd relay
npm ci && npm run typecheck && npm test
(
set -e; secrets="$(mktemp)"; trap 'rm -f "$secrets"' EXIT
export CLOUDFLARE_API_TOKEN="$(cat ../Keys/CLOUDFLARE_API_TOKEN)" CLOUDFLARE_ACCOUNT_ID="$(cat ../Keys/CLOUDFLARE_ACCOUNT_ID)"
python3 -c 'import json,sys;print(json.dumps({"APNS_KEY_P8":open(sys.argv[1]).read(),"FCM_SERVICE_ACCOUNT":open(sys.argv[2]).read()}))' ../Keys/APNS_KEY_P8 ../Keys/FCM_SERVICE_ACCOUNT_JSON.json > "$secrets"
npx cf deploy --secrets-file "$secrets"
)
```

The brackets start a shell of its own: the keys and the secrets file are gone when it ends, also after a failure.

The key ID, team ID and app id are plain values in `cloudflare.config.ts`; the Apple key and the Firebase service
account are only ever Worker secrets.
