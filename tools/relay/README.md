# Tally2Api Relay (Windows service)

Tally sends plain HTTP to `http://localhost:8080/api/sales`. The relay delivers those requests to the
Tally2Api server over HTTPS and passes the server's answer back to Tally. One service runs per
machine, so every user logged in to the server (RDP or terminal server) uses the same URL and queue.

```
Tally (any user) --HTTP--> relay :8080 --disk queue--> gzip, split into 1 MB chunks, encrypt
                                                    --HTTPS--> /api/relay/... --> one DB transaction
```

## Install / upgrade (one time)

1. Copy the `tools\relay` folder to the Tally server and double-click **`install.cmd`**. It asks for
   administrator rights.
   - On the first install it generates a `RelayKey` and prints it.
   - It needs .NET Framework 4.6 or later, which Windows 10 and Server 2016+ already include. It
     builds the program with the C# compiler built into Windows, so nothing has to be downloaded.
2. Add that key to the server as the environment variable **`RELAY_KEY`** (Render → Environment)
   and redeploy.
3. In Tally, set the URL to `http://localhost:8080/api/sales`.

The service starts automatically with Windows. If it crashes, Windows restarts it. Running
`install.cmd` again upgrades the service in place and keeps its settings and queued requests.

Options: `install.cmd -Target https://… -RelayKey <key> -Port 8081 -Workers 6 -AllowRemote`

## What it does with each request

| Situation | Relay behaviour | Tally sees |
|---|---|---|
| Normal | The request is saved to the disk queue, uploaded in encrypted chunks and committed in one DB transaction. | The server's reply (`200 {"ok":true,"saved":N}`) |
| Several users sync at once | Up to `Workers` requests upload in parallel. They are committed in the order Tally sent them, so an older sync never overwrites a newer one. | Each user gets their own reply |
| DB fails part-way through, or there's a deadlock or a dropped connection | The server rolls back the whole transaction, so nothing is saved, and replies `retryable: true`. The relay retries with backoff. | The final reply |
| Server is down, Render is waking up, rate limit, timeout | The relay retries with backoff (2 s → 5 min, with jitter) and honours `Retry-After`. | After `ReplyWaitSec` (90 s): `202 {"ok":true,"queued":true}`. Delivery continues in the background, even across reboots. |
| Server restarted and lost uploaded chunks | Only the missing chunks are sent again. | The final reply |
| Invalid data, wrong API key or signature, too large (`retryable: false`) | The request is not retried; it is moved to `failed\`. | The server's error (400 / 401 / 413 / 422) |

Retries are safe. Each request has an id, a commit the server has already done is answered from
memory, and rows are upserted by `vchid`.

## Commands

```
"C:\Program Files\Tally2ApiRelay\Tally2ApiRelay.exe" status         queue / failed counts, failure reasons
"C:\Program Files\Tally2ApiRelay\Tally2ApiRelay.exe" retry-failed   re-send failed requests (after fixing the cause)
"C:\Program Files\Tally2ApiRelay\Tally2ApiRelay.exe" run            run in a console window (stop the service first)
http://localhost:8080/relay/status                                  the same status as JSON
```

## Files (`C:\ProgramData\Tally2ApiRelay`, readable only by SYSTEM and Administrators)

- `config.json` holds the settings, including `RelayKey`. Restart the service after editing it.
- `queue\` holds requests not yet delivered. Each file is encrypted with Windows DPAPI for this machine.
- `failed\` holds requests the server rejected. Each one has a `.txt` file next to it with the reason.
- `logs\` holds one log file per day; files older than 30 days are deleted.

## Settings (`config.json`)

| Key | Default | |
|---|---|---|
| `Target` | `https://tally2api.onrender.com` | Server URL |
| `RelayKey` | generated | Must equal the server's `RELAY_KEY` |
| `Port` | 8080 | Local port that Tally posts to |
| `Workers` | 4 | Requests uploading at the same time |
| `ChunkKB` | 1024 | Size of each encrypted chunk (64–1536) |
| `ReplyWaitSec` | 90 | How long Tally waits for the real reply before getting `202 queued` |
| `RequestTimeoutSec` | 120 | Timeout for each HTTPS call |
| `MaxBackoffSec` | 300 | Longest wait between retries |
| `AllowRemote` | false | Also accept Tally from other PCs on the LAN (the installer opens the firewall port) |

## Uninstall

Run `uninstall.cmd`. Settings and any undelivered queue are kept; add `-Purge` to delete them too.

## Security notes

- The chunks and the commit envelope are encrypted with AES-256-CBC and authenticated with
  HMAC-SHA256 (encrypt-then-MAC), on top of HTTPS. Both keys are derived from `RELAY_KEY`. Each
  chunk is bound to its request id and position, so chunks can't be swapped or replayed into
  another request.
- Tally's own `Authorization` and `X-Signature` headers are carried inside the encrypted envelope
  and still checked by the server. The 5-minute timestamp window is measured from when the relay
  received the request, so a request that waited in the queue doesn't go stale.
- By default the relay only accepts connections from this machine.
