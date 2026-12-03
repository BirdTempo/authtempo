# Windows proof of the Electron handoff: runbook

The owner runs this proof. No step in this file has run on Windows. The Windows and Linux path of
`@authtempo/handoff/electron` stays "not proven" until the owner writes the result file (see "The
result").

What the proof shows: on Windows 11, the system starts a second instance of the app with the
handoff URL in `argv`. Electron sends that URL to the first instance as `second-instance`. The
opener then redeems the code, and the token store keeps the token encrypted.

You need a Windows 11 machine, Node 22 or later, pnpm, and a browser. Use PowerShell. Start in the
root of the repository. Each step has one action, the value to type, the result to see, and what a
failure means.

## Steps

1. Install and build the example.
   - Type: `pnpm install --frozen-lockfile`
   - Type: `pnpm exec turbo run build --force --filter=authtempo-example-electron...`
   - See: the build ends with no error, and the file `examples\electron\dist\main.js` exists.
   - If it fails: the app has no `dist\main.js`, so no later step can run. Fix the build first.

2. Make the secret of the example API.
   - Type: `$env:AUTH_SECRET = node -p "require('node:crypto').randomBytes(32).toString('hex')"`
   - See: `$env:AUTH_SECRET` holds 64 characters.
   - If it fails: the API does not start in step 4. Never write this value to a file or to the result.

3. Make the local database of the example API.
   - Type: `cd examples\worker`
   - Type: `pnpm exec wrangler d1 migrations apply DB --local`
   - See: wrangler lists each migration as applied.
   - If it fails: the API has no tables, and the sign-in in step 8 fails.

4. Start the example API. Keep this window open.
   - Type: `pnpm exec wrangler dev --port 8787 --var BASE_URL:http://localhost:8787 --var TEST_MODE:1 --var AUTH_SECRET:$env:AUTH_SECRET`
   - See: wrangler prints that it listens on `http://localhost:8787`.
   - If it fails: another program may use port 8787. Stop that program. `TEST_MODE:1` opens the route
     `/__test/last-link`, which step 8 uses in place of an email.

5. Open a second PowerShell window in the root of the repository. Check the API.
   - Type: `Invoke-WebRequest http://localhost:8787/__test/last-link | Select-Object StatusCode`
   - See: `StatusCode` is 200.
   - If it fails: the API runs with no `TEST_MODE`, or not at all. Go back to step 4.

6. Run the app unpacked.
   - Type: `cd examples\electron`
   - Type: `Remove-Item Env:PROOF_DIR -ErrorAction SilentlyContinue`
   - Type: `pnpm start`
   - See: an Electron process starts and no window opens. A browser window opens at
     `http://localhost:8787/auth/handoff/start?...`. The app waits for up to 10 minutes.
   - Why: with no `PROOF_DIR`, the example uses the real system browser. The app is not packed, so
     `main.ts` calls `app.setAsDefaultProtocolClient("example-app", process.execPath, [script path])`
     with the executable and the script path.
   - If it fails: no browser opens, or the app exits at once. Read `events.jsonl` (step 7) for a
     `crashed` line.

7. Find the log. The app writes `events.jsonl` in its `userData` folder.
   - Type: `Get-Content "$env:APPDATA\AuthTempoExample\events.jsonl"`
   - If that path does not exist, type: `Get-ChildItem $env:APPDATA -Recurse -Filter events.jsonl`
   - See: a `started` line with `"platform":"win32"`, and a `protocol-client` line with
     `"registered":true`.
   - If `registered` is `false`: Windows did not take the scheme. The URL cannot reach the app. Stop.

8. Check the registry key of the scheme. Do this while the app waits.
   - Type: `reg query HKCU\Software\Classes\example-app\shell\open\command /ve`
   - See: a command that holds the path of `electron.exe`, then the path of `examples\electron`,
     then `%1`.
   - If it fails: the key is missing, or it holds `electron.exe` with no script path. Windows then
     starts the bare Electron binary and the URL is lost. The sign-in times out as `cancelled`.

9. Start the sign-in in the browser.
   - Type, in the field of the browser page: `owner@example.com`. Press the sign-in button.
   - See: the page says "Check your email for a sign-in link."
   - If it fails: the page shows an error. Read the window of step 4 for the cause.

10. Get the sign-in link. The API sends no email in this mode.
    - Type, in the address bar of the browser: `http://localhost:8787/__test/last-link`
    - See: JSON with a `link` value. Copy that value, open it in the address bar, and press the
      confirm button on each page.
    - If it fails: the JSON has no `link`. Do step 9 again.

11. Confirm the handoff in the browser.
    - See: the page "Continue to authtempo example?". Press its button.
    - See: the browser asks to open `AuthTempoExample` or `electron`. Allow it.
    - If it fails: the browser shows no prompt. The browser did not find the scheme. Do step 8 again.

12. Read the log again.
    - Type: `Get-Content "$env:APPDATA\AuthTempoExample\events.jsonl"`
    - See: a `second-instance-exit` line (from the second process), a `second-instance`
      line with `"code":"present"` and `"codeLength":46`, and a `signed-in` line with
      `"storedMatches":true` and `"plaintextOnDisk":false`. The `signed-in` line also has
      `"meStatus":200`.
    - If `second-instance` is missing: the first instance did not get the URL. Check the lock
      (`requestSingleInstanceLock`) and step 8.
    - If `sign-in-failed` shows: write the `code` value. It tells the cause: `redirect_mismatch`, or
      `invalid_token` for a code that the API refused.
    - If `plaintextOnDisk` is `true`: stop. This is a defect in the token store. Write it in the result.

13. Quit the app. Press Ctrl+C in the window of step 6, or close the Electron process.
    - See: a `done` line in the log, and the process ends.
    - If it fails: end the `electron.exe` process in Task Manager.

14. Pack the app and run it again.
    - Pack `examples\electron` with a packager of your choice, for example `@electron/packager`
      with the platform `win32`. The repository has no packaging script, and no step of this
      runbook checks the packager. The packed app must set `app.isPackaged` to true.
    - Delete the old log first: `Remove-Item "$env:APPDATA\AuthTempoExample\events.jsonl"`
    - Run the packed `.exe`. Do steps 7 and 8 to 12 again.
    - See: the same log lines. In step 8, the command now holds the path of the packed `.exe`
      and `%1`, with no script path. In step 7 `started` is the same, and `protocol-client` shows
      `"registered":true`.
    - If it fails only here: the packed app registers the scheme in another way. Write the
      difference in the result.

15. Clean up.
    - Stop the API with Ctrl+C in the window of step 4.
    - Delete the key: `reg delete HKCU\Software\Classes\example-app /f`
    - Close the browser tab of the sign-in.
    - If you skip it: Windows keeps the scheme for `example-app` and starts a missing program.

## The result

The proof is the owner's. Do not write the result file if a step failed.

Write the file `examples/electron/proof/results/electron-windows.json`. Write it by hand, in the form
of `electron-macos.json` in the same folder. Use these keys: `proof`
(`"electron-open-url-second-instance"`), `recorded` (the date), `source`, `passLine` (the lines of
step 12, with no code and no token), `conditions` (the date, the load, and the build line of step 1),
`versions` (Windows 11 build, Electron, the machine), `registrationPath` (the registry command of
step 8, for the unpacked and the packed run), and `breakProofs` (what you changed to see a failure,
or an empty list).

Never overwrite a result file. A record is append-only evidence. Add a new file with a date in its
name for a later run.

After the file exists and the owner reads it, change the proof section of
`packages/handoff/README.md` and `apps/site/src/content/docs/docs/reference/handoff.md`. They say
"not proven" until then.
