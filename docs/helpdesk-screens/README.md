# Helpdesk screens (docs/voici-helpdesk.md)

Pictures of the screens with example data. Nothing here is wired to `.com` yet.

Android, no emulator or device (Robolectric draws the real Compose screens), from `apps/mobile/android`:

```sh
DESK_SCREENSHOTS_DIR=$PWD/../../../docs/helpdesk-screens ./gradlew :app:testDebugUnitTest --tests '*DeskScreenshotsTest' --rerun
```

Caller web page, at phone width, from the repo root (Playwright's Chromium):

```sh
node apps/voici-site/dev/desk-screenshots.mjs docs/helpdesk-screens
```

Behind interfaces: the app's `DeskRepository` (the only implementation is `MockDeskRepository`, in `src/testDebug`,
so no release build carries it) and the page's `renderDesk(root, state, callbacks)`. No screen is reachable from the
app's navigation and the shipped site does not import `desk.js` until a real backend exists.
