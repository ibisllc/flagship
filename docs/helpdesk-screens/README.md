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

`-360x640-font130` is a small phone with large text, `-fr` is French.

To click through the page and hear the waiting tune (mock backend, a person "answers" after 20 s; add `#x` to the
address for the page a text's link opens): `node apps/voici-site/dev/desk-demo.mjs`, then open the printed address.

The waiting tune is our own, synthesised in the browser (`holdTune.js`) and looped in an `<audio>` element. Phone
browsers may pause a page's sound or drop it when the screen locks or the caller switches apps (iOS Safari does
this to WebAudio); the page says so, and it has not been tried on a real phone.

Behind interfaces: the app's `DeskRepository` and the page's `renderDesk(root, state, callbacks)`. The only
repository is `MockDeskRepository` in `src/debug`, so no release build carries it. A debug build shows the screens
with `adb shell am start -n com.flagshipserver.app/.desk.DeskDemoActivity`; a release build reaches none of them,
and the shipped site does not import `desk.js`, until a real backend exists.
