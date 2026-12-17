# Helpdesk screens: fixes after two design reviews (2026-12-16)

One list for Android, iOS and the caller web page, so they stay alike. Same words on every platform.

## Words
- Status "Free" -> "Ready". Never "Free" on the caller page: "No call charges. Uses your mobile data. No account needed."
- "Clock in / out" -> "Start work / Stop work". "rep", "desk" -> "person", "customer call".
- Admin tabs: "Calls" and "Hours". Footnote: "Your personal calls will not ring until you stop work."

## Call screen (staff)
- One compact header (name, timer, city; about 72 dp) and one row of Mute, Camera, End, each labelled, with a clear off
  state. Video area only when video is on. Nothing overlaps; the sheet reaches the bottom edge. Light status bar icons
  on dark screens.
- A fixed line under the tabs: "Nadine sees: After an accident" or "Nadine sees: nothing yet". Picking a slide previews
  it; "Show to Nadine" sends it. If "Next step" changes the caller's slide, it says so.
- Form tab: "Show form to Nadine" first. Per field: "Type for caller" (empty) or "Change"; states "Waiting for Nadine",
  "You typed this. Nadine must check it", "Nadine sent this".
- After the call: "Sold", "Call back", "Not sold", none preselected; "Call back" reveals Today / Tomorrow / Pick a day.
  Show "Saved" under the note.

## Home
- Order: waiting banner ("1 person waiting. Longest 1:35", and who is ringing), compact status card ("You're ready.
  Your phone will ring." with "Stop work"), "To call back" list, then the team (off-work people last).
- No giant numbers, no dead space at the top, no header pill; surface colour, not a gradient.

## Incoming
- Smaller avatar, no rings, the caller's reason large, one line for wait and video, buttons pinned to the bottom.
  "Decline" says where the caller goes.

## Calls and Hours
- Bars share one scale (most total calls). "2 missed" in amber under the name. Group by Today / Yesterday,
  "Lasted 4 min". "Call back" and "Missed" rows have a Call back button (when the caller left a number).
- Hours: date selector, the time ranges as text, a "Now" line, nothing drawn in the future, amber only on the end of a
  shift the system closed ("Ended automatically at 16:00").

## Editor
- Top: Logo, Business name, Short description, then the link with "Copy link" and "Share".
- "What callers see under the Call button": two pictured choices. "Look": small page miniatures.
- "+ Add slide" and drag handles; the slide editor has "Done". One publish model: a bar "Not published yet" with
  "Publish changes"; then "Published. Callers see this now." Sample values are labelled "Example".
- Preview renders the real caller page (header, button, pager arrows, checkbox): "What callers will see".

## Caller page
- English / French switch, defaulting to the phone's language; 24-hour times.
- Waiting is holding by default: place in line, our own tune with a mute button, and an honest "keep this page open".
- Optional, secondary: "Text me when it's my turn" (number, optional note). A link by SMS, 5 minutes to use it, no one
  calls. Then a confirmation, and the link's page: "It's your turn" with one button. No call-back promises.
- In call: "Brice is showing you this"; labelled controls; after sending, "Brice has your details. Keep talking." and
  return to the slide.

## Look (all)
- No decorative circles: the owner's photo on the cover, else a solid brand block with the initial and headline.
- No teal bars beside headings; teal only for actions and selection, one selected style. Secondary text at least 14,
  body 16, touch targets 48. Check 360 x 640 dp, 1.3 font scale, French.

## Keep
Incoming's one-glance layout, large quoted script with Step n of N, "Only you see this" lines, the suggested-value
treatment on the caller's form, "Send to Brice", the timeline for hours, the warm off-white palette.
