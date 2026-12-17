# Background images for the cinematic UI

Drop your reference images here with these **exact file names**. Each one becomes the
background of its screen (the gold portal / planet glows on top, with a dark shade over
the photo so text stays readable). Missing files simply fall back to the dark backdrop —
nothing breaks.

| File name           | Screen            | Reference it matches                 |
|---------------------|-------------------|--------------------------------------|
| `bg-landing.jpg`    | Landing           | Detective office with monitors       |
| `bg-dashboard.jpg`  | Dashboard         | Interrogation desk + lamp            |
| `bg-processing.jpg` | Processing        | Interrogation room / case table      |
| `bg-archive.jpg`    | Archive           | Folder / filing stack                |
| `bg-settings.jpg`   | Settings          | Chess knight scene                   |
| `bg-results-scam.jpg` | Results (SCAM / SUSPICIOUS) | Red planet                 |
| `bg-results-safe.jpg` | Results (SAFE / benign)     | Green planet               |
| `bg-results-unsure.jpg` | Results (UNSURE) *(optional)* | Neutral / grey planet  |

- If a **results** image is missing, that outcome falls back to the built-in WebGL
  **red/green planet** automatically — so you can supply just scam + safe if you like.
- `.jpg` is expected. If yours are `.png`, either rename them to `.jpg` is NOT enough —
  tell me and I'll switch the paths to `.png` (one-line change).
- Recommended size: ~1920×1080 (landscape), dark/moody so the gold UI pops.
- Keep each file reasonably small (< ~1.5 MB) so it loads fast offline at the exhibition.

Optional: a transparent-PNG **spiky "SCAMGUARD" logo** → save as `logo-wordmark.png`
and tell me; I'll swap it in for the landing wordmark.
