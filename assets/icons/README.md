# Icons

- `app.ico` (16, 20, 24, 32, 48, 256): the exe / window icon. Blue eye with a keyhole pupil.
- `tray-<normal|uyari|kisitli>-<light|dark>.ico` (16, 20, 24, 32): tray icons, one per state and taskbar theme.
- `app-<size>.png`, `tray-<state>-<theme>-<size>.png`: the source of each `.ico` size.

The current PNGs are placeholders drawn by `tools/make_icons.py`. To use your own artwork,
replace the PNGs with the same names and exact pixel sizes, then run:

    py -3 -I tools/make_icons.py

This repacks every `.ico` from the PNGs. `--placeholders` only draws PNGs that are missing and never overwrites existing ones.
