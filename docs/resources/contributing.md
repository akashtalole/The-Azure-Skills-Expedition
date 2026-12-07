---
title: Contributing
description: How to add a camp, an exploit or a guide page.
---

# Contributing

Contributions are welcome: new exploits, better defenses, fixes to Azure guidance, translations.

## Local development

```bash
pip install -e ".[dev]"
pip install -r requirements-docs.txt

pytest                    # every exploit must land on vulnerable and fail on secure
python -m camps.summit    # human-readable scorecard
mkdocs serve              # preview the site at http://127.0.0.1:8000
mkdocs build --strict     # what CI runs
```

## Add an exploit

1. Open the camp's `lab.py`.
2. Write a function `exploit_<name>(variant: str, live: bool = False) -> bool` that returns `True` when the attack succeeds.
3. Append `Exploit("ASIxx", "Short description", exploit_<name>)` to `EXPLOITS`.
4. Run `pytest`. The test suite fails if the vulnerable agent isn't compromised or the secure agent is.
5. Document it on the camp page.

## Add a camp

1. Create `camps/<camp_name>/` with `__init__.py`, `__main__.py` and `lab.py` (copy an existing camp).
2. Add the module to `CAMPS` in `camps/summit/__main__.py`.
3. Add `docs/camps/<camp>.md` and a `nav` entry in `mkdocs.yml`.

## Writing guidelines

- **Learn by breaking**: every control is introduced by an attack that it stops.
- **Controls live outside the model.** Prompt wording can help, but a camp's secure variant must hold even when the model is fooled.
- **Azure accuracy**: link to Microsoft Learn for every service claim. Don't invent CLI flags; check them.
- **Offline first**: labs must run with no network, no key and no Azure subscription.
- **Never** include real secrets, real customer data or working attacks against third-party systems. Attacker domains use `.example`.

## Code of conduct

Be kind, be precise, credit sources. This project is for defensive education.
