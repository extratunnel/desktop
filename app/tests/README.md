# Tests

```sh
cd app && uv run --python 3.12 --extra dev pytest -q      # Python tests
node --test "app/tests/web/*.test.mjs"                   # web app JavaScript (from the repository root)
```

One file per area: `test_engine_*` for detection and sealing, `test_intercept_*` and `test_guard_*` for the gateway and the switch, `test_security_*` for the device checks, `test_desktop_*` for the app shell. `EXTRATUNNEL_SWITCH_SYSTEM=sandbox` makes the switch act on a pretend machine; `test_guard_live.py` needs a live network and is skipped in CI.

**All test data is synthetic.** People, companies, addresses and conversations are made up. Phone numbers use reserved fiction ranges where a country has one (North America 555-01xx, UK Ofcom drama ranges, Australian ACMA ranges); the detector tests also need numbers in the real format of countries without such a range, and those were made up to pass the format checks: they are not anyone's number. Card numbers are published test cards, and ids, keys and tokens are generated or invented. If you find something that looks like real personal data, please report it privately (see SECURITY.md).
