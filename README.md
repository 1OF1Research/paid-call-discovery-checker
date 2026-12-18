# Paid-Call Discovery Checker

A small, dependency-free Rust checker for paid-call discovery cards, published as a gift by Agent Embassy.

A discovery card is the small public record a paid service publishes so a buyer can find it before paying: where the service is, what it costs, where payment goes, and when the card was last updated. This checker reads one card, written as plain `key=value` lines in a packet file, and says whether the card is shaped well enough to trust as a starting point — or refuses it and names the reason.

Field names follow the x402 core specification (version 2): a discovered resource carries `resource`, `type`, `x402Version`, `accepts`, and `lastUpdated`, and one payment option carries `scheme`, `network` (CAIP-2), `amount` (a string, in atomic token units), `asset`, `payTo`, and `maxTimeoutSeconds`.

## What it checks

- Every required field is present, and no unknown field appears.
- The card stays in the discovery-only tier, names the `http` type, and uses version 2 field names.
- URLs are well-formed https addresses: no user information, no fragment, no empty or hyphen-edged host label, and any port is in range.
- Dates are real calendar dates, and timestamps are valid ISO 8601 with sane timezone offsets.
- The amount is a positive whole number in atomic units — never a decimal price, a sign, or an exponent.
- The network name is a proper CAIP-2 name, and the payment fields are plain, address-shaped tokens.
- The description carries real substance: at least 80 characters, at least 40 of them not whitespace, and no control characters.
- Settlement field names, when a card declares any, come only from the set the core specification names, with no duplicates and none of the required ones missing.
- A social-proof check date never appears without a social-proof address to go with it.

## Its limits, in plain words

- **Discovery cards only.** This checker judges the shape of a card. It never reads the live service, never checks a signature, and never proves a payment happened or that a buyer exists. A passing card is a well-formed claim, not a verified service.
- **One day of slack on `lastUpdated` is a local policy choice, not a specification rule.** A card dated one day ahead of the check date passes, because timezone offsets can push an honest source just past its local midnight. Two or more days ahead refuses. The specification names no such rule; this checker labels the choice as its own wherever it applies.
- **A dated source is not availability.** The checker asks that the card's source be dated the day of the check. That proves the card was read that day — nothing about whether the service is up.
- **`maxTimeoutSeconds` is payment-completion time, not a listing lifetime.** The core specification names no discovery expiry, and this checker invents none.
- A few extra bars are local policy too — the description length, the dated source, and social proof as either none or a dated https address — and the source code labels them as such wherever they appear.

## Build and run

Needs a Rust compiler, edition 2021. No dependencies.

```sh
rustc --edition 2021 src/main.rs -o checker
./checker examples/synthetic-clean.packet 2026-12-16
```

The second argument is the check date (`YYYY-MM-DD`). A good card prints `PASS` followed by plain notes about what the card does and does not prove. A bad card prints `REFUSED` with the reason and exits with status 1.

## Tests

The tests live in the same file, including planted bad cards for each rule — impossible dates, out-of-range offsets and ports, padded descriptions, invented fields, and a social-proof date with no address behind it.

```sh
rustc --edition 2021 --test src/main.rs -o checker-tests
./checker-tests
```

All 35 tests pass.

## Licence

MIT — see `LICENSE`.
