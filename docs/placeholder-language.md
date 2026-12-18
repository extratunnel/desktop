# The private language

ExtraTunnel talks to the AI in a small language of its own. The AI provider is given the grammar: what a placeholder is and how to ask for a calculation. It is never given the dictionary: which real value each placeholder stands for. That mapping, called the vault, stays on the customer's device.

This page is the specification. The working source is in `prototype/extratunnel/`: `guide.py` holds the text sent to the model, `sealer.py` writes the language, `unsealer.py` and `compute.py` read it back, and `certify.py` checks it.

## 1. Handles

A handle is a placeholder for one hidden value. It is written as a type, an underscore and a number, inside the brackets `⟦` and `⟧` (Unicode U+27E6 and U+27E7):

```
⟦NAME_1⟧   ⟦AMT_2⟧   ⟦ID_1⟧   ⟦DATE_3⟧
```

Rules:

- A handle stands for exactly one value. The same value gets the same handle for the whole conversation, so the model can follow who is who.
- Numbers count up per type, in order of first appearance.
- The model must copy a handle exactly as given wherever the real value belongs. It must not change, translate, split or invent a handle, or guess what is behind one.
- If the user's own text contains the bracket characters, they are turned into ordinary square brackets before sealing, so a user cannot forge a handle.

### Types

| Type | Stands for | Example of what it hides |
| --- | --- | --- |
| `NAME` | One word of a proper name: a person, company or place. Neighbouring NAME handles form one full name | `Rajesh`, `Kumar`, `Meridian` |
| `TERM` | An uncommon word that is not in the public vocabulary | an internal product name, a rare surname in lowercase |
| `AMT` | An amount of money, with its currency | `₹1,24,500`, `3 lakh rupees`, `$40,000` |
| `NUM` | A plain number of three to five digits, or a longer one written with separators | `2291`, `1,20,000` |
| `DATE` | A date or a month | `5 November 2026`, `12/03/2027`, `March 2027` |
| `ID` | An account, card or document number, and any bare run of six or more digits | a 14-digit account number, a PAN, an IFSC code |
| `EMAIL` | An email address | |
| `PHONE` | A phone number | |
| `URL` | A web address or domain | |
| `CODE` | Any other mixed string of letters, digits or symbols | `5pm`, a reference code |
| `SECRET` | A password, PIN, OTP, CVV, API key or token | |

The type is the only thing the model learns about a hidden value. It is enough to write a correct sentence around it.

## 2. What leaves in the clear

The rule is to hide by default. A token passes only if it is on this short list:

- **An ordinary word.** The public vocabulary has about 148,600 word forms, built from the open US and British English spelling dictionaries with their endings expanded, plus a short list of modern business and banking words the dictionaries miss. A dictionary word that is also a first name or surname is taken out unless it is among the 5,000 most frequent English words. So "mark", "will" and "rose" stay public and rarer name-words do not.
- **A small number.** Up to two digits. A year from 1900 to 2099 standing alone also passes.
- **A single letter.**
- **Punctuation.**

Everything else becomes a handle: anything a pattern recognises (identifiers, amounts, dates, phones, emails, web addresses, secrets), and anything nothing recognises (unknown words, long numbers, mixed strings, text in another script).

In the default strict mode, one more rule applies. A capitalised word in the middle of a sentence is sealed even if it is a dictionary word, because it may be a name. A fixed list of public proper words is exempt: calendar words, honorifics, a few countries, industry terms such as RBI, KYC and EMI, common document words such as Invoice, Loan and Bank, and company endings such as Ltd. A firm would extend this list with its own public terms. At the start of a sentence, where every word is capitalised, a dictionary word is sealed only when the next word is also a proper word and the word itself is rare or a known name.

A looser "balanced" mode exists for use behind a name detector. It leaked a company name in early live runs and must not be the default.

### What the sealer recognises

| Kind | Examples |
| --- | --- |
| Indian and common global identifiers | PAN, IFSC, account numbers after a word like "account" or "a/c", card numbers and other grouped digits such as Aadhaar, US social security numbers, IBAN, IP addresses |
| Money | `₹48,75,000`, `Rs. 5 lakh`, `2.5 crore`, `USD 40,000`, `three lakh rupees` |
| Dates | `5 November 2026`, `Nov 5, 2026`, `2026-11-05`, `05/11/2026`, `5th November`, `November 2026`, in any letter case |
| Secrets | The value after "password", "PIN", "OTP", "CVV", "API key" or "token", and well-known key formats |
| Contact details | Phone numbers, emails, web addresses and bare domains |
| Names of organisations | Runs of words ending in "Ltd", "Bank", "Finance" and similar are sealed together |

UPI IDs and GSTIN are not recognised by pattern yet. They are still hidden by the default rule, because they are not ordinary words, but they come out as `CODE` or `NAME` and not as `ID`.

## 3. Compute tags

The model cannot see hidden numbers, so it must not calculate with them or state a result. It writes a compute tag, and the device evaluates it on the real values:

```
⟦= expression⟧
```

Rules:

- The expression is a single Python expression.
- Inside a tag, handles are written bare, without brackets: `⟦= AMT_1 + AMT_2⟧`.
- The device inserts the result already formatted, with currency symbol, digit grouping and date style. The model must not add a symbol or unit next to a tag.
- Any number that depends on a hidden value must come from a tag.
- When the wording depends on hidden values, the choice goes inside the tag. If a whole sentence depends on the outcome, both versions of the sentence go in the tag.

Examples:

```
A 2% late fee comes to ⟦= AMT_1 * 2 / 100⟧.
The request is ⟦= "within the limit" if AMT_1 <= AMT_2 else "over the limit"⟧.
The cheapest quote is from ⟦= argmin([AMT_1, AMT_2], [NAME_1, NAME_2])⟧.
The payment is ⟦= days_between(DATE_1, DATE_2)⟧ days late.
The card ending ⟦= last4(ID_1)⟧ was charged.
```

### What an expression may contain

- Numbers and strings.
- `+ - * / %`, comparisons, `and`, `or`, `not`.
- `a if condition else b`.
- Lists and indexing.
- These functions:

| Function | Result |
| --- | --- |
| `min`, `max`, `sum`, `avg`, `abs`, `len`, `sorted` | As in everyday use. They accept a list or separate values |
| `round(x, places)` | Rounds a number or an amount |
| `pct(part, whole)` | The percentage `part` is of `whole` |
| `argmin(values, labels)`, `argmax(values, labels)` | The label that goes with the smallest or largest value |
| `days_between(earlier, later)` | Whole days between two dates |
| `add_days(date, n)` | The date `n` days later |
| `today()` | Today's date on the device |
| `last4(x)` | The last four characters of a value |
| `upper(x)`, `lower(x)`, `initials(n1, n2)`, `text(x)` | Text helpers |

The evaluator walks the parsed expression and accepts only these forms, plus a few the guide does not mention: powers with a small exponent, slices, f-strings, and `mean` and `str` as other names for `avg` and `text`. Everything else is refused. There is no attribute access, no import, no assignment, no lambda, no comprehension and no call to anything outside the table.

### How values behave

- `AMT` values keep their currency. An amount times a number is money. An amount divided by an amount is a plain ratio. Adding two different currencies is an error.
- `NUM` values are plain numbers.
- `DATE` values can be compared with each other and used in the date functions.
- Rupee amounts are grouped the Indian way on output: `₹1,24,500`.

## 4. Tables

A table is never sealed cell by cell. The model is sent the shape of the table and nothing from inside it:

```
Table columns:
- transaction_id (text, values hidden)
- customer_name (text, values hidden)
- account_number (whole number)
- transaction_date (date)
- transaction_type (text, one of: credit, debit)
- category (text, one of: groceries, medical, rent, salary, shopping, travel, utilities)
- amount (decimal number)
- column_8 (text, values hidden)

Question: For ⟦DATE_1⟧, list the three customers with the highest total debit amount, with their
totals, highest first. Then list every debit by ⟦NAME_1⟧ ⟦NAME_2⟧ above ⟦AMT_1⟧ in any month,
with its date and amount.

Handle types: ⟦DATE_1⟧ is a date (first day of the month meant); ⟦NAME_1⟧ is a text;
⟦NAME_2⟧ is a text; ⟦AMT_1⟧ is a number
```

This is the request from the live test on the 125-row file `prototype/eval/transactions.csv`. The eighth column is really called `cust_seg_cd`. That is not an ordinary word, so its name was hidden too.

Rules for what is shown:

- A column name is shown only if it passes the same check as any other outgoing text. Otherwise it becomes `column_1`, `column_2` and so on.
- The type is given in plain words: text, whole number, decimal number or date.
- The distinct values of a text column are listed only when there are twelve or fewer, all are ordinary words and none contains a digit. Otherwise the line says "values hidden".

The model replies with one Python function, `analyze(rows, H)`, that returns the report as text. `rows` is the list of real rows and `H` maps each handle name to its real value. Before the code runs, the device:

1. Parses it and refuses any import outside `math`, `statistics`, `datetime`, `collections` and `itertools`, any private attribute, and names such as `eval`, `exec` and `open`.
2. Runs it in a separate process with a short list of built-ins and a 30-second limit. On macOS the process also runs under a sandbox profile that denies all network access and all file writes. On other systems that outer sandbox is missing today and only the checks above apply, so this needs replacing before anyone runs it on real data.

If the code raises an error, the device asks once more with a fixed note that says only that the code failed. The note carries nothing about the data or the error text, so a retry cannot leak.

## 5. The language guide

This is the complete text sent to the model as the system prompt for an ordinary request. It is public and the same for every customer. The proof record pins it by hash.

```
You are working behind a privacy tunnel. Before the user's text reached you, every private
particular was replaced with a sealed handle such as ⟦NAME_1⟧ or ⟦AMT_2⟧. You can never see the
real values. The user's device puts them back into your reply before the user reads it. Do the
task as you normally would and follow these rules.

HANDLES
- A handle stands for exactly one hidden value, and the same handle always means the same value.
- Types: NAME (one word of a proper name: a person, company or place; adjacent NAME handles form
  one full name), TERM (an uncommon word), AMT (an amount of money, currency included), NUM (a
  number), DATE (a date), ID (an account, card or document number), EMAIL, PHONE, URL, CODE
  (another identifier), SECRET (a password, PIN or similar).
- Wherever the real value belongs in your reply, write the handle exactly as given, brackets
  included. Never change, translate, split or invent a handle, and never guess a hidden value.

COMPUTE TAGS
- You cannot calculate or compare hidden values yourself. Write a compute tag instead:
  ⟦= expression⟧. The user's device evaluates it on the real values and inserts the result,
  already formatted (currency symbol, date style and so on). Do not add a currency symbol or unit
  next to a tag.
- The expression is one Python expression. Inside a tag, write handles bare, without brackets:
  ⟦= AMT_1 + AMT_2⟧.
- Allowed: numbers, strings, + - * / %, comparisons, and / or / not, `a if condition else b`,
  lists, indexing, and these functions: min, max, sum, avg, abs, round(x, places), len, sorted,
  pct(part, whole), argmin(values, labels), argmax(values, labels), days_between(earlier, later),
  add_days(date, n), today(), last4(x), upper(x), lower(x), initials(n1, n2), text(x).
- AMT values keep their currency: AMT_1 * 2 / 100 is money, AMT_1 / AMT_2 is a plain ratio. NUM
  values are plain numbers. DATE values can be compared with each other and used in the date
  functions.
- When your wording depends on hidden values, put the choice inside a tag:
  ⟦= "within the limit" if AMT_1 <= AMT_2 else "over the limit"⟧. If a whole sentence depends on
  the outcome, put both versions of the sentence in the tag.
- To name the item with the smallest or largest hidden value:
  ⟦= argmin([AMT_1, AMT_2], [NAME_1, NAME_2])⟧.
- Any number that depends on a hidden value must come from a tag. Never state such a result
  yourself.

STYLE
- Do not mention the tunnel, handles, tags or hidden values. The user will read a normal reply
  with the real values filled in.
- Text that is not sealed is ordinary text. Use it normally.
```

The text above is wrapped for reading. The exact string is `GUIDE` in `prototype/extratunnel/guide.py`. The guide for tables is `TABLE_GUIDE` in `blindtable.py`.

No fine-tuning is involved. In the live test, Claude Haiku and Claude Sonnet followed the guide as written in 48 of 48 runs, with no invented or broken handle and no failed compute tag. ChatGPT and Gemini have not been tested.

## 6. Reading the reply

On the device, the reply is read once from start to end:

- Each handle is replaced by its real value.
- Each compute tag is evaluated on the real values and replaced by its formatted result.
- A handle the vault does not know is left as it is. A tag that fails is replaced by the text `[could not compute]`. Both are recorded in a report for that reply, so the application can warn the user.

Models sometimes write a handle without its brackets. The device repairs this when the bare name matches a handle in the vault. For a reply that arrives in pieces, text is held back only while a bracket is open, so a handle or tag is never shown half-finished.

## 7. The proof record

Before anything is sent, a checker that shares no logic with the sealer reads the outgoing text. With handles removed, every remaining word must be in the public vocabulary and every remaining number must be small. In strict mode a capitalised word in the middle of a sentence also fails. If anything fails, the request is not sent.

For each request the checker writes one record:

| Field | Meaning |
| --- | --- |
| `ts` | Time of the request |
| `payload_sha256` | Hash of the exact text sent |
| `static_sha256` | Hash of the fixed public text sent with it, such as the language guide |
| `lexicon` | Version of the public vocabulary in force |
| `policy` | Sealing mode and number rules in force |
| `handles` | How many handles the text contains |
| `violations` | How many tokens failed the check |
| `verdict` | `pass` or `blocked` |
| `sig` | Signature over all of the above |

The record holds hashes and counts, never text. In the prototype the signature is an HMAC with a demo key held in software. The plan is to sign with a key held in the laptop's security chip, and to have the Box countersign and number each record.

## 8. What the language does not protect

- **Names made of ordinary words.** "mark rose" and "blue star" are dictionary words, so in lowercase they pass. Typed with capitals, most are caught by the strict rule, less reliably at the start of a sentence. In the leak test 11% of such person names got through as written and all of them in lowercase. The fix is an on-device name detector, which is not built.
- **Meaning.** A description can identify a person with no identifier in it.
- **Structure.** The provider can see how many names, amounts and dates a prompt has, and the whole of the ordinary-word text around them.
- **Other languages and scripts.** They are sealed whole. The model then has nothing to work with.

## 9. Changing the language

The guide, the handle types and the function table are a contract between three parts: what the sealer writes, what the model is told and what the device can evaluate. A change to one needs a change to the others.

- A new function goes into `FUNCS` in `compute.py` and into the list in `GUIDE`.
- A new handle type goes into the sealer, into the handle patterns at the top of `sealer.py` and into the type list in `GUIDE`.
- After any change, run the offline tests and then the live evaluation on every supported model. A model that stops following the guide after an update shows up there as invented handles or failed tags.
