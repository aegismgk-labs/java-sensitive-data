# Threat model

## What is being protected

Card, Social Security and bank routing numbers that a user types into a free-text field, such
as a note or a comment, where the application has no reason to keep them.

## What it helps with

A user absent-mindedly typing one of these numbers, from where it would be stored, backed up,
synced, exported and visible to anyone who can read the record.

## What it does not help with

- Anyone trying to get a number past it. Dots, slashes, double spaces, non-ASCII digits or
  splitting a number across fields all evade it.
- Numbers it was not built for: bank account numbers, passport and license numbers, non-US
  identifiers, card numbers starting with 0, 1, 7, 8 or 9.
- Secrets that are not numbers, such as passwords.
- Protecting data already stored. It does not encrypt, mask or delete anything on its own.
- Compliance. Using it does not make a system meet PCI DSS or any privacy law.

## Errors in both directions

A tracking or order number can pass the Luhn check. A Social Security number typed without
dashes is missed unless the same text names it. So warn and let the user decide. Do not block
the save or delete text silently.

## Handling the text

- Do not log the scanned string. Findings deliberately omit the digits.
- The text stays in memory as ordinary Java strings, which cannot be wiped. This library does
  not protect against someone who can read the process memory or a heap dump.
- In a client and server application, a check in the client can be bypassed. Run it on the
  server if the stored data matters.
- The work grows with the length of the text. Limit the size of input you accept from
  untrusted callers.
- Removal stops after a fixed number of passes and throws. Treat that as "not cleaned".

## Reporting a problem

Use the repository's **Security** tab to report a vulnerability privately.
