# Security

## Reporting a problem
Please report a vulnerability privately, not in a public issue. Use GitHub's "Report a vulnerability" button on this repository's Security tab, or email the address on the maintainer's GitHub profile. Include what you did and what you saw. You will get an answer within a few days.

## What it protects
The admin area needs a password. Addresses you monitor are checked with the destination pinned after one DNS lookup and with redirects followed by hand, so a monitor cannot be pointed at your internal network. Alert tokens (such as a Telegram bot token) are never shown again after saving.

## What the server can see
The addresses you monitor, check results, and any alert addresses or tokens you enter, stored in plain text on the server (readable by anyone with the data folder).

## Behind a proxy
Set `KIT_TRUSTED_PROXY` only to proxies you control or use. Anything else lets visitors fake their address. See the README.

## Honest limits
This is a small hobby project. It has had **no third-party security audit**, and there is no bug bounty. It is meant for small sites; run it on hosting you trust and keep PHP up to date.
