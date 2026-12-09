### What changes

<!-- Campaign, indicators, hashes, allowlist entries or rules this pull request adds or removes, and why. -->

### Checklist

- [ ] `python tools/intel.py check` passes locally
- [ ] Every indicator was seen in a real sample (a PlugScope report, traffic or code), not guessed
- [ ] No data of victims: phone numbers, user IDs, usernames, messages
- [ ] Shared services (GitHub, Telegram, Google) are listed only as specific URLs, accounts, document IDs or channels
- [ ] Allowlist entries name where the plugin comes from and why it is clean
